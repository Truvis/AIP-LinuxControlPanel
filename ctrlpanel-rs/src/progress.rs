// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What a long job on a background thread is doing, for the box that waits for it, and whether that box
//! was closed: a job that writes something stops then and takes away what it wrote. A job that was
//! given up on never answers for the one that came after it.
//!
//! A job that writes files tells [`wrote`] of each. When it is done, [`finish`] either hands its answer
//! over or, where nobody waits any more, takes those files away; between the two nobody can give it up,
//! so "cancelled" is never said of something that stays.

use std::cell::{Cell, RefCell};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Counts the jobs, so that each has a number of its own.
static NEXT: AtomicU64 = AtomicU64::new(1);
/// The jobs that have started to write files and aren't done, given up on or not.
static WRITING: AtomicUsize = AtomicUsize::new(0);
/// The job somebody waits for.
static WAITED: Mutex<Waited> = Mutex::new(Waited { job: 0, sealed: false, text: String::new() });

/// What is known of the job somebody waits for.
struct Waited {
    /// Its number; 0: nobody waits.
    job: u64,
    /// It is past the point where it can be given up.
    sealed: bool,
    /// What it is doing.
    text: String,
}

thread_local! {
    /// The number of the job this thread works on; 0: not one of these jobs, never cancelled.
    static MINE: Cell<u64> = const { Cell::new(0) };
    /// The files this thread's job wrote; None: it hasn't said that it writes any.
    static WROTE: RefCell<Option<Vec<PathBuf>>> = const { RefCell::new(None) };
}

fn waited() -> MutexGuard<'static, Waited> {
    WAITED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Start waiting for a new job: its number, for [`enter`] on its thread.
pub fn begin() -> u64 {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    *waited() = Waited { job: n, sealed: false, text: String::new() };
    n
}

/// This thread works on job `n`.
pub fn enter(n: u64) {
    MINE.with(|m| m.set(n));
}

/// Nobody waits any more: the job is to stop where it can. False when it is past that: it goes on to
/// its end, and somebody has to be told what came of it.
pub fn cancel() -> bool {
    let mut w = waited();
    if w.sealed {
        return false;
    }
    w.job = 0;
    true
}

/// Whether the job of this thread was given up on.
pub fn cancelled() -> bool {
    let n = MINE.with(Cell::get);
    // on the command line it is a signal that says so
    if n == 0 { crate::engine::stopped() } else { waited().job != n }
}

/// From here on the job of this thread can't be given up. False when it was already: then it is to
/// change nothing and to take away what it made.
pub fn seal() -> bool {
    let n = MINE.with(Cell::get);
    if n == 0 {
        return !crate::engine::stopped();
    }
    let mut w = waited();
    w.sealed |= w.job == n;
    w.job == n
}

/// The job of this thread is about to write files.
pub fn writing() {
    if MINE.with(Cell::get) != 0 {
        WROTE.with(|w| {
            w.borrow_mut().get_or_insert_with(|| {
                WRITING.fetch_add(1, Ordering::SeqCst);
                Vec::new()
            });
        });
    }
}

/// The job of this thread wrote this file, whole.
pub fn wrote(path: impl Into<PathBuf>) {
    writing();
    WROTE.with(|w| {
        if let Some(files) = w.borrow_mut().as_mut() {
            files.push(path.into());
        }
    });
}

/// The end of this thread's job, with its answer `r`. Given up on, what it wrote is taken away.
pub fn finish<T>(r: Result<T, String>) -> Result<T, String> {
    let kept = seal();
    let files = WROTE.with(|w| w.borrow_mut().take());
    if !kept {
        for f in files.iter().flatten() {
            let _ = std::fs::remove_file(f);
        }
    }
    if files.is_some() {
        WRITING.fetch_sub(1, Ordering::SeqCst);
    }
    if kept { r } else { Err("cancelled".into()) }
}

/// Before the panel ends: give up the job somebody waits for, and give those that write files the time
/// to take away what they wrote, at most ten seconds. The end of the panel would leave half a file.
pub fn leave() {
    cancel();
    let from = Instant::now();
    while WRITING.load(Ordering::SeqCst) > 0 && from.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What a job that was given up on ends with.
pub const CANCELLED: &str = "cancelled";

/// [`cancelled`] as an error, for a loop that hashes, lists or copies to stop with: a file of some
/// gigabytes takes longer than anybody waits for an answer to Esc.
pub fn go_on() -> io::Result<()> {
    if cancelled() { Err(io::Error::other(CANCELLED)) } else { Ok(()) }
}

/// The number of the job this thread works on, for [`enter`] on a thread that does a part of it.
pub fn job() -> u64 {
    MINE.with(Cell::get)
}

/// Say what the job of this thread is doing.
pub fn say(what: &str) {
    let n = MINE.with(Cell::get);
    let mut w = waited();
    if n != 0 && w.job == n {
        w.text = what.to_string();
    }
}

/// What the job waited for says.
pub fn text() -> String {
    waited().text.clone()
}

/// Tests that wait for jobs run one at a time: there is one box that waits.
#[cfg(test)]
pub fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_given_up_on_says_nothing_more() {
        let _alone = alone();
        assert!(!cancelled(), "a thread that is no job can't be cancelled");
        let a = begin();
        std::thread::spawn(move || {
            enter(a);
            say("one");
            assert!(!cancelled() && go_on().is_ok() && job() == a);
        })
        .join()
        .unwrap();
        assert_eq!(text(), "one");
        assert!(cancel());
        let b = begin();
        std::thread::spawn(move || {
            enter(a);
            assert!(cancelled() && go_on().unwrap_err().to_string() == CANCELLED);
            say("late");
            enter(b);
            assert!(!cancelled());
        })
        .join()
        .unwrap();
        assert_eq!(text(), "");
    }

    /// Given up on, a job leaves none of its files; done, it can't be given up on any more.
    #[test]
    fn a_job_given_up_on_leaves_no_file() {
        let _alone = alone();
        let dir = std::env::temp_dir().join(format!("cp-progress-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for give_up in [true, false] {
            let file = dir.join(format!("{give_up}.txt"));
            let n = begin();
            let (f, r) = (file.clone(), std::sync::mpsc::channel());
            let job = std::thread::spawn(move || {
                enter(n);
                writing();
                std::fs::write(&f, "text").unwrap();
                wrote(&f);
                // what the person does falls here
                r.1.recv().unwrap();
                finish(Ok("written"))
            });
            if give_up {
                assert!(cancel(), "it isn't done");
            }
            r.0.send(()).unwrap();
            assert_eq!(job.join().unwrap(), if give_up { Err("cancelled".into()) } else { Ok("written") });
            assert_eq!(file.exists(), !give_up);
            assert_eq!(cancel(), give_up, "what is done can't be cancelled");
        }
        std::fs::remove_dir_all(&dir).unwrap();
        // on the command line there is nothing to give up
        assert!(seal() && finish(Ok(1)) == Ok(1));
    }
}
