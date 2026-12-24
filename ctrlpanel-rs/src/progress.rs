// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What a long job on a background thread is doing, for the box that waits for it, and whether that box
//! was closed: a job that writes something stops then and takes away what it wrote. A job that was
//! given up on never answers for the one that came after it.

use std::cell::Cell;
use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Counts the jobs, so that each has a number of its own.
static NEXT: AtomicU64 = AtomicU64::new(1);
/// The job somebody waits for; 0: none.
static WAITED: AtomicU64 = AtomicU64::new(0);
/// What it is doing.
static TEXT: Mutex<String> = Mutex::new(String::new());

thread_local! {
    /// The number of the job this thread works on; 0: not one of these jobs, never cancelled.
    static MINE: Cell<u64> = const { Cell::new(0) };
}

/// Start waiting for a new job: its number, for [`enter`] on its thread.
pub fn begin() -> u64 {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    TEXT.lock().unwrap_or_else(|e| e.into_inner()).clear();
    WAITED.store(n, Ordering::SeqCst);
    n
}

/// This thread works on job `n`.
pub fn enter(n: u64) {
    MINE.with(|m| m.set(n));
}

/// Nobody waits any more: the job is to stop where it can.
pub fn cancel() {
    WAITED.store(0, Ordering::SeqCst);
}

/// Whether the job of this thread was given up on.
pub fn cancelled() -> bool {
    let n = MINE.with(Cell::get);
    // on the command line it is a signal that says so
    if n == 0 { crate::engine::stopped() } else { WAITED.load(Ordering::SeqCst) != n }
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
    if n != 0 && WAITED.load(Ordering::SeqCst) == n {
        *TEXT.lock().unwrap_or_else(|e| e.into_inner()) = what.to_string();
    }
}

/// What the job waited for says.
pub fn text() -> String {
    TEXT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_given_up_on_says_nothing_more() {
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
        cancel();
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
}
