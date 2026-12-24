// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Tools for an investigation (Investigate in the panel, `ctrlpanel investigate`): what happened when
//! ([`timeline`]), everything about one file ([`file`]), the commands people typed ([`history`]), where
//! known-bad things are ([`indicators`]), and a copy of the evidence taken in the right order
//! ([`evidence`]). They read; only the evidence collection writes, and only into its own archive.
//!
//! The order of work is NIST SP 800-61's and SP 800-86's: collect first, then examine, and note every
//! step with its time. RFC 3227 gives the order of volatility: what is gone soonest is taken first.

pub mod elf;
pub mod evidence;
pub mod file;
pub mod hash;
pub mod history;
pub mod indicators;
pub mod timeline;
