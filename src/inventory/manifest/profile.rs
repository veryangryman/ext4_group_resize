// SPDX-License-Identifier: GPL-2.0-only
//! Optional timings for the synchronous live-inodes benchmark only.
use super::{Report, Result};
use std::{
    cell::RefCell,
    time::{Duration, Instant},
};

#[derive(Default)]
struct Times {
    reading: bool,
    read: Duration,
    journal: Duration,
    plain: Duration,
    records: Duration,
    verified: u64,
    hashed: u64,
    chunks: u64,
}

thread_local! {
    static TIMES: RefCell<Times> = RefCell::default();
}

pub(crate) fn reset() {
    TIMES.set(Times::default());
}

pub(super) fn start_read() -> Instant {
    TIMES.with_borrow_mut(|t| t.reading = true);
    Instant::now()
}

pub(super) fn end_read(start: Instant) -> Instant {
    let elapsed = start.elapsed();
    TIMES.with_borrow_mut(|t| {
        t.reading = false;
        t.read += elapsed;
        t.chunks += 1;
    });
    Instant::now()
}

pub(super) fn journal(elapsed: Duration) {
    TIMES.with_borrow_mut(|t| {
        // Refilling the owner window can also read the overlay while
        // selecting spans. Only charge hashes from the data callback.
        if t.reading {
            t.journal += elapsed;
            t.verified += 1;
        }
    });
}

pub(super) fn plain(elapsed: Duration) {
    TIMES.with_borrow_mut(|t| {
        t.plain += elapsed;
        t.hashed += 1;
    });
}

pub(super) fn records(elapsed: Duration) {
    TIMES.with_borrow_mut(|t| t.records += elapsed);
}

pub(crate) fn report(phase: &str, report: &Report) -> Result<()> {
    let t = TIMES.take();
    if t.verified + t.hashed != report.metadata + report.selected || t.chunks != report.requests {
        return Err("manifest profile count mismatch".into());
    }
    // Journal hashes run inside the read callback. Other block hashes run
    // inside the record loop. Report disjoint intervals in nanoseconds.
    reportln!(
        "manifest_profile phase={phase} chunks={} plain_blocks={} journal_blocks={} read={} plain_sha={} journal_sha={} records={}",
        t.chunks,
        t.hashed,
        t.verified,
        (t.read - t.journal).as_nanos(),
        t.plain.as_nanos(),
        t.journal.as_nanos(),
        (t.records - t.plain).as_nanos()
    )
}
