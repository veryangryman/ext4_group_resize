// SPDX-License-Identifier: GPL-2.0-only
//! Predict publications from the input of each sort. No checkpoint data
//! or disk addresses are needed before reserving the journal.
use super::{BLOCK, Range, Result};
use crate::inventory::external::FAN_IN;

const BS: usize = BLOCK as usize;
pub(super) const ROW: usize = 96;
pub(super) const MAX: usize = (BS - 80) / ROW;

fn require(ok: bool, message: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}

pub(super) fn first_fit(
    used: impl Iterator<Item = Range<usize>>,
    limit: usize,
    n: usize,
) -> Result<Range<usize>> {
    let mut used: Vec<_> = used.collect();
    used.sort_unstable_by_key(|r| r.start);
    let mut pos = 0;
    for r in used {
        if n <= r.start - pos {
            break;
        }
        pos = r.end;
    }
    require(
        pos <= limit && n <= limit - pos,
        "merge checkpoint capacity",
    )?;
    Ok(pos..pos + n)
}

#[derive(Default)]
pub(crate) struct Budget {
    live: Vec<Range<usize>>,
    pub(crate) points: usize,
    pub(crate) saved: usize,
}

impl Budget {
    pub(crate) fn passes(&self) -> usize {
        self.points - self.live.len()
    }

    pub(crate) fn include(&mut self, count: usize, mut width: usize, size: usize) -> Result<()> {
        require(width > 0 && (1..=BS).contains(&size), "invalid merge shape")?;
        if count <= width {
            return Ok(());
        }
        require(
            count.div_ceil(BS / size) <= u32::MAX as usize && self.live.len() < MAX,
            "merge directory capacity",
        )?;
        // Saved levels contain whole rows, without the working cache header.
        let pages = count.div_ceil(BS / size);
        let stream = self.live.len();
        loop {
            // Allocate while the previous version is still live. A hole
            // smaller than this stream cannot be used even if the sum fits.
            let next = first_fit(self.live.iter().cloned(), usize::MAX, pages)?;
            self.saved = self.saved.max(next.end);
            self.points += 1;
            self.live.truncate(stream);
            self.live.push(next);
            if width >= count {
                return Ok(());
            }
            width = width.checked_mul(FAN_IN).ok_or("merge width overflow")?;
        }
    }
}

// One observer per analyzer invocation. Never retain rows, pages, or a list
// of candidate plans. Exceeding the snapshot format only disables the estimate.
#[derive(Default)]
pub(crate) struct Survey {
    merges: Budget,
    largest: Option<u64>,
    full_search: bool,
    failure: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Estimate {
    pub blocks: u64,
    pub points: usize,
    pub saved: usize,
    pub peak: u64,
    largest: u64,
}

pub(crate) type Assessment = std::result::Result<Estimate, &'static str>;

// Only the result produced with its own reservation can be used. In
// particular, Q from the zero-reservation pass is never authoritative.
pub(crate) fn settle<T>(mut calculate: impl FnMut(u64, usize) -> Result<(u64, T)>) -> Result<T> {
    const LIMIT: usize = 8;
    let mut seen = [0u64; LIMIT];
    let mut requested = 0;
    for pass in 0..LIMIT {
        seen[pass] = requested;
        let (required, current) = calculate(requested, pass + 1)?;
        require(
            required > 0 && required <= u64::MAX / BLOCK,
            "invalid scratch size",
        )?;
        if required == requested {
            return Ok(current);
        }
        if seen[..=pass].contains(&required) {
            return Err(format!(
                "scratch size cycle: {requested} -> {required} blocks"
            ));
        }
        requested = required;
    }
    Err(format!("scratch size did not converge in {LIMIT} passes"))
}

impl Survey {
    pub(crate) fn sort(&mut self, count: usize, width: usize, size: usize) {
        if self.failure.is_some() {
            return;
        }
        if self.merges.include(count, width, size).is_err()
            || self.merges.points > 512
            || self.merges.saved > u32::MAX as usize
        {
            self.failure = Some("checkpoint_limits");
        }
    }

    pub(crate) fn plan(&mut self, blocks: u64, full_search: bool) {
        self.full_search |= full_search;
        self.largest = Some(self.largest.unwrap_or(0).max(blocks));
    }

    fn estimate(&self, peak: u64, passes: usize) -> std::result::Result<(u64, u64), &'static str> {
        if let Some(reason) = self.failure {
            return Err(reason);
        }
        let largest = self.largest.ok_or("no_plan")?;
        if largest == 0 && !self.full_search {
            return Err("empty_write_set");
        }
        if self.merges.passes() != passes {
            return Err("merge_count");
        }
        if peak > u32::MAX as u64 {
            return Err("working_page_limit");
        }
        let blocks = largest
            .max(peak)
            .checked_add(2 + self.merges.saved as u64)
            .ok_or("size_overflow")?;
        Ok((largest, blocks))
    }

    pub(crate) fn assess(&self, peak: u64, passes: usize) -> Assessment {
        let (largest, blocks) = self.estimate(peak, passes)?;
        Ok(Estimate {
            blocks,
            points: self.merges.points,
            saved: self.merges.saved,
            peak,
            largest,
        })
    }
}

impl Estimate {
    pub(crate) fn report(result: Assessment, requested: u64) -> Result<()> {
        match result {
            Err(reason) => {
                crate::output::stats(format_args!("scratch_estimate=unavailable reason={reason}"))
            }
            Ok(Self {
                largest,
                blocks,
                points,
                saved,
                peak,
            }) => crate::output::stats(format_args!(
                "scratch_estimate=run sort_pages_bound={peak} merge_points={} saved_pages={} max_copy_blocks={largest} scratch_bound_blocks={blocks} requested_blocks={requested} shortfall_blocks={}",
                points,
                saved,
                blocks.saturating_sub(requested)
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_settled_pass_supplies_parameters() {
        let mut calls = Vec::new();
        let points = settle(|s, _| {
            calls.push(s);
            Ok(match s {
                0 => (69_063_306, 26),
                69_063_306 => (s, 32),
                _ => unreachable!(),
            })
        })
        .unwrap();
        assert_eq!(calls, [0, 69_063_306]);
        assert_eq!(points, 32);
        let last = settle(|s, pass| {
            Ok((
                match s {
                    0 => 20,
                    20 => 24,
                    _ => 24,
                },
                pass,
            ))
        })
        .unwrap();
        assert_eq!(last, 3);
        assert!(
            settle(|s, _| Ok((if s == 20 { 24 } else { 20 }, ())))
                .unwrap_err()
                .contains("cycle")
        );
        assert!(
            settle(|s, _| Ok((s + 1, ())))
                .unwrap_err()
                .contains("did not converge")
        );
        assert!(settle(|_, _| Ok((0, ()))).is_err());
        assert!(settle(|_, _| Ok((u64::MAX, ()))).is_err());
    }

    #[test]
    fn bound_includes_only_the_larger_reusable_region() {
        let mut s = Survey::default();
        assert_eq!(s.estimate(20, 0), Err("no_plan"));
        s.plan(0, false);
        assert_eq!(s.estimate(20, 0), Err("empty_write_set"));
        s.plan(0, true);
        assert_eq!(s.estimate(20, 0), Ok((0, 22)));
        s.plan(12, true);
        s.plan(5, true);
        assert_eq!(s.estimate(20, 0), Ok((12, 22)));
        s.sort(512, 16, 8);
        assert_eq!(s.estimate(5, 2), Ok((12, 16)));
        assert_eq!(s.estimate(5, 1), Err("merge_count"));
        assert_eq!(s.estimate(1u64 << 32, 2), Err("working_page_limit"));
        for _ in 0..41 {
            s.sort(17, 16, 8);
        }
        assert_eq!(s.estimate(5, 2), Err("checkpoint_limits"));
    }

    #[test]
    fn initial_runs_fan_in_and_packed_pages() {
        for (count, points) in [
            (0, 0),
            (16, 0),
            (17, 2),
            (128, 2),
            (129, 3),
            (1024, 3),
            (1025, 4),
        ] {
            let mut b = Budget::default();
            b.include(count, 16, 8).unwrap();
            assert_eq!(
                (b.points, b.saved),
                (
                    points,
                    if points == 0 {
                        0
                    } else {
                        2 * count.div_ceil(512)
                    }
                )
            );
        }
        let mut b = Budget::default();
        b.include(512, 16, 8).unwrap();
        assert_eq!(b.saved, 2); // working pages fit only 510 rows
        b.include(513, 16, 8).unwrap();
        assert_eq!(b.saved, 5);
    }

    #[test]
    fn first_fit_matches_independent_page_bitmap() {
        // Exhaust all sequences of four 1..4-page streams, with either
        // one or two merge passes. Check every prefix, including holes.
        for pattern in 0..4096 {
            let mut b = Budget::default();
            let mut busy = [false; 32];
            let (mut peak, mut points) = (0, 0);
            for i in 0..4 {
                let spec = (pattern >> (3 * i)) & 7usize;
                let n = 1 + spec % 4;
                let count = 16 * n;
                let mut previous = 0..0;
                for _ in 0..2 + spec / 4 {
                    let start = busy.windows(n).position(|w| w.iter().all(|x| !x)).unwrap();
                    busy[start..start + n].fill(true);
                    busy[previous].fill(false);
                    previous = start..start + n;
                    peak = peak.max(start + n);
                    points += 1;
                }
                b.include(count, if spec < 4 { 8 } else { 1 }, 256).unwrap();
                assert_eq!((b.points, b.saved), (points, peak));
                assert_eq!(b.live.last(), Some(&previous));
            }
        }
    }

    #[test]
    fn directory_bound_counts_only_sorts_needing_merges() {
        let mut b = Budget::default();
        for _ in 0..41 {
            b.include(16, 16, 8).unwrap();
            b.include(17, 16, 8).unwrap();
        }
        assert_eq!((b.points, b.saved), (82, 42));
        assert!(b.include(17, 16, 8).is_err());
    }
}
