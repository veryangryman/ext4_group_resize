// SPDX-License-Identifier: GPL-2.0-only
//! Observe the normal admission path up to the first publication.
use super::*;
use crate::inventory::bounded::WindowCounts;
use std::time::Instant;

pub(super) struct Report {
    pub enabled: bool,
}

impl Report {
    pub(super) fn stage<T>(
        &self,
        name: &'static str,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if !self.enabled {
            if matches!(name, "check-source" | "plan" | "reserve") {
                meter::phase(name)?;
            }
            return run();
        }
        meter::phase(name)?;
        let start = Instant::now();
        let result = run();
        let elapsed = start.elapsed().as_millis();
        // Linux reports high-water marks since process start, not per-stage deltas.
        let rss = |children| {
            crate::ffi::peak_rss_kib(children)
                .map_or_else(|| "unknown".to_owned(), |n| n.to_string())
        };
        line(format_args!(
            "v6 stage={name} ok={} elapsed_ms={elapsed} peak_rss_kib={} child_peak_rss_kib={}",
            result.is_ok(),
            rss(false),
            rss(true)
        ))?;
        result
    }
}

// Print these counts even if the index or the physical reservation won't fit.
pub(super) fn plan(h: &Header, moves: u64) -> Result<()> {
    let [_, pairs, rows, writes, undo] = h.streams.each_ref().map(|s| s.cap);
    let bytes = plan::reader::index_bytes(pairs, rows, moves, writes);
    let limit = plan::reader::MAX_INDEX_BYTES.min(crate::inventory::proof::index_limit()? as u128);
    line(format_args!(
        "v6 moves={moves} writes={writes} undo={undo} pairs_pages={pairs} rows_pages={rows} index_bytes={bytes} index_limit_bytes={limit} index_headroom_bytes={} index_excess_bytes={}",
        limit.saturating_sub(bytes),
        bytes.saturating_sub(limit)
    ))?;
    if bytes > limit {
        line(format_args!("v6 recovery_memory=index_limit"))?;
    }
    Ok(())
}

pub(super) struct Recovery {
    resident: u128,
    available: usize,
    index: u128,
}

impl Recovery {
    // Mirrors reader::stream::roots and Volume::inspect. The uniqueness
    // sort is already gone when both inode bitmaps are resident.
    fn estimate(h: &Header, groups: u32, moves: u64, limit: usize) -> Self {
        let [_, pairs, rows, writes, _] = h.streams.each_ref().map(|s| s.cap);
        let pages = (u128::from(pairs) + u128::from(rows)) * u128::from(BLOCK);
        let pointers = u128::from(writes) * size_of::<&[u8; 96]>() as u128;
        let maps = h
            .ipg
            .into_iter()
            .map(|ipg| (u128::from(groups) * u128::from(ipg)).div_ceil(8))
            .sum::<u128>();
        let resident = pages + pointers + maps;
        let available = (limit as u128).saturating_sub(resident) as usize;
        let index = plan::reader::index_bytes(pairs, rows, moves, writes);
        Self {
            resident,
            available,
            index,
        }
    }

    // Called after the hard index cap check, before the free-space walk.
    pub(super) fn check(h: &Header, groups: u32, moves: u64, report: bool) -> Result<Self> {
        let budget = crate::inventory::proof::index_limit()?;
        let estimate = Self::estimate(h, groups, moves, budget);
        let minimum = estimate
            .index
            .max(estimate.resident + WindowCounts::minimum_bytes());
        let shortfall = minimum.saturating_sub(budget as u128);
        if report {
            line(format_args!(
                "v6 recovery_limit_bytes={budget} recovery_resident_bytes={} recovery_window_bytes={} recovery_min_bytes={minimum} recovery_shortfall_bytes={shortfall}",
                estimate.resident, estimate.available
            ))?;
        }
        if shortfall != 0 {
            if report {
                line(format_args!("v6 recovery_memory=insufficient"))?;
            }
            return Err(format!(
                "insufficient recovery memory before INIT: index budget {budget} bytes, need {minimum} bytes including inode maps and minimum inventory windows, shortfall_bytes={shortfall}, use --memory-gib {} or more",
                minimum.div_ceil(crate::Memory::INDEX_BYTES_PER_GIB as u128)
            ));
        }
        Ok(estimate)
    }

    fn single_pass_gib(&self, counts: &WindowCounts) -> u128 {
        self.index
            .max(self.resident + counts.single_pass_bytes())
            .div_ceil(crate::Memory::INDEX_BYTES_PER_GIB as u128)
    }

    pub(super) fn report(&self, counts: &WindowCounts) -> Result<()> {
        let w = counts.forecast(self.available)?;
        let status = if w.owner_passes == 1 && w.link_passes == 1 {
            "single_pass"
        } else {
            "multi_pass"
        };
        line(format_args!(
            "v6 recovery_scope=source_windows recovery_memory={status} recovery_single_pass_gib={} owner_claims={} owner_capacity={} owner_passes={} owner_rescans={} link_targets={} link_dirs={} link_passes={}",
            self.single_pass_gib(counts),
            counts.owners,
            w.capacity,
            w.owner_passes,
            w.owner_passes - 1,
            counts.targets,
            counts.dirs,
            w.link_passes
        ))
    }
}

pub(super) fn placement(h: &Header, fixed: &fixed::Fixed) -> Result<()> {
    let map = h.fixed[0][1];
    let params = h.fixed[2][1];
    let journal = 4
        + h.fixed.iter().map(|r| r[1]).sum::<u64>()
        + fixed.runs.iter().map(|r| r.len).sum::<u64>();
    line(format_args!(
        "v6 runs={} map_pages={map} params_pages={params} journal_blocks={journal} journal_bytes={} receipt_hex_chars={} slots={},{}",
        fixed.runs.len(),
        journal * BLOCK,
        (1 + map + params) * BLOCK * 2,
        h.slots[0],
        h.slots[1]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Memory, journal::v6::tests::init, memory::with_target};

    #[test]
    fn recovery_minimum_is_checked_before_init_in_both_modes() -> Result<()> {
        let mut h = init();
        h.ipg = [512, 64];
        h.streams = [2, 1, 1, 1, 1].map(|cap| Stream {
            cap,
            ..Stream::default()
        });
        // 8192 index bytes + 8 for the pointer + 576 for maps + 48 for windows.
        for report in [false, true] {
            for limit in [8200usize, 8823, 8824] {
                let memory = Memory {
                    bytes: (limit * 4).div_ceil(3),
                };
                let result = with_target(Some(memory), || {
                    plan::reader::check_budget(1, 1, 1, 1, true).unwrap();
                    Recovery::check(&h, 8, 1, report)
                });
                if limit == 8824 {
                    assert_eq!(result?.available, 48);
                } else {
                    let error = result.err().expect("undersized recovery budget accepted");
                    assert!(
                        error.contains(&format!("shortfall_bytes={},", 8824 - limit)),
                        "{error}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn archive_recovery_windows() -> Result<()> {
        let mut h = init();
        let counts = WindowCounts {
            owners: 171_120_237,
            targets: 171_120_228,
            dirs: 1_000_000,
        };
        for (ipg, moves, pairs, resident, c16, c32) in [
            (
                896,
                55_667_276,
                110_451,
                6_524_166_800,
                132_515_314,
                400_950_770,
            ),
            (
                512,
                104_466_492,
                207_275,
                6_820_094_656,
                126_350_150,
                394_785_606,
            ),
        ] {
            h.ipg = [2048, ipg];
            h.streams = [2, pairs, 1_196_291, 50_000_000, 50_000_000].map(|cap| Stream {
                cap,
                ..Stream::default()
            });
            for (gib, capacity, passes) in [(16, c16, 2), (32, c32, 1)] {
                let estimate =
                    Recovery::estimate(&h, 2_097_151, moves, gib * Memory::INDEX_BYTES_PER_GIB);
                assert_eq!(estimate.resident, resident);
                assert_eq!(estimate.single_pass_gib(&counts), 19);
                let w = counts.forecast(estimate.available)?;
                assert_eq!(
                    (w.capacity, w.owner_passes, w.link_passes),
                    (capacity, passes, 1)
                );
            }
            for gib in [18, 19] {
                let estimate =
                    Recovery::estimate(&h, 2_097_151, moves, gib * Memory::INDEX_BYTES_PER_GIB);
                assert_eq!(
                    counts.forecast(estimate.available)?.owner_passes == 1,
                    gib == 19
                );
            }
        }
        Ok(())
    }
}
