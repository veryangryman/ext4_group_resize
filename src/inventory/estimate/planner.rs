// SPDX-License-Identifier: GPL-2.0-only
//! RAM-only table placement and inode numbering. Track live vectors and
//! key/value payloads separately. Neither includes allocator or tree nodes.
use super::{Candidate, Estimate, Header, Result, Span, Summary};
use crate::{inventory::Kind, placement};

struct Gaps {
    p: u64,
    limit: u64,
    runs: u64,
}

impl Gaps {
    // Free inode numbers in (previous, next), split at target table boundaries.
    fn add(&mut self, previous: u64, next: u64) {
        let end = self.limit.min(next - 1);
        if end > previous {
            self.runs += (end - 1) / self.p - previous / self.p + 1;
        }
    }
}

pub(super) struct Inputs {
    pub free_ranges: Option<u64>,
    content: u64,
    directory_blocks: u64,
    previous: u64,
    gaps: Vec<Gaps>,
}

impl Inputs {
    pub fn new(choices: &[Candidate]) -> Self {
        Self {
            free_ranges: None,
            content: 0,
            directory_blocks: 0,
            previous: 10, // reserved inode numbers, including root and journal
            gaps: choices
                .iter()
                .map(|c| Gaps {
                    p: c.p.into(),
                    limit: c.limit,
                    runs: 0,
                })
                .collect(),
        }
    }

    pub fn allocated(&mut self, ino: u32) {
        let n = u64::from(ino);
        if n <= 10 {
            return;
        }
        if n > self.previous + 1 {
            for gap in &mut self.gaps {
                gap.add(self.previous, n);
            }
        }
        self.previous = n;
    }

    pub fn span(&mut self, s: Span) -> Result<()> {
        if matches!(s.kind, Kind::File | Kind::Directory | Kind::Symlink) {
            self.content += 1;
        }
        if s.kind == Kind::Directory {
            self.directory_blocks = self
                .directory_blocks
                .checked_add(u64::from(s.len))
                .ok_or("directory block count overflow")?;
        }
        Ok(())
    }
}

pub(super) struct Indexes {
    pub inventory: Option<usize>,
    pub with_refs: Option<usize>,
    pub uncapped: usize,
    pub uncapped_refs: usize,
}

// All counts originate in at most 64-bit counters. Byte products, sums,
// and the power-of-two rounding for growable vectors use wider operands.
fn bytes<T>(n: u128) -> u128 {
    n * size_of::<T>() as u128
}

fn growing<T>(n: u128) -> u128 {
    if n == 0 {
        0
    } else {
        bytes::<T>(n.max(4).next_power_of_two())
    }
}

#[derive(Clone, Copy)]
struct Phase {
    name: &'static str,
    arrays: u128,
    trees: u128,
}

impl Phase {
    fn total(self) -> u128 {
        self.arrays + self.trees
    }

    fn report(
        phases: impl IntoIterator<Item = Self>,
        key: &str,
        details: &str,
        fits: bool,
        target: usize,
        stats: bool,
    ) -> Result<()> {
        let mut peak = None;
        for phase in phases {
            if stats {
                crate::output::stats(format_args!(
                    "planner_phase={} scope={key} array_bytes={} tree_payload_bytes={} modeled_bytes={}",
                    phase.name,
                    phase.arrays,
                    phase.trees,
                    phase.total()
                ))?;
            }
            if peak.is_none_or(|p: Self| p.total() < phase.total()) {
                peak = Some(phase);
            }
        }
        let peak = peak.ok_or("missing planner phases")?;
        reportln!(
            "planner={key}{details} index_fits={fits} peak_phase={} array_bytes={} tree_payload_bytes={} modeled_bytes={} target_bytes={target} within_target={}",
            peak.name,
            peak.arrays,
            peak.trees,
            peak.total(),
            fits && peak.total() <= target as u128
        )
    }
}

impl Estimate {
    pub(super) fn planners(
        &self,
        h: &Header,
        s: &Summary,
        choices: &[Candidate],
        target: usize,
        indexes: Indexes,
        stats: bool,
    ) -> Result<()> {
        let input = &self.planning;
        let n = u128::from(h.groups);
        let u = u128::from(s.used);
        let names = self.names()? as u128;
        let dirs = self.dirs.len as u128;
        let movable = u - 10 - u128::from(h.orphan != 0) - u128::from(h.lpf != 0);
        // Block zero is occupied. Each free range follows at least one claim.
        let holes = input
            .free_ranges
            .unwrap_or(h.free_blocks.min(self.spans.len as u64));
        let parts = n + u128::from(holes);
        let space = n * placement::GROUP_BYTES as u128 + parts * placement::PART_BYTES as u128;
        let tables = bytes::<u64>(n);
        let audit = 2 * tables + n * placement::DELTA_BYTES as u128;
        let numbers = bytes::<u32>(u);
        let content = growing::<&Span>(input.content.into());
        // Walk deduplicates children in place. Empty directories have no counter.
        let per_dir = growing::<u32>(names.min(dirs));
        let walk = bytes::<(u32, u32)>(names) + per_dir;
        let count = bytes::<u64>(names) + per_dir;
        let mapping = numbers + tables + content + walk;
        let table_base = space + indexes.inventory.unwrap_or(indexes.uncapped) as u128;
        let inode_base =
            space + mapping + indexes.with_refs.unwrap_or(indexes.uncapped_refs) as u128;
        reportln!(
            "planner_space=ram free_ranges={holes} range_source={} space_bytes={space} content_spans={} directory_blocks={} mapping_bytes={mapping} walk_temp_bytes={count}",
            if input.free_ranges.is_some() {
                "verified"
            } else {
                "upper_bound"
            },
            input.content,
            input.directory_blocks
        )?;

        for (c, gaps) in choices.iter().zip(&input.gaps) {
            let p = c.p;
            if !c.fits(s.used, 0) || s.pin > c.limit {
                let reason = if !c.fits(s.used, 0) {
                    "capacity"
                } else {
                    "pinned"
                };
                reportln!("planner=skipped ipg={p} reason={reason}")?;
                continue;
            }
            // One placement can split at most one run per assigned table.
            // Pool is dropped before audit, audit before numbering.
            let usable = u128::from(h.free_blocks) + n * u128::from(h.ipg / 16);
            let runs = parts.min(usable / u128::from(p / 16));
            let splits = if p == h.ipg { 0 } else { n };
            let pool = bytes::<(u64, u64)>(runs + splits);
            let placement = |base| {
                [
                    Phase {
                        name: "place",
                        arrays: base + tables,
                        trees: pool,
                    },
                    Phase {
                        name: "audit",
                        arrays: base + audit,
                        trees: 0,
                    },
                ]
            };
            Phase::report(
                placement(table_base),
                &format!("tables ipg={p}"),
                "",
                indexes.inventory.is_some(),
                target,
                stats,
            )?;
            let mut complete = Gaps { ..*gaps };
            complete.add(input.previous, c.limit + 1);
            let initial = u128::from(complete.runs);
            let mandatory = u128::from(c.above);
            let unused = u128::from(c.limit) - u;
            let touched = bytes::<u64>(mandatory.min(u128::from(c.limit / 16)));
            let dest = inode_base + tables + numbers;
            let [place, audit] = placement(inode_base);
            let baseline = Phase {
                name: "baseline",
                arrays: inode_base + count,
                trees: 0,
            };
            for full in [false, true] {
                if full && h.stable {
                    reportln!("planner=inodes ipg={p} policy=full skipped=stable_inodes")?;
                    continue;
                }
                // Each take can split a gap once. A free move in full can
                // additionally release one slot. Exchanges leave gaps unchanged.
                let slots = if full || mandatory != 0 {
                    let during = (initial + mandatory).min(unused + mandatory);
                    if full {
                        during.max((initial + mandatory + 2 * movable).min(unused))
                    } else {
                        during
                    }
                } else {
                    0
                };
                let free = bytes::<(u64, (u64, u32))>(slots);
                let common = free + touched;
                let changes = if full { movable } else { mandatory };
                let edits = if changes == 0 {
                    0
                } else {
                    2 * bytes::<u64>(input.directory_blocks.into())
                };
                let changed = bytes::<(u32, u32)>(changes) + edits;
                let validate = Phase {
                    name: "validate",
                    arrays: dest + numbers,
                    trees: common,
                };
                let evaluate = Phase {
                    name: "evaluate",
                    arrays: dest + count,
                    trees: common + changed,
                };
                let occupied = if full {
                    bytes::<(u64, usize)>(movable)
                } else {
                    0
                };
                let improve = full.then_some(Phase {
                    name: "improve",
                    arrays: dest,
                    trees: common + occupied,
                });
                let policy = if full { "full" } else { "hybrid" };
                Phase::report(
                    [baseline, place, audit, validate, evaluate]
                        .into_iter()
                        .chain(improve),
                    &format!("inodes ipg={p} policy={policy}"),
                    &format!(
                        " mandatory_moves={mandatory} initial_free_runs={initial} slot_runs_bound={slots} occupied_payload_bytes={occupied}"
                    ),
                    indexes.with_refs.is_some(),
                    target,
                    stats,
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaps_match_free_slot_runs_across_target_boundaries() {
        for ipg in [16, 32, 48, 128] {
            for step in [1, 2, 5, 16, 47, 101, 600] {
                let candidate = Candidate::new(ipg, 5, 5);
                let limit = candidate.limit;
                let mut inputs = Inputs::new(&[candidate]);
                let mut used = [false; 701];
                used[..=10].fill(true);
                for i in (11..=700).step_by(step) {
                    used[i] = true;
                    inputs.allocated(i as u32);
                }
                let mut gap = inputs.gaps.pop().unwrap();
                gap.add(inputs.previous, limit + 1);
                let actual = (1..=limit as usize)
                    .filter(|&i| !used[i] && (used[i - 1] || (i - 1).is_multiple_of(ipg as usize)))
                    .count();
                assert_eq!(gap.runs, actual as u64);
            }
        }
    }
}
