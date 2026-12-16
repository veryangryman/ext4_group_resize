// SPDX-License-Identifier: GPL-2.0-only
//! A bounded second attempt when J cannot fit after ordinary placement.
//! Map holds constrain tables only. The final verified W determines the
//! real map length, stream sizes and physical addresses from scratch.
use super::{Candidate, Fit, Pool, Result, Space};
use crate::journal::Request;
use std::{cmp::Reverse, collections::BinaryHeap, ops::Range};

impl Pool {
    // All candidate ranges belong to the initial free set, minus every
    // grid pair. Each range is wholly inside one run, a discarded short
    // fragment or a tail outside ext4. For a table run [a,b), the slot
    // loss is minimal at (start-a)%t == 0. If the range contains no
    // aligned start, the left edge has the smallest remainder.
    fn hold_map(
        &mut self,
        areas: impl Iterator<Item = Result<Range<u64>>>,
        m: u64,
        tables: u64,
    ) -> Result<Option<Range<u64>>> {
        let mut best = None;
        for row in areas {
            let r = row?;
            let len = r.end - r.start;
            if len < m {
                continue;
            }
            let run = self.containing(r.start, m)?;
            if run.is_some_and(|(_, b)| b < r.end) {
                return Err("journal candidate crosses table pool boundary".into());
            }
            let aligned = run
                .map(|(a, _)| a + (r.start - a).div_ceil(self.t) * self.t)
                .filter(|&x| x <= r.end - m);
            for start in [r.start, r.end - m].into_iter().chain(aligned) {
                let loss = run.map_or(0, |(a, b)| {
                    (b - a) / self.t - (start - a) / self.t - (b - start - m) / self.t
                });
                let split = start != r.start && start != r.end - m;
                let rank = (loss, split, len, start);
                if self.slots - loss >= tables && best.is_none_or(|old| rank < old) {
                    best = Some(rank);
                }
            }
        }
        let Some((_, _, _, start)) = best else {
            return Ok(None);
        };
        self.protect(start, m)?;
        Ok(Some(start..start + m))
    }

    fn pack(mut self, count: usize, old: impl Iterator<Item = Range<u64>>) -> Result<Vec<u64>> {
        let mut dest = Vec::with_capacity(count);
        // Prefer complete tables on already occupied table blocks, but
        // never sacrifice the remaining capacity of the pool.
        for r in old {
            let mut x = r.start;
            while x + self.t <= r.end && dest.len() < count {
                if self.take(x, (count - dest.len()) as u64)? {
                    dest.push(x);
                }
                x += self.t;
            }
            if dest.len() == count {
                break;
            }
        }
        // Few long runs tend to change fewer physical block bitmaps.
        // Generate only as many starts as needed, even for huge free runs.
        if dest.len() < count {
            // Every retained run can supply at least one table. No run
            // beyond the best k can contribute to the first k placements.
            let k = count - dest.len();
            let mut best = BinaryHeap::new();
            self.runs.visit(|a, b| {
                let rank = (Reverse((b - a) / self.t), a);
                if best.len() < k {
                    best.push(rank);
                } else if let Some(mut worst) = best.peek_mut()
                    && rank < *worst
                {
                    *worst = rank;
                }
            })?;
            for (Reverse(slots), a) in best.into_sorted_vec() {
                let n = slots.min((count - dest.len()) as u64);
                dest.extend((0..n).map(|i| a + i * self.t));
                if dest.len() == count {
                    break;
                }
            }
        }
        if dest.len() != count {
            return Err("compact placement lost table capacity".into());
        }
        dest.sort_unstable();
        Ok(dest)
    }
}

impl Space<'_> {
    pub(super) fn retry_size(
        &self,
        request: &Request,
        results: [Fit; 2],
        c: &Candidate,
        separate: bool,
        key: &str,
    ) -> Result<Option<u64>> {
        let t = u64::from(c.p / 16);
        let fresh = self.old.len() as u64
            * if separate {
                t
            } else {
                t.saturating_sub(self.old_len)
            };
        let (minimum, available) = request.retry_bounds(self.free - self.reserved, fresh, c.above);
        let mut required = 0;
        for (policy, fit) in ["hybrid", "full"].into_iter().zip(results) {
            if let Fit::Retry { reason, map_blocks } = fit {
                if minimum > available {
                    reportln!(
                        "journal_retry=skipped {key} policy={policy} reason=lower_bound minimum_combined={minimum} available={available}"
                    )?;
                } else {
                    reportln!(
                        "journal_retry=planned {key} policy={policy} reason={reason} attempted_map_blocks={map_blocks}"
                    )?;
                    required = required.max(map_blocks);
                }
            }
        }
        Ok((required != 0).then_some(required))
    }

    pub(super) fn compact(
        &self,
        mut pool: Pool,
        separate: bool,
        request: &Request,
        m: u64,
        key: &str,
    ) -> Result<Vec<u64>> {
        let count = self.old.len();
        let t = pool.t;
        let [a, b] = pool.hold_pair(request.candidates())?;
        if pool.slots < count as u64 {
            return Err("previously feasible header pair no longer fits".into());
        }
        let mut holds = vec![a..a + 2, b..b + 2];
        for _ in 0..2 {
            let remaining = crate::journal::difference(
                request.body_areas(),
                holds[2..].iter().cloned().map(Ok),
            );
            let Some(r) = pool.hold_map(remaining, m, count as u64)? else {
                break;
            };
            holds.push(r);
        }
        let slots = pool.slots;
        let mut old: Vec<Range<u64>> = Vec::new();
        if !separate {
            for part in self.parts() {
                let part = part?;
                if !part.table {
                    continue;
                }
                if let Some(last) = old.last_mut()
                    && last.end == part.start
                {
                    last.end = part.end;
                } else {
                    old.push(part.start..part.end);
                }
            }
        }
        let dest = pool.pack(count, old.into_iter())?;
        for r in &holds {
            let i = dest.partition_point(|&x| x + t <= r.start);
            if dest.get(i).is_some_and(|&x| x < r.end) {
                return Err("compact table intersects temporary journal reservation".into());
            }
        }
        let addr = |i: usize| {
            holds
                .get(i)
                .map_or_else(|| "none".into(), |r| format!("{}..{}", r.start, r.end))
        };
        reportln!(
            "joint=compact {key} hold_a={a} hold_b={b} hold_map0={} hold_map1={} remaining_slots={slots}",
            addr(2),
            addr(3)
        )?;
        Ok(dest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placement::Part;

    #[test]
    fn bounded_selection_matches_full_sort_after_splits() {
        let w = crate::inventory::external::Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        for count in [1, 33, 1037, 14400] {
            let parts = (0..8192).map(|i| {
                Ok(Part {
                    start: 32 * i + 1,
                    end: 32 * i + 5 + i % 17,
                    table: false,
                })
            });
            let mut pool = Pool::build(parts, 4, false, Some(&w)).unwrap();
            for i in [8, 255, 8000] {
                pool.protect(i * 32 + 5, 2).unwrap();
            }
            let mut all = Vec::new();
            pool.runs.visit(|a, b| all.push((a, b))).unwrap();
            all.sort_unstable_by_key(|&(a, b)| (Reverse((b - a) / 4), a));
            let mut expected: Vec<_> = all
                .into_iter()
                .flat_map(|(a, b)| (a..=b - 4).step_by(4))
                .take(count)
                .collect();
            expected.sort_unstable();
            assert_eq!(pool.pack(count, std::iter::empty()).unwrap(), expected);
        }
    }

    #[test]
    fn interior_map_alignment_preserves_table_slots() {
        let mut pool = Pool::new(
            &[Part {
                start: 1,
                end: 11,
                table: false,
            }],
            4,
            false,
        );
        assert_eq!(
            pool.hold_map(std::iter::once(Ok(3..9)), 2, 2).unwrap(),
            Some(5..7)
        );
        let areas =
            crate::journal::difference(std::iter::once(Ok(3..9)), std::iter::once(Ok(5..7)));
        assert!(pool.hold_map(areas, 2, 2).unwrap().is_none());
        assert_eq!(pool.pack(2, std::iter::empty()).unwrap(), [1, 7]);
    }

    #[test]
    fn compare_map_holds_with_all_starts() {
        for n in 2u64..=13 {
            for t in 1..=6 {
                for a in 1..=n {
                    for b in a + 1..=n + 1 {
                        for m in 1..=b - a {
                            let mut pool = Pool::new(
                                &[Part {
                                    start: 1,
                                    end: n + 1,
                                    table: false,
                                }],
                                t,
                                false,
                            );
                            let areas = std::iter::once(Ok(a..b));
                            let best = (a..=b - m)
                                .map(|x| (x - 1) / t + (n + 1 - x - m) / t)
                                .max()
                                .unwrap();
                            let held = pool.hold_map(areas, m, best).unwrap().unwrap();
                            assert!(held.start >= a && held.end <= b);
                            assert_eq!(pool.slots, best);
                            let dest = pool.pack(best as usize, std::iter::empty()).unwrap();
                            assert!(dest.windows(2).all(|p| p[0] + t <= p[1]));
                            assert!(dest.iter().all(|&x| x + t <= held.start || x >= held.end));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn successful_policy_and_independent_retry() {
        let first = Fit::Retry {
            reason: "capacity",
            map_blocks: 1,
        };
        let second = Fit::Retry {
            reason: "contiguous_maps",
            map_blocks: 2,
        };
        assert_eq!(first.merge(second), second);
        assert_eq!(second.merge(first), second);
        let ok = Fit::Fits {
            work: Default::default(),
            reserved: 0,
            spare: 0,
        };
        assert_eq!(first.merge(ok), ok);
        assert_eq!(ok.merge(second), ok);
        assert_eq!(Fit::Other.merge(first), first);
    }
}
