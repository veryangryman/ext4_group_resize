// SPDX-License-Identifier: GPL-2.0-only
//! Keep two initially free header pairs when an ordinary table plan
//! would consume too many. Do this before assigning a single inode.
use super::{Pool, Result, Space, Strategy};
use std::cmp::Reverse;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Pair {
    loss: u64,
    separation: Reverse<u64>,
    a: u64,
    b: u64,
}

fn keep<T: Ord>(best: &mut Option<T>, value: T) {
    if best.as_ref().is_none_or(|old| value < *old) {
        *best = Some(value);
    }
}

impl Pool {
    // All candidates are free on the original FS (or in the explicit tail).
    // Runs too small for a table were already discarded when building Pool.
    pub(super) fn containing(&self, x: u64, len: u64) -> Result<Option<(u64, u64)>> {
        Ok(self.runs.before(x)?.filter(|&(_, b)| x + len <= b))
    }

    pub(super) fn protect(&mut self, x: u64, len: u64) -> Result<()> {
        if let Some((a, b)) = self.containing(x, len)? {
            self.runs.remove(a)?;
            self.slots -= (b - a) / self.t;
            self.add(a, x);
            self.add(x + len, b);
        }
        Ok(())
    }

    pub(super) fn hold_pair(
        &mut self,
        positions: impl Iterator<Item = Result<u64>>,
    ) -> Result<[u64; 2]> {
        let pair = self.pair(positions)?.ok_or("missing joint header pair")?;
        let initial = self.slots;
        self.protect(pair.a, 2)?;
        self.protect(pair.b, 2)?;
        if self.slots + pair.loss != initial {
            return Err("joint table capacity mismatch".into());
        }
        Ok([pair.a, pair.b])
    }

    // Minimize lost table slots without enumerating every pair. Candidates
    // are sorted and disjoint. In distinct runs the losses simply add.
    fn pair(&self, positions: impl Iterator<Item = Result<u64>>) -> Result<Option<Pair>> {
        let mut best = None;
        let mut previous = None;
        let mut current = None;
        let mut active = None;
        let mut min_remainder = None;
        let mut first = None;
        let t = self.t;
        for y in positions {
            let y = y?;
            let run = self.containing(y, 2)?;
            if run.is_none() || run != active {
                if let Some(candidate) = current.take() {
                    keep(&mut previous, candidate);
                }
                active = run;
                min_remainder = None;
                first = None;
            }
            let loss = if let Some((a, b)) = run {
                // In the same run the left and middle pieces together fit
                // floor((y-a-2)/t) tables or one fewer. The larger value
                // is attainable iff (x-a)%t <= (y-a-2)%t for some prior x.
                for x in [first, min_remainder.map(|(_, x)| x)].into_iter().flatten() {
                    let left = (x - a) / t;
                    let middle = (y - x - 2) / t;
                    keep(
                        &mut best,
                        Pair {
                            loss: (b - a) / t - left - middle - (b - y - 2) / t,
                            separation: Reverse(y - x),
                            a: x,
                            b: y,
                        },
                    );
                }
                first.get_or_insert(y);
                keep(&mut min_remainder, ((y - a) % t, y));
                (b - a) / t - (y - a) / t - (b - y - 2) / t
            } else {
                0
            };
            if let Some((cost, x)) = previous {
                keep(
                    &mut best,
                    Pair {
                        loss: cost + loss,
                        separation: Reverse(y - x),
                        a: x,
                        b: y,
                    },
                );
            }
            keep(&mut current, (loss, y));
        }
        Ok(best)
    }
}

fn remaining(
    dest: &[u64],
    t: u64,
    positions: impl Iterator<Item = Result<u64>>,
) -> Result<(usize, usize)> {
    // The table order costs one u32 per group, independent of grid size.
    let mut order: Vec<_> = (0..dest.len() as u32).collect();
    order.sort_unstable_by_key(|&g| dest[g as usize]);
    let mut tables = order.into_iter().map(|g| dest[g as usize]).peekable();
    let (mut free, mut total) = (0, 0);
    for pos in positions {
        let x = pos?;
        total += 1;
        while tables.peek().is_some_and(|&a| a + t <= x) {
            tables.next();
        }
        free += usize::from(tables.peek().is_none_or(|&a| a >= x + 2));
    }
    Ok((free, total))
}

impl Space<'_> {
    pub(super) fn coordinate(
        &self,
        dest: &mut Vec<u64>,
        strategy: Strategy,
        t: u64,
        request: &crate::journal::Request,
        key: &str,
    ) -> Result<()> {
        let (before, total) = remaining(dest, t, request.candidates())?;
        if before >= 2 || total < 2 {
            let status = if before >= 2 {
                "unchanged"
            } else {
                "no_source_pair"
            };
            reportln!("joint={status} {key} available_before={before}")?;
            return Ok(());
        }
        let mut pool = self.pool(t, strategy == Strategy::Separate)?;
        let initial = pool.slots;
        let [a, b] = pool.hold_pair(request.candidates())?;
        let info = format!(
            "{key} available_before={before} hold_a={} hold_b={} slot_loss={} remaining_slots={}",
            a,
            b,
            initial - pool.slots,
            pool.slots
        );
        if pool.slots < dest.len() as u64 {
            reportln!("joint=insufficient_slots {info}")?;
            return Ok(());
        }
        let replacement = self.place(pool, strategy)?;
        if remaining(&replacement, t, [Ok(a), Ok(b)].into_iter())?.0 != 2 {
            return Err("table intersects protected header pair".into());
        }
        let moved = dest
            .iter()
            .zip(&replacement)
            .filter(|(a, b)| a != b)
            .count();
        reportln!("joint=replanned {info} changed_starts={moved}")?;
        *dest = replacement;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placement::Part;

    #[test]
    fn exact_pair_cost_on_small_pools() {
        // Each bit adds two adjacent free blocks. Shifting the first
        // possible header by one exercises both packing alignments.
        for mask in 0u32..256 {
            let parts: Vec<_> = (0..8)
                .filter(|i| mask & (1 << i) != 0)
                .map(|i| Part {
                    start: 1 + 2 * i,
                    end: 3 + 2 * i,
                    table: false,
                })
                .collect();
            for shift in 0..=1 {
                let mut candidates: Vec<u64> = (1 + shift..16)
                    .step_by(2)
                    .filter(|&x| {
                        (x..x + 2).all(|b| parts.iter().any(|p| (p.start..p.end).contains(&b)))
                    })
                    .collect();
                candidates.push(32); // explicit tail, outside Pool
                for t in 1..=7 {
                    for positions in [&candidates[..], &candidates[..candidates.len() - 1]] {
                        let mut pool = Pool::new(&parts, t, false);
                        let before = pool.slots;
                        let mut optimum = None;
                        for (i, &x) in positions.iter().enumerate() {
                            for &y in &positions[i + 1..] {
                                let mut count = 0;
                                let mut length = 0;
                                for b in 1..=16 {
                                    if !(x..x + 2).contains(&b)
                                        && !(y..y + 2).contains(&b)
                                        && parts.iter().any(|p| (p.start..p.end).contains(&b))
                                    {
                                        length += 1;
                                        if length == t {
                                            count += 1;
                                            length = 0;
                                        }
                                    } else {
                                        length = 0;
                                    }
                                }
                                keep(&mut optimum, before - count);
                            }
                        }
                        let pair = pool.pair(positions.iter().copied().map(Ok)).unwrap();
                        assert_eq!(pair.map(|p| p.loss), optimum, "{mask:x} {t} {positions:?}");
                        if let Some(p) = pair {
                            pool.protect(p.a, 2).unwrap();
                            pool.protect(p.b, 2).unwrap();
                            assert_eq!(before - pool.slots, p.loss);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn adjacent_tables_cover_one_pair() {
        assert_eq!(
            remaining(&[6, 4], 2, [3, 5, 7, 9].into_iter().map(Ok))
                .unwrap()
                .0,
            1
        );
        assert_eq!(
            remaining(&[9, 7], 2, [1, 3, 5].into_iter().map(Ok))
                .unwrap()
                .0,
            3
        );
    }
}
