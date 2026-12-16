// SPDX-License-Identifier: GPL-2.0-only
//! Final table locations for the checked flex_bg, one-block cluster profile.
mod compact;
mod joint;
mod recommend;
use recommend::Comparison;
mod runs;
use crate::inventory::external::{Index, Workspace};
use crate::journal::Fit;
use crate::{Result, ffi::Fs, geometry::Candidate, image::Header, inventory::Checked};
use runs::Runs;
use std::ops::Range;

#[derive(Clone, Copy)]
struct Group {
    start: u64,
    free: u16,
    uninit: bool,
}

#[derive(Clone, Copy)]
struct Part {
    start: u64,
    end: u64,
    table: bool,
}

pub(crate) const GROUP_BYTES: usize = size_of::<Group>();
pub(crate) const PART_BYTES: usize = size_of::<Part>();
pub(crate) const DELTA_BYTES: usize = size_of::<Delta>();

pub struct Space<'a> {
    work: Option<&'a Workspace>,
    blocks: u64,
    bpg: u64,
    flex: u64,
    old_len: u64,
    old: Index<Group>,
    parts: Index<Part>,
    reserved: u64,
    free: u64,
}

impl<'a> Space<'a> {
    pub(crate) fn ram_bytes(&self) -> Option<usize> {
        match (&self.old, &self.parts) {
            (Index::Ram(old), Index::Ram(parts)) => {
                Some(old.capacity() * GROUP_BYTES + parts.capacity() * PART_BYTES)
            }
            _ => None,
        }
    }

    fn parts(&self) -> impl Iterator<Item = Result<Part>> + '_ {
        (0..self.parts.len()).map(|i| self.parts.get(i))
    }
    fn pool(&self, t: u64, separate: bool) -> Result<Pool> {
        Pool::build(self.parts(), t, separate, self.work)
    }
    pub fn from_checked(
        map: &'a Checked,
        h: &Header,
        fs: &mut Fs,
        mut reserved: Vec<Range<u64>>,
    ) -> Result<Self> {
        reserved.sort_unstable_by_key(|r| r.start);
        if reserved.iter().any(|r| r.is_empty() || r.end > h.blocks)
            || reserved.windows(2).any(|w| w[0].end > w[1].start)
        {
            return Err("invalid or overlapping reservations within ext4".into());
        }
        let count = reserved.iter().map(|r| r.end - r.start).sum::<u64>();
        let work = map.workspace();
        let mut old = Index::temporary(work, 1)?;
        if let Index::Ram(rows) = &mut old {
            rows.try_reserve_exact(h.groups as usize)
                .map_err(|e| e.to_string())?;
        }
        for g in 0..h.groups {
            let d = fs.group(g)?;
            old.append(Group {
                start: d.table,
                free: u16::try_from(d.free_blocks).map_err(|_| "invalid free block count")?,
                uninit: d.flags & 2 != 0,
            })?;
        }
        old.seal()?;
        let old_len = u64::from(h.ipg / 16);
        let mut parts = Index::temporary(work, 1)?;
        // Without exclusions each free run and each old table contributes one part.
        if reserved.is_empty()
            && let Index::Ram(rows) = &mut parts
        {
            let n = usize::try_from(u64::from(h.groups) + map.free_ranges())
                .map_err(|_| "placement part count overflow")?;
            rows.try_reserve_exact(n)
                .map_err(|_| "cannot reserve placement parts")?;
        }
        let mut cursor = 0;
        let mut holes = reserved.into_iter().peekable();
        // Sweep every gap, including the tail. Shared xattrs can occur twice.
        let mut available = 0;
        for row in map.ranges().chain([Ok((h.blocks, h.blocks, None))]) {
            let (start, end, owner) = row?;
            while holes.peek().is_some_and(|r| r.start < start) {
                let r = holes.next().unwrap();
                if r.start < cursor || r.end > start {
                    return Err(format!(
                        "reservation {}..{} is not entirely free",
                        r.start, r.end
                    ));
                }
                if cursor < r.start {
                    parts.append(Part {
                        start: cursor,
                        end: r.start,
                        table: false,
                    })?;
                    available += r.start - cursor;
                }
                cursor = r.end;
            }
            if cursor < start {
                parts.append(Part {
                    start: cursor,
                    end: start,
                    table: false,
                })?;
                available += start - cursor;
            }
            if let Some(g) = owner {
                if old.get(g as usize)?.start != start || end - start != old_len {
                    return Err(format!("table mismatch for group {g}"));
                }
                parts.append(Part {
                    start,
                    end,
                    table: true,
                })?;
            }
            cursor = cursor.max(end);
        }
        if available + count != h.free_blocks {
            return Err("unexpected free block total in placement map".into());
        }
        parts.seal()?;
        Ok(Self {
            work,
            blocks: h.blocks,
            bpg: h.bpg.into(),
            flex: h.flex.into(),
            old_len,
            old,
            parts,
            reserved: count,
            free: h.free_blocks,
        })
    }
}

// For identical, unaligned tables the sum of floor(run length / t) is
// attainable. Preserve this capacity invariant even for preferred starts.
struct Pool {
    runs: Runs,
    t: u64,
    slots: u64,
    usable: u64,
}

impl Pool {
    #[cfg(test)]
    fn new(parts: &[Part], t: u64, separate: bool) -> Self {
        Self::build(parts.iter().copied().map(Ok), t, separate, None).unwrap()
    }
    fn build(
        parts: impl Iterator<Item = Result<Part>>,
        t: u64,
        separate: bool,
        work: Option<&Workspace>,
    ) -> Result<Self> {
        let mut pool = Self {
            runs: Runs::new(work)?,
            t,
            slots: 0,
            usable: 0,
        };
        let mut run = 0..0;
        for part in parts {
            let part = part?;
            if separate && part.table {
                continue;
            }
            if run.end != part.start {
                pool.append(run.start, run.end)?;
                run.start = part.start;
            }
            run.end = part.end;
            pool.usable += part.end - part.start;
        }
        pool.append(run.start, run.end)?;
        pool.runs.seal()?;
        Ok(pool)
    }

    fn append(&mut self, a: u64, b: u64) -> Result<()> {
        let slots = (b - a) / self.t;
        if slots != 0 {
            self.slots += slots;
            self.runs.append(a, b)?;
        }
        Ok(())
    }

    fn add(&mut self, a: u64, b: u64) {
        let slots = (b - a) / self.t;
        if slots != 0 {
            self.slots += slots;
            self.runs.insert(a, b);
        }
    }

    fn take(&mut self, x: u64, remaining: u64) -> Result<bool> {
        let Some((a, b)) = self.runs.before(x)? else {
            return Ok(false);
        };
        if x > b - self.t {
            return Ok(false);
        }
        let rest = self.slots - (b - a) / self.t;
        let y = x + self.t;
        if rest + (x - a) / self.t + (b - y) / self.t < remaining - 1 {
            return Ok(false);
        }
        self.runs.remove(a)?;
        self.slots = rest;
        self.add(a, x);
        self.add(y, b);
        Ok(true)
    }

    fn nearest(&mut self, x: u64, remaining: u64) -> Result<u64> {
        if self.slots > remaining && self.take(x, remaining)? {
            return Ok(x);
        }
        // If a split would waste a slot, snap to a packing from either end.
        let mut candidates = [None; 3];
        if let Some((a, b)) = self.runs.before(x)? {
            let last = b - self.t;
            let y = x.min(last);
            let aligned = a + (y - a) / self.t * self.t;
            candidates[0] = Some(aligned + (y - aligned).min((b - a) % self.t));
            if aligned + self.t <= last {
                candidates[1] = Some(aligned + self.t);
            }
        }
        if let Some(a) = self.runs.at_or_after(x)? {
            candidates[2] = Some(a);
        }
        if let Some(y) = candidates
            .into_iter()
            .flatten()
            .min_by_key(|&y| (x.abs_diff(y), y))
            && self.take(y, remaining)?
        {
            Ok(y)
        } else {
            Err("lost table capacity during placement".into())
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Strategy {
    Identity,
    Anchor,
    Preserve,
    Separate,
    Compact,
    CompactSeparate,
}

impl Strategy {
    fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Anchor => "anchor",
            Self::Preserve => "preserve",
            Self::Separate => "separate",
            Self::Compact => "compact",
            Self::CompactSeparate => "compact_separate",
        }
    }
}

impl Space<'_> {
    fn place(&self, mut pool: Pool, strategy: Strategy) -> Result<Vec<u64>> {
        if strategy == Strategy::Identity {
            return (0..self.old.len())
                .map(|g| self.old.get(g).map(|row| row.start))
                .collect();
        }
        let mut dest = vec![0; self.old.len()]; // block zero belongs to the superblock
        let mut remaining = self.old.len() as u64;
        for (g, x) in dest.iter_mut().enumerate() {
            let start = match strategy {
                Strategy::Preserve => {
                    let k = g as u64 * pool.t;
                    let src = k / self.old_len;
                    if src >= self.old.len() as u64 {
                        continue;
                    }
                    self.old.get(src as usize)?.start + k % self.old_len
                }
                Strategy::Anchor => self.old.get(g)?.start,
                Strategy::Separate | Strategy::Identity => break,
                Strategy::Compact | Strategy::CompactSeparate => {
                    return Err("compact placement requires journal feedback".into());
                }
            };
            if pool.take(start, remaining)? {
                *x = start;
                remaining -= 1;
            }
        }
        for (g, x) in dest.iter_mut().enumerate() {
            if *x == 0 {
                *x = pool.nearest(self.old.get(g)?.start, remaining)?;
                remaining -= 1;
            }
        }
        Ok(dest)
    }

    // Split the common inode-number axis at BOTH sets of table boundaries.
    fn stationary(&self, dest: &[u64], t: u64, rank: impl Fn(u64) -> Result<u64>) -> Result<u64> {
        let end = self.old_len.min(t) * dest.len() as u64;
        let mut same = 0;
        let mut k = 0;
        while k < end {
            let next = k + (self.old_len - k % self.old_len).min(t - k % t);
            if self.old.get((k / self.old_len) as usize)?.start + k % self.old_len
                == dest[(k / t) as usize] + k % t
            {
                same += rank(next * 16)? - rank(k * 16)?;
            }
            k = next;
        }
        Ok(same)
    }
}

#[derive(Default, Clone)]
struct Delta {
    allocate: u64,
    release: u64,
}
#[derive(Default)]
struct Audit {
    groups: Vec<Delta>,
    allocated: u64,
    released: u64,
    reused: u64,
    changed: u64,
    uninit: u64,
    kept: u64,
    outside: u64,
    crossing: u64,
}

impl Space<'_> {
    fn split(&self, range: Range<u64>, mut f: impl FnMut(usize, u64)) {
        let mut x = range.start;
        while x < range.end {
            let g = x / self.bpg;
            let y = range.end.min((g + 1) * self.bpg);
            f(g as usize, y - x);
            x = y;
        }
    }

    // Validate final addresses against unmerged ownership, independently of Pool.
    fn audit(&self, dest: &[u64], t: u64, separate: bool) -> Result<Audit> {
        if dest.len() != self.old.len() {
            return Err("incomplete table layout".into());
        }
        let mut a = Audit {
            groups: vec![Delta::default(); dest.len()],
            ..Audit::default()
        };
        for (g, &x) in dest.iter().enumerate() {
            if x >= self.blocks || t > self.blocks - x {
                return Err("table outside filesystem".into());
            }
            let first = x / self.bpg;
            let last = (x + t - 1) / self.bpg;
            let flex = g as u64 / self.flex;
            a.outside += u64::from(first / self.flex != flex || last / self.flex != flex);
            a.crossing += u64::from(first != last);
            let start = self.old.get(g)?.start;
            a.kept += u64::from(start == x);
            self.split(start..start + self.old_len, |group, n| {
                a.groups[group].release += n
            });
        }

        let mut sorted = dest.to_vec();
        sorted.sort_unstable();
        let mut cursor = 0;
        let mut parts = self.parts();
        let mut current = parts.next().transpose()?;
        for mut x in sorted {
            if x < cursor {
                return Err("overlapping destination tables".into());
            }
            cursor = x + t;
            while x < cursor {
                while current.is_some_and(|p| p.end <= x) {
                    current = parts.next().transpose()?;
                }
                let part = current
                    .filter(|p| (p.start..p.end).contains(&x) && !(separate && p.table))
                    .ok_or_else(|| format!("ineligible table destination at block {x}"))?;
                let end = cursor.min(part.end);
                if part.table {
                    a.reused += end - x;
                    self.split(x..end, |group, n| a.groups[group].release -= n);
                } else {
                    self.split(x..end, |group, n| a.groups[group].allocate += n);
                }
                x = end;
            }
        }
        for (g, d) in a.groups.iter().enumerate() {
            let group = self.old.get(g)?;
            let free = u64::from(group.free);
            let len = self.bpg.min(self.blocks - g as u64 * self.bpg);
            if d.allocate > free || free - d.allocate + d.release > len {
                return Err(format!("free block mismatch in physical group {g}"));
            }
            if d.allocate + d.release != 0 {
                a.changed += 1;
                a.uninit += u64::from(group.uninit);
            }
            a.allocated += d.allocate;
            a.released += d.release;
        }
        let n = dest.len() as u64;
        if a.allocated + a.reused != t * n
            || a.released + a.reused != self.old_len * n
            || a.allocated + self.reserved > self.free
        {
            return Err("table allocation accounting mismatch".into());
        }
        Ok(a)
    }

    pub fn report(
        &self,
        c: &Candidate,
        map: &Checked,
        orphan: u32,
        used: u64,
        verbose: bool,
        planner: Option<&crate::inventory::mapping::Planner<'_>>,
    ) -> Result<Comparison> {
        let mut comparison = Comparison::default();
        let t = u64::from(c.p / 16);
        let n = self.old.len() as u64;
        let rank = |ino| map.used_through(ino, orphan);
        if rank(c.limit)? != used - c.above {
            return Err("retained inode count mismatch".into());
        }
        let strategies: &[Strategy] = if t == self.old_len {
            &[Strategy::Identity]
        } else {
            &[
                Strategy::Anchor,
                Strategy::Preserve,
                Strategy::Separate,
                Strategy::Compact,
                Strategy::CompactSeparate,
            ]
        };
        let journal = planner
            .and_then(|p| p.projection.as_ref())
            .and_then(|s| s.journal.as_ref());
        // Keep separate placement and each numbering policy independent.
        let mut feedback = [[Fit::Other; 2]; 2];
        for &strategy in strategies {
            let separate = matches!(strategy, Strategy::Separate | Strategy::CompactSeparate);
            let results = &mut feedback[usize::from(separate)];
            let key = format!("ipg={} strategy={}", c.p, strategy.name());
            let retry = matches!(strategy, Strategy::Compact | Strategy::CompactSeparate);
            let attempt = if retry {
                let Some(request) = journal else {
                    continue;
                };
                let Some(required) = self.retry_size(request, *results, c, separate, &key)? else {
                    continue;
                };
                Some((request, required))
            } else {
                None
            };
            crate::output::plan_phase("plan_placement")?;
            let pool = self.pool(t, separate)?;
            let capacity = format!(
                "usable_blocks={} excluded_blocks={} table_slots={}",
                pool.usable, self.reserved, pool.slots
            );
            if pool.slots < n {
                let reason = if pool.usable < n * t {
                    "insufficient_blocks"
                } else {
                    "fragmentation"
                };
                reportln!(
                    "placement=impossible {key} {capacity} missing_tables={} reason={reason}",
                    n - pool.slots
                )?;
                continue;
            }
            let dest = if let Some((request, required)) = attempt {
                self.compact(pool, separate, request, required, &key)?
            } else {
                let mut dest = self.place(pool, strategy)?;
                if let Some(request) = journal {
                    self.coordinate(&mut dest, strategy, t, request, &key)?;
                }
                dest
            };
            let a = self.audit(&dest, t, separate)?;
            let same = self.stationary(&dest, t, rank)?;
            reportln!(
                "placement=found {key} {capacity} reused={} allocate={} release={} free_blocks_before_release={} free_blocks_after={} changed_bitmaps={} uninit_touched={} starts_kept={} outside_flex={} crossings={} same_address={} changed_address={}",
                a.reused,
                a.allocated,
                a.released,
                self.free - self.reserved - a.allocated,
                self.free - a.allocated + a.released,
                a.changed,
                a.uninit,
                a.kept,
                a.outside,
                a.crossing,
                same,
                used - c.above - same
            )?;
            if verbose {
                use std::io::{BufWriter, Write};
                let mut out = BufWriter::new(crate::output::stdout()?);
                for (g, &x) in dest.iter().enumerate() {
                    let old = self.old.get(g)?;
                    let d = &a.groups[g];
                    writeln!(
                        out,
                        "table {key} group={g} old={}..{} new={x}..{}",
                        old.start,
                        old.start + self.old_len,
                        x + t
                    )
                    .map_err(crate::output::error)?;
                    writeln!(out,"physical {key} group={g} allocate={} release={} free_blocks_after={} block_uninit={}",d.allocate,d.release,u64::from(old.free)-d.allocate+d.release,old.uninit).map_err(crate::output::error)?;
                }
                out.flush().map_err(crate::output::error)?;
            }
            // Do not retain the per-physical-group deltas during assignment.
            drop(a);
            if let Some(planner) = planner {
                let plans = planner.report(c, &dest, &key)?;
                for (policy, (previous, plan)) in ["hybrid", "full"]
                    .into_iter()
                    .zip(results.iter_mut().zip(plans))
                {
                    if let Some(plan) = plan {
                        *previous = previous.merge(plan.fit);
                        if journal.is_some() {
                            comparison.add(strategy, policy, plan);
                        }
                    }
                }
                // The analyzer needs every alternative. A converter with
                // a fixed reservation only needs the selected projection.
                #[cfg(any(test, feature = "converter"))]
                if crate::journal::merge::projection_complete() {
                    break;
                }
            }
        }
        Ok(comparison)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brute(mask: u32, t: u64) -> u64 {
        if mask == 0 {
            return 0;
        }
        let run = (1 << t) - 1;
        let skip = brute(mask >> 1, t);
        if mask & run == run {
            skip.max(1 + brute(mask >> t, t))
        } else {
            skip
        }
    }

    #[test]
    fn all_small_maps() {
        for mask in 0..512u32 {
            let parts: Vec<_> = (1..=9)
                .filter(|i| mask & (1 << (i - 1)) != 0)
                .map(|x| Part {
                    start: x,
                    end: x + 1,
                    table: x % 3 == 0,
                })
                .collect();
            for separate in [false, true] {
                let allowed = if separate { mask & !0b100100100 } else { mask };
                for t in 1..=4 {
                    let max = brute(allowed, t);
                    assert_eq!(Pool::new(&parts, t, separate).slots, max);
                    for n in 1..=max {
                        for x in 0..=11 {
                            let mut pool = Pool::new(&parts, t, separate);
                            let mut free = allowed;
                            for left in (1..=n).rev() {
                                let bits = (1 << t) - 1;
                                let expected = (1..=9)
                                    .filter(|y| {
                                        let span = bits << (y - 1);
                                        free & span == span && brute(free ^ span, t) >= left - 1
                                    })
                                    .min_by_key(|&y| (u64::abs_diff(x, y), y))
                                    .unwrap();
                                let chosen = pool.nearest(x, left).unwrap();
                                assert_eq!(chosen, expected, "mask={mask} t={t} n={n} x={x}");
                                free ^= bits << (chosen - 1);
                                assert_eq!(pool.slots, brute(free, t));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn skip_destructive_split_and_break_ties_by_address() {
        let mut pool = Pool::new(
            &[Part {
                start: 1,
                end: 9,
                table: false,
            }],
            4,
            false,
        );
        assert!(!pool.take(3, 2).unwrap());
        assert_eq!(pool.nearest(3, 2).unwrap(), 1);
        assert_eq!(pool.nearest(3, 1).unwrap(), 5);
    }

    #[test]
    fn check_physical_deltas_and_exclusions() {
        let space = Space {
            work: None,
            blocks: 14,
            bpg: 8,
            flex: 1,
            old_len: 2,
            free: 5,
            reserved: 1,
            old: Index::Ram(vec![
                Group {
                    start: 2,
                    free: 3,
                    uninit: false,
                },
                Group {
                    start: 10,
                    free: 2,
                    uninit: true,
                },
            ]),
            parts: Index::Ram(vec![
                Part {
                    start: 2,
                    end: 4,
                    table: true,
                },
                Part {
                    start: 6,
                    end: 9,
                    table: false,
                },
                Part {
                    start: 10,
                    end: 12,
                    table: true,
                },
                Part {
                    start: 12,
                    end: 13,
                    table: false,
                },
            ]),
        };
        let a = space.audit(&[6, 10], 3, false).unwrap();
        assert_eq!((a.allocated, a.released, a.reused), (4, 2, 2));
        assert_eq!((a.crossing, a.outside, a.uninit, a.changed), (1, 1, 1, 2));
        assert_eq!((a.groups[0].allocate, a.groups[0].release), (2, 2));
        assert_eq!((a.groups[1].allocate, a.groups[1].release), (2, 0));
        for (dest, separate) in [
            ([6, 10], true),
            ([6, 6], false),
            ([7, 10], false),
            ([6, 12], false),
        ] {
            assert!(space.audit(&dest, 3, separate).is_err());
        }
    }

    #[test]
    fn non_divisible_tables_with_discontinuous_sources() {
        let starts = [100, 228, 500, 700, 828, 956, 1084, 1212];
        let space = Space {
            work: None,
            blocks: 2000,
            bpg: 256,
            flex: 16,
            old_len: 128,
            free: 0,
            reserved: 0,
            old: Index::Ram(
                starts
                    .iter()
                    .map(|&start| Group {
                        start,
                        free: 0,
                        uninit: false,
                    })
                    .collect(),
            ),
            parts: Index::Ram(
                starts
                    .iter()
                    .map(|&x| Part {
                        start: x,
                        end: x + 128,
                        table: true,
                    })
                    .collect(),
            ),
        };
        for t in [32, 56, 128] {
            let dest = space
                .place(space.pool(t, false).unwrap(), Strategy::Preserve)
                .unwrap();
            let occupied: Vec<_> = (1..=8 * t * 16).filter(|i| i % 3 != 0).collect();
            let rank = |n| occupied.partition_point(|&i| i <= n) as u64;
            let same = occupied
                .iter()
                .filter(|&&i| {
                    let k = (i - 1) / 16;
                    dest[(k / t) as usize] + k % t == starts[(k / 128) as usize] + k % 128
                })
                .count() as u64;
            assert_eq!(space.stationary(&dest, t, |i| Ok(rank(i))).unwrap(), same);
            if t == 56 {
                assert!(same < rank(8 * t * 16));
            } else {
                assert_eq!(same, rank(8 * t * 16));
            }
        }
    }
}
