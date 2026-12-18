// SPDX-License-Identifier: GPL-2.0-only
//! Read-only, per-layout reservation of the draft v5 converter journal.
//! Writing is isolated in v5 and requires tests or the converter feature.
pub(crate) mod bootstrap;
pub(crate) mod budget;
mod disk;
mod pool;
#[cfg(any(test, feature = "converter"))]
#[cfg_attr(not(test), allow(dead_code))]
mod v5;
#[cfg(any(test, e4gr_v6))]
#[cfg_attr(not(test), allow(dead_code))]
mod v6;
use crate::{Result, geometry::BLOCK, image::Grid, inventory::Checked};
use pool::Pool;
pub(crate) use pool::{Probes, difference};
use std::{cmp::Reverse, io::Write, ops::Range};
#[cfg(feature = "converter")]
pub use v5::cli::converter_main;
#[cfg(any(test, feature = "converter"))]
pub(crate) use v5::merge;
#[cfg(test)]
pub(crate) use v6::indexes;

type Area = Range<u64>;
const ROWS: u64 = 128;
const SPARES: u64 = 256;

// Draft v5, logical length only. No PREPARED plan for an empty W.
pub fn plan_size(writes: u64, undo: u64, pairs: u64) -> (u64, u64) {
    if writes == 0 {
        return (0, 0);
    }
    let index = 1 + writes.div_ceil(46) + pairs.div_ceil(512);
    (index, index + writes + undo)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    pub writes: u64,
    pub undo: u64,
    pub moves: u64,
}

impl Work {
    pub fn size(self) -> (u64, u64) {
        plan_size(self.writes, self.undo, self.moves)
    }
}

/// Feedback for table placement. A grid or signature failure is not a
/// shortage of space for the streams and must not trigger compaction.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Fit {
    #[default]
    Other,
    Fits {
        work: Work,
        reserved: u64,
        spare: u64,
    },
    Retry {
        reason: &'static str,
        map_blocks: u64,
    },
}

impl Fit {
    // Merge results for one policy and one class of table placements.
    pub fn merge(self, next: Self) -> Self {
        match (self, next) {
            (ok @ Self::Fits { .. }, _) | (_, ok @ Self::Fits { .. }) => ok,
            (Self::Other, _) => next,
            (Self::Retry { map_blocks: a, .. }, Self::Retry { map_blocks: b, .. }) if b > a => next,
            _ => self,
        }
    }
}

pub struct Request {
    fs: u64,
    volume: u64,
    selected: Grid,
    source: Pool,
    choice: Option<Grid>,
    fifths_free: usize,
    quarters_free: Option<usize>,
    thirds_free: Option<usize>,

    scratch: u64,
    tail: Option<Area>,
    excluded: Vec<Area>,
    verbose: bool,
}

pub struct Inputs<'a, I, T> {
    pub map: &'a Checked,
    pub tables: T,
    pub table_len: u64,
    pub common_free: u64,
    pub writes: I,
    pub collision: Option<u64>,
    pub control: u64,
}

struct Summary {
    a: u64,
    entries: usize,
    maps: u64,
    spare: u64,
    total: u64,
}
type Attempt<T> = std::result::Result<T, (&'static str, u64)>;

fn size(r: &Area) -> u64 {
    r.end - r.start
}
fn blocks(ranges: &[Area]) -> u64 {
    ranges.iter().map(size).sum()
}

// Input and exclusions are physically ordered. Adjacent and overlapping
// exclusions are allowed (notably multiple references to one xattr block).
#[cfg(test)]
fn subtract(
    areas: impl IntoIterator<Item = Area>,
    cuts: impl IntoIterator<Item = Area>,
) -> Vec<Area> {
    let mut free = Vec::new();
    let mut cuts = cuts.into_iter().peekable();
    for mut area in areas {
        while let Some(cut) = cuts.peek() {
            if cut.start >= area.end {
                break;
            }
            if cut.start > area.start {
                free.push(area.start..cut.start);
            }
            area.start = area.start.max(cut.end);
            if cut.end > area.end {
                break;
            }
            cuts.next();
        }
        if !area.is_empty() {
            free.push(area);
        }
    }
    free
}

fn contains(areas: &[Area], r: &Area) -> bool {
    let i = areas.partition_point(|a| a.end <= r.start);
    !r.is_empty()
        && areas
            .get(i)
            .is_some_and(|a| a.start <= r.start && r.end <= a.end)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Extent {
    stream: usize,
    offset: u64,
    area: Area,
}

#[derive(Debug)]
struct Layout {
    // Two physical maps and R. The four header blocks are checked separately.
    fixed: [Area; 3],
    rows: Vec<Extent>,
    lengths: [u64; 3],
}

fn take_smallest(pool: &mut [Area], len: u64) -> Option<Area> {
    let r = pool
        .iter_mut()
        .filter(|r| size(r) >= len)
        .min_by_key(|r| (size(r), r.start))?;
    let start = r.start;
    r.start += len;
    Some(start..r.start)
}

impl Layout {
    fn build(
        available: &[Area],
        lengths: [u64; 3],
    ) -> std::result::Result<Self, (&'static str, u64)> {
        let space = blocks(available);
        let body = lengths.iter().sum::<u64>();
        let mut m = 1;
        loop {
            if space < body + 2 * m + 1 {
                return Err(("capacity", m));
            }
            let mut pool = available.to_vec();
            let map0 = take_smallest(&mut pool, m).ok_or(("contiguous_maps", m))?;
            let map1 = take_smallest(&mut pool, m).ok_or(("contiguous_maps", m))?;
            let longest = pool.iter().map(size).max().unwrap_or(0);
            let spare = SPARES.min(longest).min(space - body - 2 * m);
            let reserve = take_smallest(&mut pool, spare).ok_or(("contiguous_spare", m))?;
            pool.retain(|a| !a.is_empty());
            pool.sort_unstable_by_key(|r| (Reverse(size(r)), r.start));
            let mut rows = Vec::new();
            let mut gaps = pool.into_iter().peekable();
            for (stream, &len) in lengths.iter().enumerate() {
                let mut offset = 0;
                while offset < len {
                    let gap = gaps.peek_mut().ok_or(("capacity", m))?;
                    let n = (len - offset).min(size(gap));
                    let area = gap.start..gap.start + n;
                    rows.push(Extent {
                        stream,
                        offset,
                        area,
                    });
                    gap.start += n;
                    offset += n;
                    if gap.is_empty() {
                        gaps.next();
                    }
                }
            }
            // M changes how the remaining runs fragment. Grow both maps
            // together, always restarting from the original free set.
            let needed = (rows.len() as u64).div_ceil(ROWS);
            if needed > m {
                m = needed;
                continue;
            }
            // v5 specifies exact map length. A different packing can have
            // fewer rows; split extents without changing any physical address.
            if needed < m {
                let mut extra = (m - 1) * ROWS + 1 - rows.len() as u64;
                let mut split = Vec::new();
                for mut row in rows {
                    while extra > 0 && size(&row.area) > 1 {
                        split.push(Extent {
                            stream: row.stream,
                            offset: row.offset,
                            area: row.area.start..row.area.start + 1,
                        });
                        row.offset += 1;
                        row.area.start += 1;
                        extra -= 1;
                    }
                    split.push(row);
                }
                rows = split;
            }
            return Ok(Self {
                fixed: [map0, map1, reserve],
                rows,
                lengths,
            });
        }
    }

    fn verify(&self, available: &[Area]) -> Result<u64> {
        let m = (self.rows.len() as u64).div_ceil(ROWS);
        if self.lengths[0] == 0
            || self.lengths[0] != self.lengths[1]
            || size(&self.fixed[0]) != m
            || size(&self.fixed[1]) != m
            || !(1..=SPARES).contains(&size(&self.fixed[2]))
        {
            return Err("invalid journal capacities".into());
        }
        let mut offsets = [0; 3];
        let mut previous = 0;
        for row in &self.rows {
            if row.stream < previous
                || row.stream >= 3
                || offsets[row.stream] != row.offset
                || row.area.is_empty()
            {
                return Err("invalid journal stream order or offset".into());
            }
            previous = row.stream;
            offsets[row.stream] += size(&row.area);
        }
        if offsets != self.lengths {
            return Err("incomplete journal streams".into());
        }
        let mut physical: Vec<_> = self
            .fixed
            .iter()
            .chain(self.rows.iter().map(|r| &r.area))
            .collect();
        physical.sort_unstable_by_key(|r| r.start);
        let mut end = 0;
        let mut total = 4;
        for r in physical {
            if r.start < end || !contains(available, r) {
                return Err(format!("invalid journal extent at {}", r.start));
            }
            total += size(r);
            end = r.end;
        }
        Ok(total)
    }

    fn print(&self, out: &mut impl Write, key: &str, slots: [u64; 2]) -> Result<()> {
        print_ranges(
            out,
            key,
            slots,
            &self.fixed,
            self.rows.iter().cloned().map(Ok),
        )
    }
}

fn print_ranges(
    out: &mut impl Write,
    key: &str,
    slots: [u64; 2],
    fixed: &[Area; 3],
    rows: impl Iterator<Item = Result<Extent>>,
) -> Result<()> {
    let mut emit = |kind: &str, offset: u64, area: &Area| {
        writeln!(
            out,
            "journal_range {key} kind={kind} offset={offset} start={} end={}",
            area.start, area.end
        )
        .map_err(crate::output::error)
    };
    for (kind, x) in ["A", "B"].into_iter().zip(slots) {
        emit(kind, 0, &(x..x + 2))?;
    }
    for (kind, r) in ["map0", "map1", "R"].into_iter().zip(fixed) {
        emit(kind, 0, r)?;
    }
    for row in rows {
        let r = row?;
        emit(["D0", "D1", "S"][r.stream], r.offset, &r.area)?;
    }
    Ok(())
}

impl Request {
    pub fn new(
        len: u64,
        fs: u64,
        scratch: u64,
        tail: Option<Area>,
        mut excluded: Vec<Area>,
        verbose: bool,
    ) -> Result<Self> {
        if !len.is_multiple_of(BLOCK) {
            return Err("journal v5 requires a whole number of 4096-byte blocks".into());
        }
        let volume = len / BLOCK;
        if tail
            .as_ref()
            .is_some_and(|r| r.is_empty() || r.start < fs || r.end > volume)
        {
            return Err("journal tail must lie beyond ext4 within the image".into());
        }
        if scratch > u64::MAX / BLOCK {
            return Err("scratch byte size overflow".into());
        }
        excluded.sort_unstable_by_key(|r| r.start);
        Ok(Self {
            fs,
            volume,
            selected: Grid::V5,
            choice: Some(Grid::V5),
            source: Pool::default(),
            fifths_free: 0,
            quarters_free: None,
            thirds_free: None,

            scratch,
            tail,
            excluded,
            verbose,
        })
    }

    pub(crate) fn probes(&self) -> Probes {
        Probes::new(self.volume, self.choice)
    }
    pub fn select(&mut self, map: &Checked, choice: Option<Grid>) -> Result<()> {
        self.choice = choice;
        let unclaimed = difference(
            std::iter::once(Ok(0..self.fs)),
            map.ranges().map(|row| row.map(|(a, b, _)| a..b)),
        );
        self.source = Pool::collect(
            map.workspace(),
            difference(unclaimed, self.excluded.iter().cloned().map(Ok))
                .chain(self.tail.clone().map(Ok)),
        )?;
        let count = |grid| {
            self.source
                .eligible(grid, self.volume)
                .try_fold(0usize, |n, r| r.map(|_| n + 1))
        };
        let probes = self.probes();
        self.fifths_free = count(Grid::V5)?;
        let optional = |grid| probes.includes(grid).then(|| count(grid)).transpose();
        self.quarters_free = optional(Grid::Quarters)?;
        self.thirds_free = optional(Grid::Thirds)?;
        // Only the explicitly requested legacy simulation may switch grids.
        self.selected = choice.unwrap_or_else(|| {
            if self.quarters_free < Some(2) && self.thirds_free >= Some(2) {
                Grid::Thirds
            } else {
                Grid::Quarters
            }
        });
        Ok(())
    }

    pub fn describe(&self) -> crate::Result<()> {
        let show =
            |count: Option<usize>| count.map_or_else(|| "unchecked".into(), |n| n.to_string());
        reportln!(
            "journal_grid requested={} selected={} quarters_free={} thirds_free={} fifths_free={} protected_pairs={}",
            self.choice.map_or("auto", Grid::name),
            self.selected.name(),
            show(self.quarters_free),
            show(self.thirds_free),
            self.fifths_free,
            self.probes().positions().count()
        )
    }

    pub fn candidates(&self) -> impl Iterator<Item = Result<u64>> + '_ {
        self.source.eligible(self.selected, self.volume)
    }
    pub fn body_areas(&self) -> impl Iterator<Item = Result<Area>> + '_ {
        difference(
            self.source.iter(),
            self.probes().positions().map(|x| Ok(x..x + 2)),
        )
    }

    // At a different IPG all fresh table blocks and at least the primary
    // superblock are written. Count that superblock once more for undo.
    // Deliberately ignore fragmentation, backups and any additional rewrites.
    pub fn retry_bounds(&self, free: u64, fresh: u64, pairs: u64) -> (u64, u64) {
        let (_, d) = plan_size(fresh + 1, 1, pairs);
        let minimum = fresh + 4 + 2 + 1 + 2 * d + self.scratch;
        (minimum, free + self.tail.as_ref().map_or(0, size))
    }

    pub fn report(
        &self,
        out: &mut impl Write,
        key: &str,
        work: Work,
        input: Inputs<'_, impl Iterator<Item = Result<Area>> + Clone, impl Iterator<Item = u64>>,
    ) -> Result<Fit> {
        let (_, plan) = work.size();
        if plan == 0 && self.scratch == 0 {
            writeln!(out, "journal_space=not_needed {key} reserved_blocks=0")
                .map_err(crate::output::error)?;
            return Ok(Fit::Fits {
                work,
                reserved: 0,
                spare: 0,
            });
        }
        let control = input.control;
        let w = input.map.workspace();
        if control >= self.fs {
            return Err("journal control block outside ext4".into());
        }
        // Check all writes, including those after the last free extent.
        for r in input.writes.clone() {
            if r?.contains(&control) {
                return Err("journal control block is in W".into());
            }
        }
        let free = Pool::collect(w, difference(self.source.iter(), input.writes))?;
        if free.blocks + blocks(&self.excluded)
            != input.common_free + self.tail.as_ref().map_or(0, size)
        {
            return Err("journal free space disagrees with table allocation".into());
        }
        // Check table addresses independently of W. The caller reuses the
        // physical order already checked by the virtual table builder.
        let mut tables = input.tables.peekable();
        for area in free.iter() {
            let r = area?;
            if r.contains(&control) {
                return Err("journal control block not allocated".into());
            }
            while tables
                .peek()
                .is_some_and(|&x| x + input.table_len <= r.start)
            {
                tables.next();
            }
            if let Some(&start) = tables.peek()
                && start < r.end
            {
                return Err(format!(
                    "journal free space includes target table at {start}"
                ));
            }
        }
        let mut first = None;
        let mut first_tail = None;
        let mut last = 0;
        let mut count = 0u64;
        for x in free.eligible(self.selected, self.volume) {
            let x = x?;
            first.get_or_insert(x);
            if x >= self.fs {
                first_tail.get_or_insert(x);
            }
            last = x;
            count += 1;
        }
        let pool = Pool::collect(
            w,
            difference(free.iter(), self.probes().positions().map(|x| Ok(x..x + 2))),
        )?;
        drop(free);
        let space = pool.blocks;
        // Even a PLANNING-only cancellation requires two nonempty streams.
        let d = plan.max(1);
        let minimum = 4 + 2 + 1 + 2 * d + self.scratch;
        let purpose = if plan == 0 {
            "planning_only"
        } else {
            "conversion"
        };
        let info = format!(
            "{key} purpose={purpose} format=5 grid={} positions={count} body_pool_blocks={space} tail_blocks={} scratch_blocks={} copy_blocks={d} min_blocks={minimum}",
            self.selected.name(),
            self.tail.as_ref().map_or(0, size),
            self.scratch
        );
        let fail = |out: &mut dyn Write, reason: &str| {
            writeln!(out, "journal_space=not_found {info} reason={reason}")
                .map_err(crate::output::error)
        };
        if let Some(b) = input.collision {
            fail(out, &format!("signature_collision block={b}"))?;
            return Ok(Fit::Other);
        }
        let Some(mut a) = first.filter(|&x| x + 1 < last) else {
            fail(out, "grid_positions")?;
            return Ok(Fit::Other);
        };
        let lengths = [d, d, self.scratch];
        let tail_position = first_tail.filter(|&x| x + 1 < last);
        let report = if let Some(w) = w {
            disk::place(
                w,
                &pool,
                lengths,
                self,
                (tail_position, [a, last]),
                out,
                key,
            )?
        } else {
            let areas = pool.iter().collect::<Result<Vec<_>>>()?;
            match Layout::build(&areas, lengths) {
                Err(e) => Err(e),
                Ok(mut layout) => {
                    if let Some(t) = tail_position
                        && let Ok(tail) = Layout::build(
                            &areas[areas.partition_point(|r| r.start < self.fs)..],
                            lengths,
                        )
                        && size(&tail.fixed[2]) >= size(&layout.fixed[2])
                    {
                        a = t;
                        layout = tail;
                    }
                    let total = layout.verify(&areas)?;
                    if self.verbose {
                        layout.print(out, key, [a, last])?;
                    }
                    Ok(Summary {
                        a,
                        entries: layout.rows.len(),
                        maps: size(&layout.fixed[0]),
                        spare: size(&layout.fixed[2]),
                        total,
                    })
                }
            }
        };
        let Summary {
            a,
            entries,
            maps,
            spare,
            total,
        } = match report {
            Ok(r) => r,
            Err((reason, map_blocks)) => {
                fail(out, &format!("{reason} attempted_map_blocks={map_blocks}"))?;
                return Ok(Fit::Retry { reason, map_blocks });
            }
        };
        writeln!(out,"journal_space=found {info} a={a} b={last} control={control} map_entries={entries} map_blocks={maps} spare_blocks={spare} reserved_blocks={total} reserved_bytes={}",total*BLOCK).map_err(crate::output::error)?;
        Ok(Fit::Fits {
            work,
            reserved: total,
            spare,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_windows_and_target_signatures() {
        assert_eq!(
            Grid::V5.positions(262144 + 128).collect::<Vec<_>>(),
            [25, 102, 52556, 209843]
        );
        assert_eq!(
            Grid::Quarters.positions(262144 + 128).collect::<Vec<_>>(),
            [32, 96, 65664, 196736]
        );
        assert_eq!(
            Grid::Thirds.positions(262144 + 128).collect::<Vec<_>>(),
            [42, 85, 87509, 174890]
        );
        for grid in [Grid::V5, Grid::Thirds, Grid::Quarters] {
            assert_eq!(grid.positions(75198509434).count(), 573720);
            assert_eq!(grid.positions(2 * 75198509434).count(), 1147440);
            for volume in 0..128 {
                let probes = grid.positions(volume).collect::<Vec<_>>();
                assert!(probes.iter().all(|&x| x > 0 && x + 1 < volume));
                assert!(probes.windows(2).all(|p| p[0] + 1 < p[1]));
                let full = grid.positions(volume + 262144).collect::<Vec<_>>();
                assert_eq!(&full[..full.len() - 2], probes);
                assert_eq!(full.len(), probes.len() + 2);
            }
        }
        let r = Request::new(BLOCK * 128, 128, 0, None, vec![], false).unwrap();
        assert_eq!(
            [24, 27, 101, 104]
                .into_iter()
                .find(|&b| r.probes().contains(b)),
            None
        );
        for b in [25, 26, 102, 103] {
            assert!(r.probes().contains(b));
        }
    }

    #[test]
    fn interval_difference_with_shared_claims_and_partial_pairs() {
        let free = subtract(
            [1..10, 11..20, 23..24, 29..32],
            [0..2, 3..5, 3..5, 7..12, 12..13, 14..30],
        );
        assert_eq!(free, [2..3, 5..7, 13..14, 30..32]);
        assert!(!contains(&free, &(2..4)));
        assert!(contains(&free, &(30..32)));
    }

    #[test]
    fn retry_bound_counts_only_explicit_tail_and_crosses_index_pages() {
        let r = Request::new(BLOCK * 300, 200, 8, Some(230..240), vec![], false).unwrap();
        // 45 fresh blocks plus the superblock exactly fill one index page.
        // 512 mandatory pairs fill another. Each copy needs 3 + 46 + 1 blocks.
        assert_eq!(r.retry_bounds(150, 45, 512), (160, 160));
        assert_eq!(r.retry_bounds(150, 46, 513), (167, 160));
        let no_tail = Request::new(BLOCK * 300, 200, 8, None, vec![], false).unwrap();
        assert_eq!(no_tail.retry_bounds(150, 45, 512), (160, 150));
    }

    #[test]
    fn exact_minimum_and_fragmented_maps() {
        let singletons: Vec<_> = (1..=140).map(|i| 2 * i..2 * i + 1).collect();
        let j = Layout::build(&singletons[..131], [64, 64, 0]).unwrap();
        assert_eq!(j.verify(&singletons).unwrap(), 135);
        assert_eq!(size(&j.fixed[2]), 1);
        assert_eq!(
            Layout::build(&singletons[..130], [64, 64, 0]).unwrap_err(),
            ("capacity", 1)
        );
        assert_eq!(
            Layout::build(&singletons, [64, 64, 1]).unwrap_err(),
            ("contiguous_maps", 2)
        );
        let mut available = singletons[..131].to_vec();
        available.extend([400..402, 500..502]);
        let j = Layout::build(&available, [64, 64, 1]).unwrap();
        assert_eq!(j.verify(&available).unwrap(), 137);
        assert_eq!(j.rows.len(), 128);
        let j = Layout::build(&available, [64, 64, 2]).unwrap();
        assert_eq!(j.verify(&available).unwrap(), 139);
        assert_eq!(j.rows.len(), 130);
        assert_eq!(j.fixed, [400..402, 500..502, 2..3]);
    }

    #[test]
    fn reject_overlap_gaps_and_wrong_stream_lengths() {
        let pool = [10..120, 150..500];
        let mut j = Layout::build(&pool, [50, 50, 12]).unwrap();
        assert_eq!(j.verify(&pool).unwrap(), 374);
        let original = j.rows[0].area.clone();
        j.rows[0].area = 10..60;
        assert!(j.verify(&pool).is_err());
        j.rows[0].area = 95..145;
        assert!(j.verify(&pool).is_err());
        j.rows[0].area = original;
        j.rows[0].offset = 1;
        assert!(j.verify(&pool).is_err());
        j.rows[0].offset = 0;
        j.rows[0].area.end -= 1;
        assert!(j.verify(&pool).is_err());
    }

    #[test]
    fn small_pools_match_per_block_capacity() {
        // For <128 body blocks both maps and the minimum R need just
        // one block each. Exhaust all fragmentation patterns.
        for mask in 0u32..1 << 12 {
            let areas = subtract(
                std::iter::once(0..12),
                (0..12).filter(|i| mask & (1 << i) == 0).map(|i| i..i + 1),
            );
            for d in 1..=5 {
                for s in 0..=2 {
                    let result = Layout::build(&areas, [d, d, s]);
                    let count = u64::from(mask.count_ones());
                    assert_eq!(result.is_ok(), count >= 2 * d + s + 3);
                    if let Ok(j) = result {
                        assert!(j.verify(&areas).unwrap() <= count + 4);
                    }
                }
            }
        }
    }
}
