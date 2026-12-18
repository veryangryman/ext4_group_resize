// SPDX-License-Identifier: GPL-2.0-only
//! Select J before a target exists. The candidate must survive a second,
//! independent walk of physical claims. This mode never opens an index.
mod growth;
mod sizing;
mod tables;
use super::*;
use crate::geometry::{Candidate, check_ipg};
use crate::{ffi::Fs, image::Header, inventory::Inventory};
use std::{collections::BinaryHeap, fs::File};

// Both the read-only estimate and the live v5 recipe use this budget.
pub(crate) const MAX_MAP_MIB: usize = 64;
pub(crate) const DEFAULT_MAP_MIB: usize = MAX_MAP_MIB;

// Longest gaps first, then lowest address. Discarding short gaps may lose
// a feasible placement. It must never turn an unverified block into space.
struct Pool {
    heap: BinaryHeap<(Reverse<u64>, u64)>,
    limit: usize,
    seen: u64,
}
impl Pool {
    fn offer(&mut self, r: Area) {
        if r.is_empty() {
            return;
        }
        self.seen += 1;
        let item = (Reverse(size(&r)), r.start);
        if self.heap.len() < self.limit {
            self.heap.push(item);
        } else if let Some(mut worst) = self.heap.peek_mut()
            && item < *worst
        {
            *worst = item;
        }
    }
    fn ordered(self) -> Vec<Area> {
        let mut gaps: Vec<_> = self
            .heap
            .into_iter()
            .map(|(Reverse(len), x)| x..x + len)
            .collect();
        gaps.sort_unstable_by_key(|r| r.start);
        gaps
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Capacity {
    Manual(u64),
    Auto,
}

pub(crate) enum Request {
    Manual(u64, u64),
    Auto {
        ipg: u32,
        full: bool,
        run_limit: usize,
    },
}

pub(crate) struct Reservation {
    map_memory_mib: usize,
    bound: Option<sizing::Bound>,
    pub(super) layout: Layout,
    pub(super) slots: [u64; 2],
    pub(super) control: u64,
    claims: u64,
    total: u64,
    skipped: u64,
    gaps: u64,
    kept: usize,
}
impl Reservation {
    #[cfg(any(test, feature = "converter"))]
    pub(super) fn sort_limits(&self) -> (usize, usize, usize, bool) {
        self.bound.as_ref().unwrap().sort_limits()
    }

    pub(crate) fn report(&self) -> Result<()> {
        let mut out = std::io::BufWriter::new(crate::output::stdout()?);
        let key = "phase=bootstrap";
        writeln!(out, "bootstrap=candidate {key} format=5 grid=fifths control={} copy_blocks={} scratch_blocks={} map_entries={} map_blocks={} spare_blocks={} reserved_blocks={} owner_claims={} gaps={} kept_gaps={} skipped_uninit_blocks={} map_memory_mib={} target=unchecked",
            self.control, self.layout.lengths[0], self.layout.lengths[2], self.layout.rows.len(),
            size(&self.layout.fixed[0]), size(&self.layout.fixed[2]), self.total, self.claims, self.gaps, self.kept, self.skipped, self.map_memory_mib)
            .map_err(crate::output::error)?;
        if let Some(bound) = &self.bound {
            bound.report(&mut out)?;
        }
        self.layout.print(&mut out, key, self.slots)?;
        out.flush().map_err(crate::output::error)
    }
}

// Word-local fragments. free_ranges coalesces adjacent fragments across
// words and group boundaries, after validating the padding.
fn bit_runs(raw: &[u8], base: u64, mut emit: impl FnMut(Area) -> Result<()>) -> Result<()> {
    for (i, chunk) in raw.chunks_exact(8).enumerate() {
        let mut word = u64::from_le_bytes(chunk.try_into().unwrap());
        let offset = base + 64 * i as u64;
        while word != u64::MAX {
            let first = word.trailing_ones();
            let zeros = (word >> first).trailing_zeros();
            let end = (first + zeros).min(64);
            emit(offset + u64::from(first)..offset + u64::from(end))?;
            if end == 64 {
                break;
            }
            word |= (1 << end) - 1;
        }
    }
    Ok(())
}

#[derive(PartialEq)]
struct Scan {
    skipped: u64,
    ordered_tables: bool,
}

// Only placement failures may trigger the more expensive table survey.
// A bad bitmap, inconsistent accounting or I/O failure is always fatal.
enum Packing {
    Ready(Layout),
    Short(String),
}

fn free_ranges(
    fs: &mut Fs,
    h: &Header,
    mut emit: impl FnMut(&mut Fs, Area) -> Result<()>,
) -> Result<Scan> {
    let mut pending = 0..0;
    let mut append = |fs: &mut Fs, r: Area| -> Result<()> {
        if pending.end == r.start {
            pending.end = r.end;
        } else {
            if !pending.is_empty() {
                emit(fs, pending.clone())?;
            }
            pending = r;
        }
        Ok(())
    };
    let mut ordered_tables = true;
    let mut last = 0;
    let mut skipped = 0;
    let mut raw = [0; 4096];
    for g in 0..h.groups {
        let d = fs.group(g)?;
        ordered_tables &= last < d.table;
        last = d.table;
        let base = u64::from(g) * u64::from(h.bpg);
        let len = u64::from(h.bpg).min(h.blocks - base);
        let free = u64::from(d.free_blocks);
        if fs.block_bitmap(g, &mut raw)? {
            let byte = (len / 8) as usize;
            let bits = len % 8;
            let padding = &raw[byte..];
            if (!padding.is_empty() && padding[0] | ((1u8 << bits) - 1) != 255)
                || padding.iter().skip(1).any(|&b| b != 255)
                || 32768 - crate::geometry::count(&raw) != free
            {
                return Err(format!(
                    "group {g}: invalid block bitmap padding or free count"
                ));
            }
            if free > 0 {
                bit_runs(&raw, base, |r| append(fs, r))?;
            }
        } else if free > 0 {
            // Never read stale bitmap bytes. Without a physical index we
            // cannot locate extra flex_bg metadata from the count alone.
            if u64::from(d.prefix) + free == len {
                append(fs, base + u64::from(d.prefix)..base + len)?;
            } else {
                skipped += free;
            }
        }
    }
    if !pending.is_empty() {
        emit(fs, pending)?;
    }
    Ok(Scan {
        skipped,
        ordered_tables,
    })
}

pub(crate) fn select(
    file: &File,
    len: u64,
    h: &Header,
    request: Request,
    memory: usize,
    mut excluded: Vec<Area>,
) -> Result<Reservation> {
    if !len.is_multiple_of(BLOCK)
        || !(1 << 20..=MAX_MAP_MIB << 20).contains(&memory)
        || h.creator_os != 0
    {
        return Err("invalid bootstrap geometry or capacities".into());
    }
    if let Request::Auto { ipg, full, .. } = request {
        check_ipg(ipg)?;
        if full && h.stable {
            return Err("stable_inodes forbids full reorganization".into());
        }
        if !full && ipg == h.ipg {
            return Err("bootstrap at current density requires full".into());
        }
    }
    excluded.sort_unstable_by_key(|r| r.start);
    if excluded.iter().any(|r| r.is_empty() || r.end > h.blocks)
        || excluded.windows(2).any(|w| w[0].end > w[1].start)
    {
        return Err("invalid or overlapping bootstrap exclusions".into());
    }
    let mut fs = Fs::open(file, h.blocks, h.groups, h.ipg)?;
    // Reserve room for the heap, ordered gaps, packing/repacking and
    // verification arrays, plus the scan histogram and resize GDT copies.
    let limit = interval_limit(memory);
    if excluded.len() > limit {
        return Err("bootstrap exclusion count exceeds map budget".into());
    }
    let mut body = Pool {
        heap: BinaryHeap::new(),
        limit,
        seen: 0,
    };
    let mut probes = Grid::V5.positions(len / BLOCK).peekable();
    let mut slots = [0; 2];
    let mut cuts = excluded.iter().peekable();
    let mut withheld = 0;
    let mut consider = |mut gap: Area| {
        while probes.peek().is_some_and(|&x| x + 2 <= gap.start) {
            probes.next();
        }
        while let Some(&x) = probes.peek().filter(|&&x| x < gap.end) {
            if gap.start <= x && x + 2 <= gap.end {
                if slots[0] == 0 {
                    slots[0] = x;
                }
                slots[1] = x;
            }
            body.offer(gap.start..x);
            gap.start = x + 2;
            if gap.start > gap.end {
                break; // also protect a second block in the next gap
            }
            probes.next();
        }
        body.offer(gap);
    };
    let scan = free_ranges(&mut fs, h, |_, mut r| {
        while let Some(cut) = cuts.peek().filter(|c| c.start < r.end) {
            if cut.start > r.start {
                consider(r.start..cut.start);
            }
            withheld += r.end.min(cut.end).saturating_sub(r.start.max(cut.start));
            r.start = r.start.max(cut.end);
            if cut.end > r.end {
                break;
            }
            cuts.next();
        }
        if !r.is_empty() {
            consider(r);
        }
        Ok(())
    })?;
    let skipped = scan.skipped;
    if withheld != blocks(&excluded) {
        return Err("bootstrap exclusion outside known free ranges".into());
    }
    if slots[0] == slots[1] {
        return Err(format!(
            "bootstrap grid_positions: skipped_uninit_blocks={skipped}"
        ));
    }
    let gaps = body.seen;
    let available = body.ordered();
    let kept = available.len();
    // Auto needs owner counts before packing. Check the entire retained
    // pool once; Layout::verify later proves the result is a subset.
    let source = growth::Source {
        free: &available,
        excluded: &excluded,
        slots,
        scan,
        memory,
    };
    let pack = |fs: &mut Fs, copy: u64, scratch: u64| -> Result<Packing> {
        if copy > h.blocks || scratch > h.blocks || copy == 0 || scratch < 2 {
            return Ok(Packing::Short(format!(
                "invalid bootstrap capacities: copy_blocks={copy} scratch_blocks={scratch}"
            )));
        }
        let layout = match Layout::build(&available, [copy, copy, scratch]) {
            Ok(layout) => layout,
            Err((reason, _)) => {
                return Ok(Packing::Short(format!(
                    "bootstrap {reason}: gaps={gaps} kept_gaps={kept} skipped_uninit_blocks={skipped} copy_blocks={copy} scratch_blocks={scratch} map_memory_mib={} candidate_blocks={}",
                    memory >> 20,
                    blocks(&available)
                )));
            }
        };
        if let Request::Auto { ipg, .. } = request
            && ipg > h.ipg
        {
            return source.check(fs, h, ipg, layout);
        }
        Ok(Packing::Ready(layout))
    };
    let mut audit = None;
    let mut bound = None;
    let layout = match request {
        Request::Manual(d, s) => match pack(&mut fs, d, s)? {
            Packing::Ready(layout) => layout,
            Packing::Short(reason) => return Err(reason),
        },
        Request::Auto {
            ipg,
            full,
            run_limit,
        } => {
            let mut ranges = available.clone();
            ranges.extend(slots.map(|x| x..x + 2));
            ranges.extend(excluded.iter().cloned());
            let mut c = Candidate::new(ipg, h.groups, h.groups.into());
            let (control, counts, scan) =
                Inventory::check_reservation(&mut fs, h, ranges, std::slice::from_mut(&mut c))?;
            // One gap can be split between D0, D1 and S. There are also
            // two slots, both maps and R. Each cut adds at most one gap.
            let cuts = kept + 2 + 5 + excluded.len();
            let mut estimate =
                sizing::Bound::new(h, &c, full, &counts, &scan, cuts, (memory, run_limit))?;
            let layout = match pack(&mut fs, estimate.copy, estimate.scratch)? {
                Packing::Ready(layout) => layout,
                Packing::Short(first) => {
                    // Two header pairs and any net table growth must
                    // fit alongside the body even with perfect packing.
                    let growth = u64::from(h.groups) * u64::from(ipg.saturating_sub(h.ipg) / 16);
                    let budget = h.free_blocks.saturating_sub(blocks(&excluded) + 4 + growth);
                    let room = blocks(&available).min(budget);
                    if !estimate.refine(file, &mut fs, h, &c, scan.used, room)? {
                        return Err(first);
                    }
                    match pack(&mut fs, estimate.copy, estimate.scratch)? {
                        Packing::Ready(layout) => layout,
                        Packing::Short(last) => {
                            return Err(format!("{first}; after table scan: {last}"));
                        }
                    }
                }
            };
            bound = Some(estimate);
            audit = Some((control, counts.claims));
            layout
        }
    };
    let total = layout.verify(&available)?;
    drop(available);
    // Recheck the finished layout independently of the candidate sweep.
    // A probe may straddle a bitmap boundary or an excluded region.
    let mut ranges = Vec::with_capacity(layout.rows.len() + 5 + excluded.len());
    ranges.extend(layout.fixed.iter().cloned());
    ranges.extend(layout.rows.iter().map(|r| r.area.clone()));
    ranges.sort_unstable_by_key(|r| r.start);
    let mut body = ranges.iter().peekable();
    let mut found = 0;
    for x in Grid::V5.positions(len / BLOCK) {
        while body.peek().is_some_and(|r| r.end <= x) {
            body.next();
        }
        if body.peek().is_some_and(|r| r.start < x + 2) {
            return Err("bootstrap body overlaps a grid position".into());
        }
        found += usize::from(slots.contains(&x));
    }
    ranges.extend(slots.map(|x| x..x + 2));
    if found != 2 || blocks(&ranges) != total {
        return Err("inconsistent bootstrap length".into());
    }
    let (control, claims) = if let Some(result) = audit {
        result
    } else {
        ranges.extend(excluded);
        let (control, counts, _) = Inventory::check_reservation(&mut fs, h, ranges, &mut [])?;
        (control, counts.claims)
    };
    Ok(Reservation {
        map_memory_mib: memory >> 20,
        bound,
        layout,
        slots,
        control,
        claims,
        total,
        skipped,
        gaps,
        kept,
    })
}

fn interval_limit(memory: usize) -> usize {
    memory / 512
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_grid_capacity_for_minimal_table_reservation() {
        // Geometry from DESIGN.md. Give the pool every block of ext4
        // except the probe pairs, even blocks actually owned by ext4.
        let volume = 75_198_509_434;
        let fs = 64_455_865_210;
        let groups = crate::geometry::groups(fs, 32768);
        let available = |mib| {
            let mut pool = Pool {
                heap: BinaryHeap::new(),
                limit: interval_limit(mib << 20),
                seen: 0,
            };
            let mut start = 0;
            for x in Grid::V5.positions(volume).take_while(|&x| x < fs) {
                pool.offer(start..x);
                start = x + 2;
            }
            pool.offer(start..fs);
            pool.ordered()
        };
        let small = available(1usize);
        assert_eq!(blocks(&small), 322_119_680);
        for (ipg, mib) in [(512, 2), (896, 3)] {
            // Shrink only. Omit all but target tables and two bitmaps
            // per group, no moves, no merge checkpoints, S >= D + 2.
            let rows = groups * (ipg / 16 + 2);
            let (_, d) = plan_size(rows, rows, 0);
            let streams = [d, d, d + 2];
            assert!(matches!(
                Layout::build(&small, streams),
                Err(("capacity", _))
            ));
            let larger = available(mib);
            let layout = Layout::build(&larger, streams).unwrap();
            layout.verify(&larger).unwrap();
        }
    }

    #[test]
    fn word_fragments_match_each_free_bit() {
        for mask in 0..=u16::MAX {
            let word = (u64::from(mask) * 0x0001_0001_0001_0001).rotate_left(5);
            let mut seen = 0u64;
            let base = 1u64 << 36;
            bit_runs(&word.to_le_bytes(), base, |r| {
                assert!(r.start >= base && r.end <= base + 64 && !r.is_empty());
                for bit in r {
                    let flag = 1u64 << (bit - base);
                    assert_eq!(seen & flag, 0);
                    seen |= flag;
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(seen, !word);
        }
    }

    #[test]
    fn bounded_pool_matches_full_sort() {
        for limit in 1..=30 {
            let mut pool = Pool {
                heap: BinaryHeap::new(),
                limit,
                seen: 0,
            };
            let mut all = Vec::new();
            for x in 0..100 {
                let r = x * 16..x * 16 + ((x * 13) % 15);
                pool.offer(r.clone());
                assert!(pool.heap.len() <= limit);
                if !r.is_empty() {
                    all.push(r);
                }
            }
            all.sort_by_key(|r| (Reverse(size(r)), r.start));
            all.truncate(limit);
            all.sort_by_key(|r| r.start);
            assert_eq!(pool.ordered(), all);
        }
    }
}
