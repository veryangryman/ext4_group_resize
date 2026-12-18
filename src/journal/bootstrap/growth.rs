// SPDX-License-Identifier: GPL-2.0-only
//! Keep a bootstrap candidate from consuming the only table-sized runs.
//! This is a necessary space check. The full owner and target checks still
//! run during PLANNING, with the final journal reservation excluded.
use super::*;

pub(super) struct Source<'a> {
    pub free: &'a [Area],
    pub excluded: &'a [Area],
    pub slots: [u64; 2],
    pub scan: Scan,
    pub memory: usize,
}

// The usual ordered descriptors need only a cursor. For unordered flex_bg
// addresses, select the next smallest starts from the in-memory descriptors.
// Never allocate a list proportional to the group count or spill to disk.
struct Tables {
    groups: u32,
    emitted: u32,
    previous: u64,
    limit: usize,
    page: Vec<u64>,
}

impl Tables {
    fn new(groups: u32, limit: usize) -> Self {
        Self {
            groups,
            emitted: 0,
            previous: 0,
            limit,
            page: Vec::new(),
        }
    }

    fn next(&mut self, mut address: impl FnMut(u32) -> Result<u64>) -> Result<Option<u64>> {
        if self.emitted == self.groups {
            return Ok(None);
        }
        let start = if self.limit == 0 {
            address(self.emitted)?
        } else {
            if self.page.is_empty() {
                let mut heap = BinaryHeap::from(std::mem::take(&mut self.page));
                heap.try_reserve_exact(self.limit.min((self.groups - self.emitted) as usize))
                    .map_err(|_| "bootstrap table ordering memory")?;
                for g in 0..self.groups {
                    let start = address(g)?;
                    if start <= self.previous {
                        continue;
                    }
                    if heap.len() < self.limit {
                        heap.push(start);
                    } else if let Some(mut largest) = heap.peek_mut()
                        && start < *largest
                    {
                        *largest = start;
                    }
                }
                self.page = heap.into_vec();
                self.page.sort_unstable_by(|a, b| b.cmp(a));
            }
            self.page
                .pop()
                .ok_or("bootstrap missing or duplicate table")?
        };
        if start <= self.previous {
            return Err("bootstrap invalid table order".into());
        }
        self.previous = start;
        self.emitted += 1;
        Ok(Some(start))
    }
}

// Cuts and source runs arrive in physical order. Keep a cut that extends
// beyond the current run for the next call.
fn subtract_run<'a>(run: Area, cuts: &'a [Area]) -> impl Iterator<Item = Result<Area>> + 'a {
    let first = cuts.partition_point(|c| c.end <= run.start);
    difference(
        std::iter::once(Ok(run)),
        cuts[first..].iter().cloned().map(Ok),
    )
}

// Count whole tables after reserving J. Simultaneously prepare a retry
// by protecting the first 'need' slots before subtracting the body of J.
// Only the retained journal pool is copied. A protected prefix can trim
// or remove a gap, never split it and invalidate the scratch-page bound.
struct Sweep<'a> {
    width: u64,
    left: u64,
    slots: u64,
    common: &'a [Area],
    body: &'a [Area],
    pool: Vec<Area>,
    cursor: usize,
    pending: Area,
}

impl<'a> Sweep<'a> {
    fn new(width: u64, need: u64, common: &'a [Area], body: &'a [Area], free: &[Area]) -> Self {
        Self {
            width,
            left: need,
            slots: 0,
            common,
            body,
            pool: free.to_vec(),
            cursor: 0,
            pending: 0..0,
        }
    }

    fn scan(&mut self, fs: &mut Fs, h: &Header, initial: &Scan, memory: usize) -> Result<()> {
        let old_width = u64::from(h.ipg / 16);
        let limit = if initial.ordered_tables {
            0
        } else {
            memory / 4 / size_of::<u64>()
        };
        let mut tables = Tables::new(h.groups, limit);
        let mut next = tables.next(|g| Ok(fs.group(g)?.table))?;
        let mut before = |fs: &mut Fs, sweep: &mut Sweep, end: u64| -> Result<()> {
            while let Some(start) = next.filter(|&x| x < end) {
                if start > h.blocks || old_width > h.blocks - start {
                    return Err("bootstrap invalid table address".into());
                }
                sweep.push(start..start + old_width)?;
                next = tables.next(|g| Ok(fs.group(g)?.table))?;
            }
            Ok(())
        };
        let scan = free_ranges(fs, h, |fs, r| {
            before(fs, self, r.start)?;
            self.push(r)
        })?;
        before(fs, self, h.blocks)?;
        if next.is_some() || scan != *initial {
            return Err("bootstrap inconsistent table or bitmap scan".into());
        }
        self.flush()
    }

    fn push(&mut self, part: Area) -> Result<()> {
        if part.start < self.pending.end {
            return Err("bootstrap overlapping table or free space".into());
        }
        if part.start != self.pending.end {
            self.flush()?;
            self.pending.start = part.start;
        }
        self.pending.end = part.end;
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        for r in subtract_run(self.pending.clone(), self.common) {
            let r = r?;
            for gap in subtract_run(r.clone(), self.body) {
                self.slots += size(&gap?) / self.width;
            }
            let n = self.left.min(size(&r) / self.width);
            if n == 0 {
                continue;
            }
            self.left -= n;
            let end = r.start + n * self.width;
            while let Some(gap) = self.pool.get_mut(self.cursor) {
                if gap.start >= end {
                    break;
                }
                if gap.end > r.start {
                    if gap.start < r.start {
                        return Err("bootstrap split retry gap".into());
                    }
                    gap.start = end.min(gap.end);
                }
                self.cursor += 1;
            }
        }
        Ok(())
    }
}

impl Source<'_> {
    pub(super) fn check(
        &self,
        fs: &mut Fs,
        h: &Header,
        ipg: u32,
        layout: Layout,
    ) -> Result<Packing> {
        let width = u64::from(ipg / 16);
        let old_width = u64::from(h.ipg / 16);
        let need = u64::from(h.groups);
        let total = layout.verify(self.free)?;
        let usable = h
            .free_blocks
            .checked_sub(blocks(self.excluded) + total)
            .ok_or("bootstrap free block count")?
            + need * old_width;
        let required = need * width;
        let mut body = layout.fixed.to_vec();
        body.extend(layout.rows.iter().map(|r| r.area.clone()));
        body.sort_unstable_by_key(|r| r.start);

        // If the retained gaps alone suffice, avoid a second bitmap pass.
        let mut known = 0;
        for gap in difference(
            self.free.iter().cloned().map(Ok),
            body.iter().cloned().map(Ok),
        ) {
            known += size(&gap?) / width;
            if known >= need && usable >= required {
                return Ok(Packing::Ready(layout));
            }
        }

        // All free blocks outside the retained pool are eligible for tables,
        // including unused grid positions. Both actual slot pairs stay fixed.
        let mut common = self.excluded.to_vec();
        common.extend(self.slots.map(|x| x..x + 2));
        common.sort_unstable_by_key(|r| r.start);
        let mut sweep = Sweep::new(width, need, &common, &body, self.free);
        sweep.scan(fs, h, &self.scan, self.memory)?;
        // Only unknown BLOCK_UNINIT addresses remain. Each extra block can
        // increase the slot count by at most one, even as a bridge.
        let upper = sweep.slots + self.scan.skipped;
        if usable >= required && upper >= need {
            return Ok(Packing::Ready(layout));
        }
        if sweep.left == 0 {
            sweep.pool.retain(|r| !r.is_empty());
            if let Ok(candidate) = Layout::build(&sweep.pool, layout.lengths) {
                candidate.verify(&sweep.pool)?;
                return Ok(Packing::Ready(candidate));
            }
        }
        if usable < required {
            return Ok(Packing::Short(format!(
                "bootstrap insufficient table space: candidate_usable_blocks={usable} required_blocks={required} candidate_reserved_blocks={total}"
            )));
        }
        Ok(Packing::Short(format!(
            "bootstrap table fragmentation: table_blocks={width} candidate_max_slots={upper} required_tables={need}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_tables_and_gaps_share_capacity() {
        let mut sweep = Sweep::new(4, 3, &[], &[], &[1..3, 5..7, 12..15]);
        for part in [1..3, 3..5, 5..7, 8..10, 10..12, 12..15] {
            sweep.push(part).unwrap();
        }
        sweep.flush().unwrap();
        assert_eq!((sweep.slots, sweep.left), (2, 1));
        assert!(sweep.push(11..13).is_err());
    }

    #[test]
    fn omitted_blocks_bound_even_bridged_runs() {
        // Exhaustively compare the streamed calculation to a block oracle.
        // Omitted blocks stand for skipped BLOCK_UNINIT space only.
        for mut pattern in 0..3_u32.pow(8) {
            let mut state = [0; 8];
            for s in &mut state {
                *s = pattern % 3;
                pattern /= 3;
            }
            for width in 2..=8 {
                let mut sweep = Sweep::new(width, 8, &[], &[], &[]);
                for (i, &s) in state.iter().enumerate() {
                    if s == 1 {
                        sweep.push(i as u64..i as u64 + 1).unwrap();
                    }
                }
                sweep.flush().unwrap();
                let count = |stop: fn(&u32) -> bool| -> u64 {
                    state.split(stop).map(|r| r.len() as u64 / width).sum()
                };
                assert_eq!(sweep.slots, count(|s| *s != 1));
                let hidden = state.iter().filter(|&&s| s == 2).count() as u64;
                assert!(count(|s| *s == 0) <= sweep.slots + hidden);
            }
        }
    }

    #[test]
    fn retry_preserves_prefixes_exclusions_and_unretained_slots() {
        let mut sweep = Sweep::new(4, 4, &[7..9, 20..22], &[4..6, 23..26], &[4..7, 23..32]);
        for r in [3..4, 4..7, 7..15, 19..32] {
            sweep.push(r).unwrap();
        }
        sweep.flush().unwrap();
        assert_eq!(sweep.slots, 2);
        assert_eq!(sweep.left, 0);
        assert_eq!(sweep.pool, [7..7, 30..32]);
    }

    #[test]
    fn sort_pages_cover_duplicates_errors_and_high_addresses() {
        let base = 1u64 << 36;
        for limit in [1, 2, 7, 31, 32, 33] {
            let mut tables = Tables::new(32, limit);
            let read = |i: u32| Ok(base + u64::from(i * 13 % 32));
            for i in 0..32 {
                assert_eq!(tables.next(read).unwrap(), Some(base + i));
                assert!(tables.page.capacity() <= limit);
            }
            assert_eq!(tables.next(read).unwrap(), None);
        }
        let mut tables = Tables::new(2, 1);
        assert_eq!(tables.next(|_| Ok(1)).unwrap(), Some(1));
        assert!(tables.next(|_| Ok(1)).is_err());
        let mut tables = Tables::new(2, 1);
        assert!(tables.next(|_| Err("descriptor".into())).is_err());
    }

    #[test]
    fn archive_group_count_streams_without_a_table_vector() {
        let groups = 2_294_877;
        let mut tables = Tables::new(groups, 0);
        let mut sweep = Sweep::new(56, u64::from(groups), &[], &[], &[]);
        while let Some(start) = tables.next(|i| Ok(1 + u64::from(i) * 32768)).unwrap() {
            sweep.push(start..start + 32).unwrap();
            sweep.push(start + 32..start + 56).unwrap();
        }
        sweep.flush().unwrap();
        assert_eq!(sweep.slots, u64::from(groups));
        assert_eq!(sweep.left, 0);
        assert_eq!(tables.page.capacity(), 0);
        assert_eq!(sweep.pool.capacity(), 0);
    }
}
