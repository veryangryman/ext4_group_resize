// SPDX-License-Identifier: GPL-2.0-only
//! Merge the sorted targets and reservations with the physical ownership
//! stream that also drives group bitmap verification. No volume-sized bitmap.
use super::*;
use crate::inventory::bounded::Allocated;

pub(in crate::journal::v5::map::direct) struct Journal {
    free: Vec<Range<usize>>,
}

impl Journal {
    pub fn fixed(h: &Header, limit: usize) -> Result<Self> {
        Self::reserve(h, 0, limit)
    }

    fn reserve(h: &Header, rows: usize, limit: usize) -> Result<Self> {
        // Two slot pairs, two maps and the entire spare area. The sixth
        // fixed interval is the control block, which must remain occupied.
        let count = rows.checked_add(5).ok_or("journal interval count")?;
        let mut free = Vec::new();
        let max = limit / size_of::<Range<usize>>();
        require(count <= max, "journal interval budget")?;
        free.try_reserve_exact(count)
            .map_err(|_| "journal interval allocation")?;
        require(free.capacity() <= max, "journal interval budget")?;
        for (a, b) in bounded::Geometry::from(h).fixed()? {
            if a != h.control as u64 {
                free.push(a as usize..b as usize);
            }
        }
        Ok(Self { free })
    }

    pub fn new(
        h: &Header,
        map: &bounded::Checked<impl Fn(u64, &mut Block) -> Result<()>>,
        limit: usize,
    ) -> Result<Self> {
        let Self { mut free } = Self::reserve(h, h.rows, limit)?;
        // Include even unused portions of D0, D1 and scratch. Do not
        // substitute spare addresses for retired pages in the free set.
        map.walk(|_, _, start, len| {
            require(
                start < h.blocks as u64 && len <= h.blocks as u64 - start,
                "journal range",
            )?;
            free.push(start as usize..(start + len) as usize);
            Ok(())
        })?;
        require(free.len() == h.rows + 5, "journal interval count")?;
        free.sort_unstable_by_key(|r| r.start);
        Ok(Self { free })
    }

    pub fn bytes(&self) -> usize {
        self.free.capacity() * size_of::<Range<usize>>()
    }
}

pub(in crate::journal::v5::map::direct) struct CheckAllocation<'a> {
    name: &'static str,
    target: bool,
    control: usize,
    found: bool,
    journal: &'a [Range<usize>],
    excluded: &'a [Range<usize>],
    writes: &'a [Patch],
    undo: &'a [Patch],
    occupied: usize,
}

// Both inputs are ordered and disjoint within their own stream. Discard
// reservations only once the owner stream has passed their exclusive end.
fn overlap(ranges: &mut &[Range<usize>], span: &Range<usize>) -> Option<usize> {
    while ranges.first().is_some_and(|r| r.end <= span.start) {
        *ranges = &ranges[1..];
    }
    ranges
        .first()
        .filter(|r| r.start < span.end)
        .map(|r| span.start.max(r.start))
}

impl<'a> CheckAllocation<'a> {
    pub fn new(h: &'a Header, overlay: &'a Overlay, journal: &'a Journal, target: bool) -> Self {
        Self {
            writes: &overlay.patches[0],
            undo: &overlay.patches[1],
            ..Self::actual(h, journal, target)
        }
    }

    pub fn actual(h: &'a Header, journal: &'a Journal, target: bool) -> Self {
        Self {
            name: if target { "target" } else { "source" },
            target,
            control: h.control,
            found: false,
            journal: &journal.free,
            excluded: h.recipe.as_ref().map_or(&[], |r| r.excluded.as_slice()),
            writes: &[],
            undo: &[],
            occupied: 0,
        }
    }

    pub fn visit(&mut self, owner: Allocated) -> Result<()> {
        let span = owner.blocks.start as usize..owner.blocks.end as usize;
        if let Some(n) = overlap(&mut self.journal, &span) {
            return Err(format!("{} occupied journal block {n}", self.name));
        }
        if let Some(n) = overlap(&mut self.excluded, &span) {
            return Err(format!("{} occupied exclusion at block {n}", self.name));
        }
        if span.contains(&self.control) {
            if owner.file_data {
                return Err(format!(
                    "{} control overlaps file data at block {}",
                    self.name, self.control
                ));
            }
            self.found = true;
        }
        self.advance(span, owner.file_data, owner.immutable)
    }

    fn advance(&mut self, span: Range<usize>, file_data: bool, immutable: bool) -> Result<()> {
        while let Some(p) = self.writes.first().filter(|p| p.target < span.end) {
            let n = p.target;
            let previous = self.undo.first().filter(|old| old.target == n);
            let undo = previous.is_some();
            if undo {
                self.undo = &self.undo[1..];
            }
            // A target before this span lies in the preceding free gap.
            let used = n >= span.start;
            if used && file_data {
                return Err(format!(
                    "{} write overlaps file data at block {n}",
                    self.name
                ));
            }
            if used != (self.target || undo) {
                return Err(format!(
                    "{} allocation mismatch at block {n} occupied={used} undo={undo}",
                    self.name
                ));
            }
            // Outside W both projections use the same physical block.
            // In W both payloads have already been checked against these hashes.
            if used && immutable && previous.is_none_or(|old| old.hash != p.hash) {
                return Err(format!("{} changed xattr or symlink block {n}", self.name));
            }
            self.occupied += usize::from(used);
            self.writes = &self.writes[1..];
        }
        Ok(())
    }

    pub fn finish(mut self, blocks: usize) -> Result<usize> {
        // Process all trailing targets as free, including a final partial group.
        self.advance(blocks..blocks, false, false)?;
        require(
            self.writes.is_empty() && self.undo.is_empty(),
            "projection target coverage",
        )?;
        if !self.found {
            return Err(format!(
                "{} control block {} is free",
                self.name, self.control
            ));
        }
        Ok(self.occupied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_sorted_merge_with_per_block_bitmap() {
        // Exhaustive subsets of W, undo and occupancy across both ends
        // of the volume. Block 2 is the occupied control, never in W.
        let h = Header {
            control: 2,
            blocks: 6,
            ..test_header()
        };
        let journal = Journal { free: vec![] };
        for writes in (0u32..64).filter(|w| w & 4 == 0) {
            for undo in (0u32..64).filter(|u| u & !writes == 0) {
                let mut patches = Overlay::allocate(6, 6, 1024).unwrap();
                for (stream, bits) in [writes, undo].into_iter().enumerate() {
                    for n in 0..6 {
                        if bits & (1 << n) != 0 {
                            patches.push(stream, n, 0, [0; 32]);
                        }
                    }
                }
                for occupied in 0u32..64 {
                    for target in [false, true] {
                        let mut state = CheckAllocation::new(&h, &patches, &journal, target);
                        let mut spans = (0..6).filter(|&n| occupied & (1 << n) != 0);
                        let result = spans
                            .try_for_each(|n| {
                                state.visit(Allocated {
                                    blocks: n..n + 1,
                                    file_data: false,
                                    immutable: false,
                                })
                            })
                            .and_then(|_| state.finish(h.blocks));
                        let expected = if target { writes } else { undo };
                        assert_eq!(
                            result.ok(),
                            (occupied & 4 != 0 && occupied & writes == expected)
                                .then_some(expected.count_ones() as usize),
                            "W={writes} undo={undo} occupied={occupied} target={target}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn reject_file_data_inside_multi_block_span_on_both_sides() {
        let h = test_header();
        let journal = Journal { free: vec![] };
        let mut patches = Overlay::allocate(1, 1, 128).unwrap();
        for s in 0..2 {
            patches.push(s, 9, 0, [0; 32]);
        }
        for target in [false, true] {
            let mut state = CheckAllocation::new(&h, &patches, &journal, target);
            let failed = state.visit(Allocated {
                blocks: 7..13,
                file_data: true,
                immutable: false,
            });
            assert!(
                failed
                    .unwrap_err()
                    .contains("write overlaps file data at block 9")
            );
        }
    }

    #[test]
    fn unchanged_external_values_require_matching_undo_and_redo() {
        let h = test_header();
        let journal = Journal { free: vec![] };
        for old in [None, Some([1; 32]), Some([2; 32])] {
            let mut patches = Overlay::allocate(1, 1, 128).unwrap();
            patches.push(0, 9, 0, [1; 32]);
            if let Some(hash) = old {
                patches.push(1, 9, 0, hash);
            }
            for target in [false, true] {
                let mut state = CheckAllocation::new(&h, &patches, &journal, target);
                let result = state.visit(Allocated {
                    blocks: 7..13,
                    file_data: false,
                    immutable: true,
                });
                assert_eq!(result.is_ok(), old == Some([1; 32]));
            }
        }
    }

    #[test]
    fn last_cleanup_retains_only_the_five_fixed_ranges() {
        let h = Header {
            phase: COMMITTED,
            cleanup: 2,
            ..test_header()
        };
        let limit = 5 * size_of::<Range<usize>>();
        assert!(Journal::fixed(&h, limit - 1).is_err());
        let journal = Journal::fixed(&h, limit).unwrap();
        assert_eq!(journal.bytes(), limit);
        // The maps are two blocks each. Their addresses must still be
        // free even though their contents have ceased to be meaningful.
        assert_eq!(
            journal.free,
            [100..102, 102..104, 200..208, 1587..1589, 6348..6350]
        );
        let mut state = CheckAllocation::actual(&h, &journal, true);
        state
            .visit(Allocated {
                blocks: 2048..2049,
                file_data: false,
                immutable: false,
            })
            .unwrap();
        assert_eq!(state.finish(h.blocks).unwrap(), 0);
        for range in &journal.free {
            for block in [range.start, range.end - 1] {
                let mut state = CheckAllocation::actual(&h, &journal, true);
                let n = block as u64;
                assert_eq!(
                    state
                        .visit(Allocated {
                            blocks: n..n + 1,
                            file_data: false,
                            immutable: false
                        })
                        .unwrap_err(),
                    format!("target occupied journal block {n}")
                );
            }
        }
    }

    #[test]
    fn journal_contains_every_reserved_interval_but_not_control() {
        let mut page = [0; BS];
        for (i, (s, off, a, len)) in [
            (0, 0, 500, 4),
            (1, 0, 400, 4),
            (2, 0, 700, 8),
            (2, 8, 600, 2),
        ]
        .into_iter()
        .enumerate()
        {
            for (j, n) in [s, off, a, len].into_iter().enumerate() {
                put(&mut page, 32 * i + 8 * j, n);
            }
        }
        let h = Header {
            rows: 4,
            map_hash: sha256(&page),
            ..test_header()
        };
        let map = bounded::Checked::open((&h).into(), h.map_hash, 64, |_, out| {
            *out = page;
            Ok(())
        })
        .unwrap();
        let bytes = 9 * size_of::<Range<usize>>();
        assert!(Journal::new(&h, &map, bytes - 1).is_err());
        let journal = Journal::new(&h, &map, bytes).unwrap();
        let mut ranges = journal.free.as_slice();
        for n in 0..h.blocks {
            let expected = matches!(n,100|102|200..=207|400..=403|500..=503|600..=601|700..=707|1587..=1588|6348..=6349);
            assert_eq!(overlap(&mut ranges, &(n..n + 1)), expected.then_some(n));
        }
        let mut ranges = journal.free.as_slice();
        assert_eq!(overlap(&mut ranges, &(95..103)), Some(100));
    }
}
