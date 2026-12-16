// SPDX-License-Identifier: GPL-2.0-only
//! A sorted slice of untouched runs needs just one tree entry. Each successful
//! allocation splits at most one slice, irrespective of filesystem fragmentation.
use super::{Group, Part, Result};
use crate::inventory::external::{Paged, Record, Workspace};
use std::{collections::BTreeMap, ops::Range};

// Stored in logical group order. The checked 4 KiB profile allows at
// most 32768 blocks per group, including the wholly free case.
impl Record for Group {
    const TAG: [u8; 4] = *b"TGRP";
    const SIZE: usize = 11;
    fn encode(self, b: &mut [u8]) {
        b[..8].copy_from_slice(&self.start.to_le_bytes());
        b[8..10].copy_from_slice(&self.free.to_le_bytes());
        b[10] = u8::from(self.uninit);
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let start = u64::from_le_bytes(b[..8].try_into().unwrap());
        let free = u16::from_le_bytes(b[8..10].try_into().unwrap());
        if start == 0 || free > 32768 || b[10] > 1 {
            return Err("invalid table group summary".into());
        }
        Ok(Self {
            start,
            free,
            uninit: b[10] != 0,
        })
    }
}

#[derive(Clone, Copy)]
struct Run(u64, u64);

impl Record for Run {
    const TAG: [u8; 4] = *b"TRUN";
    const SIZE: usize = 16;
    fn encode(self, b: &mut [u8]) {
        b[..8].copy_from_slice(&self.0.to_le_bytes());
        b[8..].copy_from_slice(&self.1.to_le_bytes());
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let start = u64::from_le_bytes(b[..8].try_into().unwrap());
        let end = u64::from_le_bytes(b[8..].try_into().unwrap());
        if start >= end {
            return Err("invalid table placement interval".into());
        }
        Ok(Self(start, end))
    }
}

impl Record for Part {
    const TAG: [u8; 4] = *b"TPRT";
    const SIZE: usize = Run::SIZE + 1;
    fn encode(self, b: &mut [u8]) {
        Run(self.start, self.end).encode(&mut b[..Run::SIZE]);
        b[Run::SIZE] = u8::from(self.table);
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let Run(start, end) = Run::decode(&b[..Run::SIZE])?;
        let table = match b[Run::SIZE] {
            0 => false,
            1 => true,
            _ => return Err("invalid table placement owner".into()),
        };
        Ok(Self { start, end, table })
    }
}

// In RAM mode all runs live in singles. With external indexes, singles
// only contains the remnants of runs split by table or journal placement.
pub(super) struct Runs {
    singles: BTreeMap<u64, u64>,
    base: Option<Base>,
}

struct Base {
    rows: Paged<Run>,
    // Physical start of the first run -> consecutive untouched row indices.
    slices: BTreeMap<u64, Range<usize>>,
}

impl Runs {
    pub fn new(work: Option<&Workspace>) -> Result<Self> {
        let base = match work {
            Some(w) => Some(Base {
                rows: w.pages(24)?,
                slices: BTreeMap::new(),
            }),
            None => None,
        };
        Ok(Self {
            singles: BTreeMap::new(),
            base,
        })
    }

    pub fn append(&mut self, a: u64, b: u64) -> Result<()> {
        if let Some(base) = &mut self.base {
            base.rows.push(Run(a, b))?;
        } else {
            self.insert(a, b);
        }
        Ok(())
    }

    pub fn seal(&mut self) -> Result<()> {
        if let Some(base) = &mut self.base {
            base.rows.seal()?;
            if base.rows.len() != 0 {
                base.slices.insert(base.rows.get(0)?.0, 0..base.rows.len());
            }
        }
        Ok(())
    }

    pub fn insert(&mut self, a: u64, b: u64) {
        self.singles.insert(a, b);
    }

    pub fn before(&self, x: u64) -> Result<Option<(u64, u64)>> {
        let single = self.singles.range(..=x).next_back().map(|(&a, &b)| (a, b));
        if single.is_some_and(|(_, end)| x < end) {
            return Ok(single);
        }
        if let Some(base) = &self.base
            && let Some((_, slice)) = base.slices.range(..=x).next_back()
        {
            let (_, Run(a, b)) = base.locate(slice, x)?;
            return Ok(single.max(Some((a, b))));
        }
        Ok(single)
    }

    pub fn at_or_after(&self, x: u64) -> Result<Option<u64>> {
        let single = self.singles.range(x..).next().map(|(&a, _)| a);
        let Some(base) = &self.base else {
            return Ok(single);
        };
        Ok(single.into_iter().chain(base.at_or_after(x)?).min())
    }

    pub fn remove(&mut self, a: u64) -> Result<()> {
        if self.singles.remove(&a).is_some() {
            return Ok(());
        }
        self.base.as_mut().ok_or("missing table run")?.remove(a)
    }

    // Compact placement ranks every run by capacity and physical address,
    // so the two disjoint sets need not be merged in physical order.
    pub fn visit(&self, mut f: impl FnMut(u64, u64)) -> Result<()> {
        for (&a, &b) in &self.singles {
            f(a, b);
        }
        if let Some(base) = &self.base {
            for slice in base.slices.values() {
                for i in slice.clone() {
                    let Run(a, b) = base.rows.get(i)?;
                    f(a, b);
                }
            }
        }
        Ok(())
    }
}

impl Base {
    // Find the last run starting at or before x. The caller has already
    // selected this slice by its first key. Favor sequential allocations.
    fn locate(&self, slice: &Range<usize>, x: u64) -> Result<(usize, Run)> {
        let rows = &self.rows;
        let mut lo = slice.start;
        let mut hi = slice.end;
        if lo + 1 < hi && rows.get(lo + 1)?.0 <= x {
            lo += 1;
            while lo + 1 < hi {
                let mid = lo + (hi - lo) / 2;
                if rows.get(mid)?.0 <= x {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
        }
        Ok((lo, rows.get(lo)?))
    }

    fn at_or_after(&self, x: u64) -> Result<Option<u64>> {
        if let Some((_, slice)) = self.slices.range(..x).next_back() {
            let (i, Run(a, _)) = self.locate(slice, x)?;
            if a == x {
                return Ok(Some(a));
            }
            if i + 1 < slice.end {
                return Ok(Some(self.rows.get(i + 1)?.0));
            }
        }
        Ok(self.slices.range(x..).next().map(|(&a, _)| a))
    }

    fn remove(&mut self, a: u64) -> Result<()> {
        let (&first, slice) = self
            .slices
            .range(..=a)
            .next_back()
            .ok_or("missing table slice")?;
        let (i, Run(start, _)) = self.locate(slice, a)?;
        if start != a {
            return Err("unexpected table slice".into());
        }
        let left = slice.start..i;
        let right = i + 1..slice.end;
        self.slices.remove(&first);
        if !left.is_empty() {
            self.slices.insert(first, left);
        }
        if !right.is_empty() {
            let next = self.rows.get(right.start)?.0;
            self.slices.insert(next, right);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ffi, placement::Pool};

    fn workspace() -> Workspace {
        Workspace::new(ffi::index_dir(&std::env::temp_dir()).unwrap(), 1 << 20)
    }

    fn fragmented(n: u64) -> impl Iterator<Item = Result<Part>> {
        (0..n).map(|i| {
            let start = (1u64 << 36) + 32 * i;
            Ok(Part {
                start,
                end: start + 1 + (i * 7) % 31,
                table: i % 5 == 2,
            })
        })
    }

    #[test]
    fn group_summaries_preserve_free_groups_and_fail_on_bad_rows() {
        let w = workspace();
        let mut rows = w.pages::<Group>(1).unwrap();
        let make = |i: usize| Group {
            start: (1 << 36) + (i as u64) * 128,
            free: if i.is_multiple_of(3) { 32768 } else { 0 },
            uninit: i.is_multiple_of(2),
        };
        for i in 0..=Group::PER_PAGE * 2 {
            rows.push(make(i)).unwrap();
        }
        rows.seal().unwrap();
        for i in (0..rows.len()).rev() {
            let g = rows.get(i).unwrap();
            let expected = make(i);
            assert_eq!(
                (g.start, g.free, g.uninit),
                (expected.start, expected.free, expected.uninit)
            );
        }
        rows.truncate_for_test(4096);
        assert!(rows.get(Group::PER_PAGE).is_err());
        let mut bytes = [0; Group::SIZE];
        assert!(Group::decode(&bytes).is_err());
        make(0).encode(&mut bytes);
        bytes[8] = 1;
        assert!(Group::decode(&bytes).is_err());
        make(0).encode(&mut bytes);
        bytes[10] = 2;
        assert!(Group::decode(&bytes).is_err());
    }

    #[test]
    fn scattered_splits_match_the_in_memory_tree() {
        let w = workspace();
        let n = 16001;
        for separate in [false, true] {
            let mut ram = Pool::build(fragmented(n), 3, separate, None).unwrap();
            let mut disk = Pool::build(fragmented(n), 3, separate, Some(&w)).unwrap();
            assert_eq!(disk.runs.base.as_ref().unwrap().slices.len(), 1);
            assert!(disk.runs.singles.is_empty());
            for i in 0..1200 {
                let x = (1 << 36) + ((i * 7919) % n) * 32 + i % 32;
                for pos in [x - 1, x, x + 1] {
                    assert_eq!(
                        ram.runs.before(pos).unwrap(),
                        disk.runs.before(pos).unwrap()
                    );
                    assert_eq!(
                        ram.runs.at_or_after(pos).unwrap(),
                        disk.runs.at_or_after(pos).unwrap()
                    );
                }
                if i % 3 == 0 {
                    ram.protect(x, 2).unwrap();
                    disk.protect(x, 2).unwrap();
                } else {
                    assert_eq!(
                        ram.nearest(x, 1200 - i).unwrap(),
                        disk.nearest(x, 1200 - i).unwrap()
                    );
                }
                assert_eq!(ram.slots, disk.slots);
                assert!(disk.runs.base.as_ref().unwrap().slices.len() <= i as usize + 2);
                assert!(disk.runs.singles.len() <= 2 * (i as usize + 1));
            }
            let mut actual = Vec::new();
            disk.runs.visit(|a, b| actual.push((a, b))).unwrap();
            actual.sort_unstable();
            assert_eq!(actual, ram.runs.singles.into_iter().collect::<Vec<_>>());
        }
    }

    #[test]
    fn truncated_runs_fail_lookup_and_scan() {
        let w = workspace();
        let mut pool = Pool::build(fragmented(2000), 1, false, Some(&w)).unwrap();
        pool.runs
            .base
            .as_mut()
            .unwrap()
            .rows
            .truncate_for_test(4096);
        assert!(pool.nearest(1 << 37, 1).is_err());
        assert!(pool.runs.at_or_after(1 << 37).is_err());
        assert!(pool.runs.visit(|_, _| {}).is_err());
        assert!(
            Pool::build(
                fragmented(500).chain([Err("part read failed".into())]),
                1,
                false,
                Some(&w)
            )
            .is_err()
        );
    }
}
