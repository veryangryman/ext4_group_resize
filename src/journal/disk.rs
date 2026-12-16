// SPDX-License-Identifier: GPL-2.0-only
//! External v5 packing. Fixed reservations always consume prefixes of at
//! most three gaps. No mutable copy of the free-space list is necessary.
use super::{
    Area, Attempt, Extent, Pool, ROWS, Request, Result, SPARES, Summary, pool::Gap, print_ranges,
    size,
};
use crate::inventory::external::{Paged, Record, Sortable, Workspace};
use std::{cmp::Reverse, io::Write};

impl Sortable for Gap {
    type Key = (Reverse<u64>, u64);
    fn key(&self) -> Self::Key {
        (Reverse(self.end - self.start), self.start)
    }
}

#[derive(Clone, Copy)]
struct Physical(Gap);
impl Record for Physical {
    const TAG: [u8; 4] = *b"JPHY";
    const SIZE: usize = Gap::SIZE;
    fn encode(self, b: &mut [u8]) {
        self.0.encode(b)
    }
    fn decode(b: &[u8]) -> Result<Self> {
        Ok(Self(Gap::decode(b)?))
    }
}
impl Sortable for Physical {
    type Key = u64;
    fn key(&self) -> u64 {
        self.0.start
    }
}

#[derive(Clone, Copy)]
struct Row {
    gap: Gap,
    offset: u64,
    stream: u8,
}
impl Record for Row {
    const TAG: [u8; 4] = *b"JROW";
    const SIZE: usize = 25;
    fn encode(self, b: &mut [u8]) {
        self.gap.encode(&mut b[..16]);
        b[16..24].copy_from_slice(&self.offset.to_le_bytes());
        b[24] = self.stream;
    }
    fn decode(b: &[u8]) -> Result<Self> {
        if b[24] > 2 {
            return Err("invalid journal stream".into());
        }
        Ok(Self {
            gap: Gap::decode(&b[..16])?,
            offset: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            stream: b[24],
        })
    }
}

struct Layout {
    fixed: [Area; 3],
    rows: Paged<Row>,
    lengths: [u64; 3],
}
impl Layout {
    fn iter(&self) -> impl Iterator<Item = Result<Extent>> + '_ {
        (0..self.rows.len()).map(|i| {
            let r = self.rows.get(i)?;
            Ok(Extent {
                area: r.gap.area(),
                stream: r.stream as usize,
                offset: r.offset,
            })
        })
    }

    fn verify(&self, w: &Workspace, pool: &Pool) -> Result<u64> {
        let m = (self.rows.len() as u64).div_ceil(ROWS);
        if self.lengths[0] == 0
            || self.lengths[0] != self.lengths[1]
            || size(&self.fixed[0]) != m
            || size(&self.fixed[1]) != m
            || !(1..=SPARES).contains(&size(&self.fixed[2]))
        {
            return Err("invalid journal capacities".into());
        }
        let mut buf = Vec::new();
        let mut sort = w.sort(&mut buf)?;
        for area in &self.fixed {
            sort.push(&mut buf, Physical(area.clone().into()))?;
        }
        let mut offsets = [0; 3];
        let mut prev = 0;
        for row in self.iter() {
            let r = row?;
            if r.stream < prev
                || r.stream >= 3
                || offsets[r.stream] != r.offset
                || r.area.is_empty()
            {
                return Err("invalid journal stream order or offset".into());
            }
            prev = r.stream;
            offsets[prev] += size(&r.area);
            sort.push(&mut buf, Physical(r.area.into()))?;
        }
        if offsets != self.lengths {
            return Err("incomplete journal streams".into());
        }
        let sorted = sort.complete(&mut buf)?;
        let mut available = pool.iter();
        let mut gap = 0..0;
        let mut end = 0;
        let mut total = 4;
        for i in 0..sorted.len() {
            let r = sorted.get(i)?.0.area();
            while gap.end <= r.start {
                gap = available.next().ok_or("journal outside free pool")??;
            }
            if r.start < end || r.start < gap.start || r.end > gap.end {
                return Err(format!("invalid journal extent at {}", r.start));
            }
            total += size(&r);
            end = r.end;
        }
        Ok(total)
    }
}

struct View<'a> {
    pool: &'a Pool,
    first: usize,
    space: u64,
}
impl<'a> View<'a> {
    fn new(pool: &'a Pool, start: u64) -> Result<Self> {
        let first = pool.rows.partition(|g| g.start < start)?;
        let mut space = pool.blocks;
        if first != 0 {
            space = 0;
            for i in first..pool.rows.len() {
                space += size(&pool.rows.get(i)?.area());
            }
        }
        Ok(Self { pool, first, space })
    }

    fn remaining<'b>(&'b self, fixed: &'b [Area]) -> impl Iterator<Item = Result<Area>> + 'b {
        (self.first..self.pool.rows.len()).map(move |i| {
            let mut r = self.pool.rows.get(i)?.area();
            for take in fixed {
                if take.start == r.start {
                    r.start = take.end;
                }
            }
            Ok(r)
        })
    }

    fn pick(&self, fixed: &[Area], length: u64) -> Result<Option<Area>> {
        let mut best = None;
        for gap in self.remaining(fixed) {
            let r = gap?;
            let rank = (size(&r), r.start);
            if rank.0 >= length && best.is_none_or(|old| rank < old) {
                best = Some(rank)
            }
        }
        Ok(best.map(|(_, start)| start..start + length))
    }

    fn build(&self, w: &Workspace, lengths: [u64; 3]) -> Result<Attempt<Layout>> {
        let body = lengths.iter().sum::<u64>();
        let mut m = 1;
        loop {
            if self.space < body + 2 * m + 1 {
                return Ok(Err(("capacity", m)));
            }
            let mut fixed = [0..0, 0..0, 0..0];
            for n in 0..2 {
                let Some(area) = self.pick(&fixed[..n], m)? else {
                    return Ok(Err(("contiguous_maps", m)));
                };
                fixed[n] = area;
            }
            let mut longest = 0;
            for r in self.remaining(&fixed[..2]) {
                longest = longest.max(size(&r?));
            }
            let spare = SPARES.min(longest).min(self.space - body - 2 * m);
            let Some(area) = self.pick(&fixed[..2], spare)? else {
                return Ok(Err(("contiguous_spare", m)));
            };
            fixed[2] = area;
            let mut buf = Vec::new();
            let mut sort = w.sort(&mut buf)?;
            for r in self.remaining(&fixed) {
                let r = r?;
                if !r.is_empty() {
                    sort.push(&mut buf, Gap::from(r))?;
                }
            }
            let gaps = sort.complete(&mut buf)?;
            let mut count = 0u64;
            pack(&gaps, lengths, |_| {
                count += 1;
                Ok(())
            })?;
            let needed = count.div_ceil(ROWS);
            if needed > m {
                m = needed;
                continue;
            }
            // If a larger map reduced fragmentation, split the earliest
            // rows to reach its exact page count, like the RAM planner.
            let mut extra = ((m - 1) * ROWS + 1).saturating_sub(count);
            let mut rows = w.pages(1)?;
            pack(&gaps, lengths, |mut row| {
                while extra > 0 && row.gap.end - row.gap.start > 1 {
                    rows.push(Row {
                        gap: Gap {
                            start: row.gap.start,
                            end: row.gap.start + 1,
                        },
                        ..row
                    })?;
                    row.offset += 1;
                    row.gap.start += 1;
                    extra -= 1;
                }
                rows.push(row)
            })?;
            rows.seal()?;
            return Ok(Ok(Layout {
                fixed,
                rows,
                lengths,
            }));
        }
    }
}

fn pack(
    gaps: &Paged<Gap>,
    lengths: [u64; 3],
    mut emit: impl FnMut(Row) -> Result<()>,
) -> Result<()> {
    let mut i = 0;
    let mut gap = 0..0;
    for (stream, len) in lengths.into_iter().enumerate() {
        let mut offset = 0;
        while offset < len {
            if gap.is_empty() {
                gap = gaps.get(i)?.area();
                i += 1;
            }
            let n = (len - offset).min(size(&gap));
            emit(Row {
                stream: stream as u8,
                offset,
                gap: (gap.start..gap.start + n).into(),
            })?;
            gap.start += n;
            offset += n;
        }
    }
    Ok(())
}

pub(super) fn place(
    w: &Workspace,
    pool: &Pool,
    lengths: [u64; 3],
    request: &Request,
    (tail, mut slots): (Option<u64>, [u64; 2]),
    out: &mut impl Write,
    key: &str,
) -> Result<Attempt<Summary>> {
    let mut layout = match View::new(pool, 0)?.build(w, lengths)? {
        Ok(layout) => layout,
        Err(reason) => return Ok(Err(reason)),
    };
    if let Some(x) = tail
        && let Ok(candidate) = View::new(pool, request.fs)?.build(w, lengths)?
        && size(&candidate.fixed[2]) >= size(&layout.fixed[2])
    {
        layout = candidate;
        slots[0] = x;
    }
    let total = layout.verify(w, pool)?;
    if request.verbose {
        print_ranges(out, key, slots, &layout.fixed, layout.iter())?;
    }
    Ok(Ok(Summary {
        a: slots[0],
        entries: layout.rows.len(),
        maps: size(&layout.fixed[0]),
        spare: size(&layout.fixed[2]),
        total,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::external::Index;
    fn workspace() -> Workspace {
        Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        )
    }
    fn compare(w: &Workspace, areas: &[Area], lengths: [u64; 3]) -> usize {
        let pool = Pool::collect(Some(w), areas.iter().cloned().map(Ok)).unwrap();
        let disk = View::new(&pool, 0).unwrap().build(w, lengths).unwrap();
        let ram = super::super::Layout::build(areas, lengths);
        match (disk, ram) {
            (Err(e), Err(r)) => {
                assert_eq!(e, r);
                0
            }
            (Ok(d), Ok(r)) => {
                assert_eq!(d.fixed, r.fixed);
                assert_eq!(d.verify(w, &pool).unwrap(), r.verify(areas).unwrap());
                assert!(d.iter().map(|x| x.unwrap()).eq(r.rows));
                d.rows.len()
            }
            _ => panic!("different placement for {} gaps, {lengths:?}", areas.len()),
        }
    }

    #[test]
    fn fragmented_maps_and_large_physical_merge() {
        let w = workspace();
        let mut gaps: Vec<_> = (1..=140).map(|i| 2 * i..2 * i + 1).collect();
        assert_eq!(compare(&w, &gaps, [64, 64, 1]), 0);
        gaps.extend([400..402, 500..502]);
        for s in 0..=16 {
            compare(&w, &gaps, [64, 64, s]);
        }
        let base = 1u64 << 36;
        let mut many: Vec<_> = (0..140000)
            .map(|i| base + 2 * i..base + 2 * i + 1)
            .collect();
        many.extend([base + 300000..base + 301100, base + 400000..base + 401100]);
        // More than eight 16384-record runs in both sorts.
        assert!(compare(&w, &many, [65000, 65000, 7000]) > 131072);
    }

    #[test]
    fn external_verification_and_short_read() {
        let w = workspace();
        let mut pool = Pool::collect(Some(&w), [Ok(10..120), Ok(150..500)].into_iter()).unwrap();
        let mut layout = View::new(&pool, 0)
            .unwrap()
            .build(&w, [50, 50, 12])
            .unwrap()
            .unwrap();
        assert_eq!(layout.verify(&w, &pool).unwrap(), 374);
        let r = layout.rows.get(0).unwrap();
        for bad in [
            Row {
                gap: (10..60).into(),
                ..r
            },
            Row {
                gap: (95..145).into(),
                ..r
            },
            Row { offset: 1, ..r },
        ] {
            layout.rows.put(0, bad).unwrap();
            layout.rows.seal().unwrap();
            assert!(layout.verify(&w, &pool).is_err());
        }
        layout.rows.put(0, r).unwrap();
        layout.rows.seal().unwrap();
        assert_eq!(layout.verify(&w, &pool).unwrap(), 374);
        layout.rows.truncate_for_test(4095);
        assert!(
            layout
                .verify(&w, &pool)
                .unwrap_err()
                .contains("read external index")
        );
        let view = View::new(&pool, 0).unwrap();
        assert!(matches!(
            view.build(&w, [500, 500, 0]),
            Ok(Err(("capacity", 1)))
        ));
        let Index::Disk(gaps) = &mut pool.rows else {
            panic!()
        };
        gaps.truncate_for_test(0);
        assert!(View::new(&pool, 0).is_err());
    }
}
