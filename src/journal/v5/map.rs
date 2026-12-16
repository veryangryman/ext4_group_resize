// SPDX-License-Identifier: GPL-2.0-only
//! Compact, immutable journal streams for the small snapshot profile.
//! Only the validated in-memory endpoints are narrow. Wire fields are u64.
mod bounded;
pub(super) mod direct;
mod targets;
use super::*;
use std::{ops::Range, rc::Rc};

const _: () = assert!(MAX_BLOCKS <= u32::MAX as usize && MAX_BLOCKS.is_multiple_of(64));

#[derive(Clone, Copy)]
struct Run {
    logical_end: u32,
    physical_end: u32,
}

#[derive(Default)]
struct Builder(Vec<Run>);
impl Builder {
    fn len(&self) -> usize {
        self.0.last().map_or(0, |r| r.logical_end as usize)
    }
    // The caller has already checked bounds and physical disjointness.
    fn append(&mut self, start: usize, len: usize) {
        let run = Run {
            logical_end: (self.len() + len).try_into().unwrap(),
            physical_end: (start + len).try_into().unwrap(),
        };
        if let Some(prev) = self.0.last_mut()
            && prev.physical_end as usize == start
        {
            *prev = run;
        } else {
            self.0.push(run);
        }
    }
    fn finish(self) -> Runs {
        Runs {
            len: self.len(),
            base: 0,
            runs: self.0.into(),
            wide: None,
        }
    }
}

// Slices and the temporary sort session share the same range table.
#[derive(Default, Clone)]
pub(super) struct Runs {
    runs: Rc<[Run]>,
    // Live files share the already authenticated wide table, including
    // slices for merge levels beyond the 32-bit snapshot profile.
    wide: Option<(direct::Streams, usize)>,
    base: usize,
    len: usize,
}
impl Runs {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn slice(&self, range: Range<usize>) -> Self {
        assert!(range.start <= range.end && range.end <= self.len);
        Self {
            base: self.base + range.start,
            len: range.len(),
            runs: self.runs.clone(),
            wide: self.wide.clone(),
        }
    }
    fn locate(&self, off: usize) -> usize {
        self.runs.partition_point(|r| r.logical_end as usize <= off)
    }
    fn address(&self, run: usize, off: usize) -> usize {
        let r = self.runs[run];
        (r.physical_end as usize) - ((r.logical_end as usize) - off)
    }
    pub fn get(&self, i: usize) -> Option<usize> {
        (i < self.len).then(|| {
            let off = self.base + i;
            if let Some((table, stream)) = &self.wide {
                return table.addr(*stream, off).expect("validated stream offset");
            }
            self.address(self.locate(off), off)
        })
    }
    pub fn at(&self, i: usize) -> usize {
        self.get(i).expect("validated stream offset")
    }
    pub fn iter(&self) -> impl ExactSizeIterator<Item = usize> + Clone + '_ {
        let mut run = self.locate(self.base);
        (self.base..self.base + self.len).map(move |off| {
            if self.wide.is_some() {
                return self.at(off - self.base);
            }
            if off == (self.runs[run].logical_end as usize) {
                run += 1;
            }
            self.address(run, off)
        })
    }
}
impl FromIterator<usize> for Runs {
    fn from_iter<I: IntoIterator<Item = usize>>(iter: I) -> Self {
        let mut b = Builder::default();
        for a in iter {
            b.append(a, 1);
        }
        b.finish()
    }
}

#[derive(Default)]
pub(super) struct Reserved(Vec<u64>);
impl Reserved {
    pub fn contains(&self, addr: &usize) -> bool {
        self.0
            .get(*addr / 64)
            .is_some_and(|w| w & (1u64 << (*addr % 64)) != 0)
    }
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.0.len() * 64).filter(|a| self.contains(a))
    }
    fn insert(&mut self, i: usize) -> bool {
        let bit = 1u64 << (i % 64);
        let word = &mut self.0[i / 64];
        let free = *word & bit == 0;
        *word |= bit;
        free
    }
}

#[derive(Default)]
pub(super) struct Map {
    // Only a map read from the snapshot has a selected copy for rereading.
    pub selected: Option<usize>,
    pub streams: [Runs; 3],
    pub reserved: Reserved,
}
impl Map {
    pub fn read(disk: &[Block], h: &Header, io: &mut Io) -> Result<Self> {
        Self::fixed(h)?;
        let pages = h.maps.map(|a| a..a + h.map_len());
        let copy = io.choose(disk, h, "map", 0, pages, h.map_hash)?;
        let mut map = Self::decode(h, |i| disk[h.physical(h.maps[copy] + i)])?;
        map.selected = Some(copy);
        io.validate(h, &map)?;
        println!(
            "map_stream pages={} rows={} runs={} blocks={}",
            h.map_len(),
            h.rows,
            map.streams.iter().map(|s| s.runs.len()).sum::<usize>(),
            map.streams.iter().map(Runs::len).sum::<usize>()
        );
        Ok(map)
    }
    fn reserve(&mut self, blocks: usize, start: usize, len: usize) -> Result<()> {
        require(
            start > 0 && start < blocks && len > 0 && len <= blocks - start,
            "journal range",
        )?;
        for i in start..start + len {
            require(self.reserved.insert(i), "journal overlap")?;
        }
        Ok(())
    }
    // Header discovery must never build a volume-sized reservation bitmap.
    // Keep the six fixed intervals and compare exclusions as ranges.
    pub(super) fn check_header(h: &Header) -> Result<()> {
        let fixed = bounded::Geometry::from(h).fixed()?;
        if let Some(recipe) = &h.recipe {
            for r in &recipe.excluded {
                require(r.end <= h.blocks, "invalid exclusion")?;
                require(
                    fixed
                        .iter()
                        .all(|&(a, b)| r.end <= a as usize || r.start >= b as usize),
                    "journal in exclusion",
                )?;
            }
        }
        for &x in &h.original {
            require(
                x > 0
                    && x < h.blocks
                    && (h.map_page(x)
                        || fixed
                            .iter()
                            .all(|&(a, b)| x < a as usize || x >= b as usize)),
                "invalid replacement source",
            )?;
        }
        Ok(())
    }

    pub fn fixed(h: &Header) -> Result<Self> {
        require(
            h.blocks <= MAX_BLOCKS && (2..=h.blocks).contains(&h.rows),
            "invalid map length",
        )?;
        let mut m = Map {
            reserved: Reserved(vec![0; h.blocks.div_ceil(64)]),
            ..Map::default()
        };
        for (a, b) in bounded::Geometry::from(h).fixed()? {
            m.reserve(h.blocks, a as usize, (b - a) as usize)?;
        }
        m.check_exclusions(h)?;
        Ok(m)
    }
    pub fn check_exclusions(&self, h: &Header) -> Result<()> {
        if let Some(recipe) = &h.recipe {
            for range in &recipe.excluded {
                require(range.end <= h.blocks, "invalid exclusion")?;
                require(
                    !range.clone().any(|a| self.reserved.contains(&a)),
                    "journal in exclusion",
                )?;
            }
        }
        Ok(())
    }

    pub fn decode(h: &Header, page: impl Fn(usize) -> Block) -> Result<Self> {
        let mut m = Self::fixed(h)?;
        let mut streams = [Builder::default(), Builder::default(), Builder::default()];
        let checked = bounded::Checked::open(h.into(), h.map_hash, 64 << 10, |j, b| {
            *b = page(j as usize);
            Ok(())
        })?;
        println!(
            "map_validation passes={} interval_bytes={}",
            checked.scans, checked.bytes
        );
        // Only the small editable snapshot needs owned ranges after the
        // map reader is dropped. Large immutable maps use walk/lookup directly.
        checked.walk(|stream, _, start, len| {
            m.reserve(h.blocks, start as usize, len as usize)?;
            streams[stream].append(start as usize, len as usize);
            Ok(())
        })?;
        m.check_exclusions(h)?;
        for (id, stream) in streams.iter().enumerate() {
            require(stream.len() as u64 == checked.lengths[id], "stream length")?;
        }
        m.streams = streams.map(Builder::finish);
        Ok(m)
    }
}

#[test]
fn sparse_and_packed_streams_have_the_same_logical_boundaries() {
    assert_eq!(size_of::<Run>(), 8);
    let mut h = Header {
        blocks: MAX_BLOCKS,
        rows: 8192,
        maps: [300, 364],
        ..test_header()
    };
    for fragmented in [true, false] {
        // 4096 one-block rows per stream. The two layouts occupy exactly
        // the same last 8192 blocks, including its final block.
        let mut raw = vec![[0; BS]; h.map_len()];
        let expected = |s: usize, i: usize| {
            MAX_BLOCKS - 8192 + if fragmented { 2 * i + s } else { 4096 * s + i }
        };
        for j in 0..h.rows {
            let (s, i) = (j / 4096, j % 4096);
            let r = &mut raw[j / 128][j % 128 * 32..];
            for (k, v) in [s, i, expected(s, i), 1].into_iter().enumerate() {
                put(r, k * 8, v);
            }
        }
        h.map_hash = sha256(raw.as_flattened());
        let map = Map::decode(&h, |i| raw[i]).unwrap();
        assert_eq!(map.reserved.0.len(), h.blocks.div_ceil(64));
        for (s, stream) in map.streams[..2].iter().enumerate() {
            assert_eq!(stream.runs.len(), if fragmented { 4096 } else { 1 });
            assert_eq!(stream.get(4096), None);
            assert!(stream.slice(4096..4096).iter().next().is_none());
            assert!(stream.iter().eq((0..4096).map(|i| expected(s, i))));
            for i in (0..4096).rev() {
                assert_eq!(stream.at(i), expected(s, i));
            }
            let slice = stream.slice(127..4010).slice(1..3860);
            assert!(Rc::ptr_eq(&stream.runs, &slice.runs));
            let mut it = slice.iter();
            assert_eq!(it.nth(1536), Some(expected(s, 1664)));
            assert_eq!(it.next(), Some(expected(s, 1665)));
            assert!(it.eq((1666..3987).map(|i| expected(s, i))));
        }
        assert!((MAX_BLOCKS - 8192..MAX_BLOCKS).all(|a| map.reserved.contains(&a)));
        assert!(!map.reserved.contains(&(MAX_BLOCKS - 8193)));
        put(&mut raw[63], 127 * 32 + 16, expected(0, 0));
        h.map_hash = sha256(raw.as_flattened());
        assert_eq!(
            Map::decode(&h, |i| raw[i]).err().unwrap(),
            "journal overlap"
        );
    }
}
