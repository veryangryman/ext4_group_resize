// SPDX-License-Identifier: GPL-2.0-only
//! Read-only validation of a single immutable v5 map copy. No scratch
//! allocation on the volume: even S is untrusted until this finishes.
use super::*;
use crate::ffi::Sha256;
use std::collections::BinaryHeap;

const ROW: usize = 32;
const PER: u64 = (BS / ROW) as u64;
type Interval = (u64, u64); // start, exclusive end
const BYTES: usize = size_of::<Interval>();

#[derive(Clone, Copy)]
pub(super) struct Geometry {
    pub blocks: u64,
    pub rows: u64,
    pub slots: [u64; 2],
    pub maps: [u64; 2],
    pub spare: u64,
    pub capacity: u32,
    pub control: u64,
}

impl From<&Header> for Geometry {
    fn from(h: &Header) -> Self {
        Self {
            blocks: h.blocks as u64,
            rows: h.rows as u64,
            slots: h.slots.map(|n| n as u64),
            maps: h.maps.map(|n| n as u64),
            spare: h.spare as u64,
            capacity: h.capacity,
            control: h.control as u64,
        }
    }
}

impl Geometry {
    pub(super) fn walk(
        &self,
        digest: Hash,
        read: impl Fn(u64, &mut Block) -> Result<()>,
        mut visit: impl FnMut(usize, u64, u64, u64) -> Result<()>,
    ) -> Result<()> {
        let mut page = [0; BS];
        let mut hash = Sha256::new()?;
        for j in 0..self.rows.div_ceil(PER) {
            read(j, &mut page)?;
            hash.update(&page)?;
            let used = (self.rows - j * PER).min(PER) as usize * ROW;
            require(zero(&page[used..]), "map padding")?;
            for row in page[..used].chunks_exact(ROW) {
                let (stream, offset) = key(row);
                require(stream <= 2 && word(row, 4) == 0, "map order")?;
                visit(stream as usize, offset, field(row, 16), field(row, 24))?;
            }
        }
        require(hash.finish()? == digest, "map hash mismatch")
    }

    fn area(&self, start: u64, len: u64) -> Result<Interval> {
        require(
            start > 0 && start < self.blocks && len > 0 && len <= self.blocks - start,
            "journal range",
        )?;
        Ok((start, start + len))
    }

    pub(super) fn fixed(&self) -> Result<[Interval; 6]> {
        require(
            (2..=self.blocks).contains(&self.rows) && (1..=256).contains(&self.capacity),
            "invalid map length",
        )?;
        let m = self.rows.div_ceil(PER);
        let mut fixed = [
            self.area(self.slots[0], 2)?,
            self.area(self.slots[1], 2)?,
            self.area(self.maps[0], m)?,
            self.area(self.maps[1], m)?,
            self.area(self.spare, self.capacity.into())?,
            self.area(self.control, 1)?,
        ];
        fixed.sort_unstable();
        require(
            fixed.windows(2).all(|p| p[0].1 <= p[1].0),
            "journal overlap",
        )?;
        Ok(fixed)
    }
}

pub(super) fn field(row: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(get(row, at))
}

fn key(row: &[u8]) -> (u32, u64) {
    (word(row, 0), field(row, 8))
}

// Retain the K smallest remaining intervals, in any input order. Track
// the least rejected start as well: a duplicate split across two batches
// must not disappear when the next lower bound is chosen.
struct Batch {
    heap: BinaryHeap<Interval>,
    limit: usize,
    floor: u64,
    omitted: u64,
}
impl Batch {
    fn new(rows: u64, bytes: usize) -> Result<Self> {
        let limit = (bytes / BYTES).min(usize::try_from(rows).unwrap_or(usize::MAX));
        require(limit > 0, "map interval budget")?;
        let mut heap = BinaryHeap::new();
        heap.try_reserve_exact(limit)
            .map_err(|_| "map interval allocation")?;
        require(heap.capacity() <= bytes / BYTES, "map interval budget")?;
        Ok(Self {
            heap,
            limit,
            floor: 0,
            omitted: u64::MAX,
        })
    }
    fn push(&mut self, mut item: Interval) {
        if item.0 < self.floor {
            return;
        }
        if self.heap.len() < self.limit {
            self.heap.push(item);
            return;
        }
        if item < *self.heap.peek().unwrap() {
            std::mem::swap(&mut *self.heap.peek_mut().unwrap(), &mut item);
        }
        self.omitted = self.omitted.min(item.0);
    }
    fn finish(&mut self) -> Result<bool> {
        // Pop from high to low. No second allocation or list of boundaries.
        let mut boundary = self.omitted;
        while let Some((start, end)) = self.heap.pop() {
            require(end <= boundary, "journal overlap")?;
            boundary = start;
        }
        self.floor = self.omitted;
        self.omitted = u64::MAX;
        Ok(self.floor == u64::MAX)
    }
}

// The reader is bound to one already selected copy, including any
// remapped pages. Subsequent lookups require the same immutable snapshot.
pub(super) struct Checked<F> {
    g: Geometry,
    read: F,
    digest: Hash,
    pub lengths: [u64; 3],
    pub scans: u64,
    pub bytes: usize,
}

impl<F: Fn(u64, &mut Block) -> Result<()>> Checked<F> {
    pub fn open(g: Geometry, digest: Hash, bytes: usize, read: F) -> Result<Self> {
        Self::open_with(g, digest, bytes, read, |_, _, _, _| Ok(()))
    }

    // Additional header-dependent checks may inspect validated ranges on
    // the first pass. Never use them for I/O before the entire map passes.
    pub fn open_with(
        g: Geometry,
        digest: Hash,
        bytes: usize,
        read: F,
        mut inspect: impl FnMut(usize, u64, u64, u64) -> Result<()>,
    ) -> Result<Self> {
        let fixed = g.fixed()?;
        let mut batch = Batch::new(g.rows, bytes)?;
        let mut map = Self {
            g,
            read,
            digest,
            lengths: [0; 3],
            scans: 0,
            bytes: batch.heap.capacity() * BYTES,
        };
        loop {
            let mut lengths = [0u64; 3];
            let mut prev = 0;
            map.walk(|stream, offset, start, len| {
                require(
                    (prev..=2).contains(&stream) && offset == lengths[stream],
                    "map order",
                )?;
                let area = g.area(start, len)?;
                let i = fixed.partition_point(|&(_, end)| end <= start);
                require(
                    fixed.get(i).is_none_or(|r| area.1 <= r.0),
                    "journal overlap",
                )?;
                lengths[stream] = offset.checked_add(len).ok_or("stream length")?;
                if map.scans == 0 {
                    inspect(stream, offset, start, len)?;
                }
                prev = stream;
                batch.push(area);
                Ok(())
            })?;
            require(lengths[0] > 0 && lengths[0] == lengths[1], "stream length")?;
            map.lengths = lengths;
            map.scans += 1;
            if batch.finish()? {
                return Ok(map);
            }
        }
    }

    pub fn walk(&self, visit: impl FnMut(usize, u64, u64, u64) -> Result<()>) -> Result<()> {
        self.g.walk(self.digest, &self.read, visit)
    }

    // Last page whose first key is <= the requested key, then the
    // predecessor within that page. No array of page or row addresses.
    pub fn lookup(&self, stream: usize, offset: u64) -> Result<Option<u64>> {
        Ok(self.run(stream, offset)?.map(|r| r.start))
    }

    // Remaining physical blocks of one row, starting at this offset.
    pub fn run(&self, stream: usize, offset: u64) -> Result<Option<Range<u64>>> {
        if self.lengths.get(stream).is_none_or(|&len| offset >= len) {
            return Ok(None);
        }
        let target = (stream as u32, offset);
        let mut page = [0; BS];
        let (mut lo, mut hi) = (0, self.g.rows.div_ceil(PER));
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            (self.read)(mid, &mut page)?;
            if key(&page) <= target {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        (self.read)(lo, &mut page)?;
        let n = (self.g.rows - lo * PER).min(PER) as usize;
        let rows = &page.as_chunks::<ROW>().0[..n];
        let pos = rows.partition_point(|r| key(r) <= target);
        let r = rows.get(..pos).and_then(|r| r.last()).ok_or("map lookup")?;
        let (s, base) = key(r);
        let (start, len) = (field(r, 16), field(r, 24));
        self.g.area(start, len)?;
        require(s == target.0 && offset - base < len, "map lookup")?;
        Ok(Some(start + (offset - base)..start + len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn geometry(rows: u64) -> Geometry {
        Geometry {
            blocks: 75_198_509_434,
            rows,
            slots: [21, 31],
            maps: [1000, 20_000],
            spare: 60,
            capacity: 256,
            control: 45,
        }
    }

    #[test]
    fn batches_match_small_bitmap_in_every_order() {
        // Four rows, every ordered choice with repetition of 1- or 2-block
        // intervals. A repeated start may land on either side of a cut.
        for code in 0..10usize.pow(4) {
            let rows: [Interval; 4] = std::array::from_fn(|i| {
                let x = (code / 10usize.pow(i as u32) % 10) as u64;
                let start = 1 + x / 2;
                (start, start + 1 + x % 2)
            });
            let mut used = [false; 12];
            let valid = rows
                .iter()
                .all(|&(a, b)| (a..b).all(|x| !std::mem::replace(&mut used[x as usize], true)));
            for k in 1..=4 {
                let mut batch = Batch::new(4, k * BYTES).unwrap();
                let mut result = None;
                for _ in 0..4 {
                    for r in rows {
                        batch.push(r);
                    }
                    match batch.finish() {
                        Ok(false) => continue,
                        Ok(true) => result = Some(true),
                        Err(_) => result = Some(false),
                    }
                    break;
                }
                assert_eq!(result, Some(valid), "{rows:?} {k}");
            }
        }
    }

    fn encode(r: &mut [u8], fields: [u64; 4]) {
        for (v, dst) in fields.into_iter().zip(r.chunks_exact_mut(8)) {
            dst.copy_from_slice(&v.to_le_bytes());
        }
    }

    #[test]
    fn high_addresses_deferred_collision_and_changed_input() {
        let mut g = geometry(4);
        g.blocks = u64::MAX;
        let mut raw = [0; BS];
        let hi = u64::MAX;
        for (r, data) in raw.chunks_exact_mut(ROW).zip([
            [0, 0, hi - 30, 10],
            [0, 10, hi - 50, 5],
            [1, 0, hi - 20, 15],
            [2, 0, hi - 5, 5],
        ]) {
            encode(r, data);
        }
        let verify = |page: Block| {
            Checked::open(g, sha256(&page), BYTES, move |_, b| {
                *b = page;
                Ok(())
            })
        };
        let ok = verify(raw).unwrap();
        assert_eq!(ok.scans, 4);
        assert_eq!(ok.lookup(2, 4).unwrap(), Some(hi - 1));
        for (a, n, msg) in [
            (hi - 5, 6, "journal range"),
            (hi - 6, 5, "journal overlap"),
            (hi - 50, 1, "journal overlap"),
            (hi - 35, 7, "journal overlap"),
            (hi - 51, 10, "journal overlap"),
            (0, 2, "journal range"),
            (hi - 5, 0, "journal range"),
        ] {
            let mut bad = raw;
            encode(&mut bad[3 * ROW..], [2, 0, a, n]);
            assert_eq!(verify(bad).err().unwrap(), msg);
        }
        for (a, b) in g.fixed().unwrap() {
            for (start, len) in [(a - 1, 2), (b - 1, 1)] {
                let mut bad = raw;
                encode(&mut bad[3 * ROW..], [2, 0, start, len]);
                assert_eq!(verify(bad).err().unwrap(), "journal overlap");
            }
        }
        for fail in [true, false] {
            let calls = Cell::new(0);
            let err = Checked::open(g, sha256(&raw), BYTES, |_, b| {
                *b = raw;
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    if fail {
                        return Err("read failure".into());
                    }
                    b[3 * ROW + 24] = 4; // still a valid layout, different bytes
                }
                Ok(())
            })
            .err()
            .unwrap();
            assert_eq!(
                err,
                if fail {
                    "read failure"
                } else {
                    "map hash mismatch"
                }
            );
        }
        assert_eq!(
            Checked::open(g, [0; 32], BYTES - 1, |_, _| unreachable!())
                .err()
                .unwrap(),
            "map interval budget"
        );
    }

    #[test]
    fn million_permuted_rows_without_volume_bitmap() -> Result<()> {
        const N: u64 = 1 << 19;
        const LEN: u64 = 16384;
        const BASE: u64 = 1 << 35;
        let g = geometry(2 * N + 1);
        let addr = |i: u64| BASE + ((i * 65537 + 17) % (2 * N)) * LEN;
        // Generate each page on demand. Even the oracle retains no row array.
        let page = |p: u64, b: &mut Block| -> Result<()> {
            b.fill(0);
            for (i, r) in (p * PER..g.rows).zip(b.chunks_exact_mut(ROW)) {
                let row = if i < 2 * N {
                    [i / N, (i % N) * LEN, addr(i), LEN]
                } else {
                    [2, 0, g.blocks - 1, 1]
                };
                encode(r, row);
            }
            Ok(())
        };
        let mut hash = Sha256::new()?;
        let mut buf = [0; BS];
        for j in 0..g.rows.div_ceil(PER) {
            page(j, &mut buf)?;
            hash.update(&buf)?;
        }
        let digest = hash.finish()?;
        let calls = Cell::new(0);
        let read = |p, b: &mut Block| {
            calls.set(calls.get() + 1);
            page(p, b)
        };
        let budget = 4 << 20;
        let map = Checked::open(g, digest, budget, read)?;
        assert_eq!(map.lengths, [N * LEN, N * LEN, 1]);
        assert_eq!(map.scans, 5);
        assert_eq!(calls.get(), map.scans * g.rows.div_ceil(PER));
        assert_eq!(map.bytes, budget);
        let mut max_reads = 0;
        for s in 0..2 {
            for n in [0, 1, 127, 128, 129, N / 2 - 1, N / 2, N - 1] {
                for off in [0, LEN - 1] {
                    calls.set(0);
                    assert_eq!(
                        map.lookup(s, n * LEN + off)?,
                        Some(addr(s as u64 * N + n) + off)
                    );
                    max_reads = max_reads.max(calls.get());
                }
            }
            assert_eq!(map.lookup(s, N * LEN)?, None);
        }
        assert_eq!(map.lookup(2, 0)?, Some(g.blocks - 1));
        assert_eq!(map.lookup(3, 0)?, None);
        assert!(max_reads <= 15);
        let mut count = 0;
        map.walk(|s, offset, start, len| {
            if s < 2 {
                assert_eq!((offset, start, len), ((count % N) * LEN, addr(count), LEN));
            } else {
                assert_eq!((s, offset, start, len), (2, 0, g.blocks - 1, 1));
            }
            count += 1;
            Ok(())
        })?;
        assert_eq!(count, g.rows);
        println!(
            "map rows={count} bytes={} scans={} pages={} max_lookup={max_reads}",
            map.bytes,
            map.scans,
            g.rows.div_ceil(PER)
        );
        Ok(())
    }

    // Invoked in a fresh process per budget by tests/map-memory.sh.
    #[test]
    #[ignore = "requires the isolated map-memory.sh fixture"]
    fn file_profile() -> Result<()> {
        use std::{fs::File, io::Read, os::unix::fs::FileExt};
        const N: u64 = 1 << 19;
        let g = geometry(2 * N);
        let bytes = std::env::var("E4GR_TEST_MAP_BYTES")
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let f = File::open("map.bin").unwrap();
        let mut expected = [0; 32];
        File::open("map.sha256")
            .unwrap()
            .read_exact(&mut expected)
            .unwrap();
        let calls = Cell::new(0u64);
        let read = |j, b: &mut Block| {
            calls.set(calls.get() + 1);
            f.read_exact_at(b, j * BS as u64).map_err(|e| e.to_string())
        };
        let result = Checked::open(g, expected, bytes, read);
        if std::env::var_os("E4GR_TEST_MAP_OVERLAP").is_some() {
            assert_eq!(result.err().unwrap(), "journal overlap");
            println!("collision_reads={}", calls.get());
            return Ok(());
        }
        let map = result?;
        assert_eq!(map.lengths, [N, N, 0]);
        assert_eq!(map.scans, g.rows.div_ceil((bytes / BYTES) as u64));
        assert_eq!(calls.get(), map.scans * (g.rows / PER));
        assert!(map.bytes <= bytes);
        println!(
            "interval_bytes={} passes={} page_reads={}",
            map.bytes,
            map.scans,
            calls.get()
        );
        for i in [0, 127, 128, N - 1, N, N + 1, 2 * N - 1] {
            let pos = map.lookup((i / N) as usize, i % N)?.unwrap();
            println!("lookup={i} physical={pos}");
        }
        Ok(())
    }
}
