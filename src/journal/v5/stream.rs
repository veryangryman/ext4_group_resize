// SPDX-License-Identifier: GPL-2.0-only
//! Disposable D0/D1 while projecting. Only the completed S run may
//! become a checkpoint dependency. Every buffer here is a fixed size.
use super::*;
use crate::{ffi::Sha256, inventory::external::scratch};

pub(super) const ROWS: usize = 64;
const ROW: usize = BS / ROWS;
type Entry = [u8; ROW];

pub(super) trait Pages {
    fn len(&self) -> usize;
    fn load(&self, addr: usize) -> Result<Block>;
}
pub(super) trait Temporary: Pages {
    fn save(&mut self, addr: usize, page: &Block) -> Result<()>;
}

impl Pages for Vec<Block> {
    fn len(&self) -> usize {
        Vec::len(self)
    }
    fn load(&self, addr: usize) -> Result<Block> {
        self.get(addr)
            .copied()
            .ok_or_else(|| "temporary address".into())
    }
}
impl Temporary for Vec<Block> {
    fn save(&mut self, addr: usize, page: &Block) -> Result<()> {
        *self.get_mut(addr).ok_or("temporary address")? = *page;
        Ok(())
    }
}

fn write(disk: &mut impl Temporary, addr: usize, b: &Block) -> Result<()> {
    scratch::stage(|| disk.save(addr, b))
}

#[derive(Default)]
pub(super) struct Directory {
    pub counts: [usize; 3],
    pairs_at: usize,
    base: usize,
}

pub(super) struct Spool {
    pub d: [Runs; 2],
    info: Directory,
    rows: [Entry; ROWS],
    pairs: Block,
    cursor: usize,
    last: u32,
}

impl Spool {
    pub fn new(d: [Runs; 2]) -> Self {
        Self {
            d,
            info: Directory::default(),
            rows: [[0; ROW]; ROWS],
            pairs: [0; BS],
            cursor: 0,
            last: 0,
        }
    }

    fn push(&mut self, disk: &mut impl Temporary, page: &Block) -> Result<()> {
        let a = self.d[0]
            .get(self.cursor)
            .ok_or("temporary payload capacity")?;
        write(disk, a, page)?;
        self.cursor += 1;
        Ok(())
    }

    fn flush_pairs(&mut self, disk: &mut impl Temporary) -> Result<()> {
        let b = std::mem::replace(&mut self.pairs, [0; BS]);
        self.push(disk, &b)
    }

    pub fn pair(&mut self, disk: &mut impl Temporary, a: u32, b: u32) -> Result<()> {
        let n = self.info.counts[2];
        if n == 0 {
            self.info.pairs_at = self.cursor;
        }
        require(
            self.cursor == self.info.pairs_at + n / 512
                && a > self.last
                && a >= 11
                && b >= 11
                && a != b,
            "invalid temporary pairs",
        )?;
        self.last = a;
        put32(&mut self.pairs, n % 512 * 8, a);
        put32(&mut self.pairs, n % 512 * 8 + 4, b);
        self.info.counts[2] += 1;
        if n % 512 == 511 {
            self.flush_pairs(disk)?;
        }
        Ok(())
    }

    fn finish_pairs(&mut self, disk: &mut impl Temporary) -> Result<()> {
        let n = self.info.counts[2];
        if !n.is_multiple_of(512) && self.cursor == self.info.pairs_at + n / 512 {
            self.flush_pairs(disk)?;
        }
        Ok(())
    }

    pub fn record(
        &mut self,
        disk: &mut impl Temporary,
        addr: u64,
        undo: bool,
        data: &Block,
    ) -> Result<()> {
        self.finish_pairs(disk)?;
        let n = self.info.counts[0];
        let mut r = [0; ROW];
        put(
            &mut r,
            0,
            usize::try_from(addr).map_err(|_| "temporary address")?,
        );
        put(&mut r, 8, self.cursor);
        r[16] = u8::from(undo);
        r[24..56].copy_from_slice(&sha256(data));
        self.push(disk, data)?;
        self.rows[n % ROWS] = r;
        self.info.counts[0] += 1;
        self.info.counts[1] += usize::from(undo);
        if n % ROWS == ROWS - 1 {
            self.flush_rows(disk)?;
        }
        Ok(())
    }

    fn flush_rows(&mut self, disk: &mut impl Temporary) -> Result<()> {
        let n = self.info.counts[0];
        let addr = self.d[1]
            .get((n - 1) / ROWS)
            .ok_or("temporary directory capacity")?;
        self.rows[..1 + (n - 1) % ROWS].sort_unstable_by_key(|r| number(r, 0));
        write(disk, addr, self.rows.as_flattened().try_into().unwrap())?;
        self.rows.fill([0; ROW]);
        Ok(())
    }

    // Merge sorted pages between two disjoint regions of D1. The map
    // can fragment either region at any block boundary.
    pub fn finish(
        &mut self,
        disk: &mut impl Temporary,
        mut expected: impl Iterator<Item = Result<(u64, bool)>>,
    ) -> Result<()> {
        self.finish_pairs(disk)?;
        let n = self.info.counts[0];
        if !n.is_multiple_of(ROWS) {
            self.flush_rows(disk)?;
        }
        let pages = n.div_ceil(ROWS);
        let mut width = ROWS;
        while width < n {
            require(pages * 2 <= self.d[1].len(), "temporary merge capacity")?;
            let out = pages - self.info.base;
            for start in (0..n).step_by(width * 2) {
                let mid = n.min(start + width);
                let end = n.min(start + width * 2);
                let (mut i, mut j) = (start, mid);
                let mut left = self.info.reader(&self.d[1]);
                let mut right = self.info.reader(&self.d[1]);
                for k in start..end {
                    let take_first = j == end
                        || (i < mid
                            && number(&left.get(disk, i)?, 0) < number(&right.get(disk, j)?, 0));
                    let (from, reader) = if take_first {
                        (&mut i, &mut left)
                    } else {
                        (&mut j, &mut right)
                    };
                    self.rows[k % ROWS] = reader.get(disk, *from)?;
                    *from += 1;
                    if k % ROWS == ROWS - 1 || k + 1 == end {
                        write(
                            disk,
                            self.d[1].at(out + k / ROWS),
                            self.rows.as_flattened().try_into().unwrap(),
                        )?;
                        self.rows.fill([0; ROW]);
                    }
                }
            }
            self.info.base = out;
            width *= 2;
        }
        let mut entries = self.info.reader(&self.d[1]);
        for i in 0..n {
            let r = &entries.get(disk, i)?;
            let a = number(r, 0);
            let off = number(r, 8);
            require(
                a < disk.len()
                    && r[16] <= 1
                    && off < self.cursor
                    && expected.next().transpose()? == Some((a as u64, r[16] != 0)),
                "temporary write order",
            )?;
            require(
                sha256(&disk.load(self.d[0].at(off))?) == get(r, 24),
                "temporary payload mismatch",
            )?;
        }
        require(
            expected.next().transpose()?.is_none(),
            "short temporary directory",
        )
    }

    pub fn into_parts(self) -> ([Runs; 2], Directory) {
        (self.d, self.info)
    }
}

// One page per input run. A new pass gets a fresh reader because the
// two halves of D1 alternate between input and output.
pub(super) struct Entries<'a> {
    dir: &'a Runs,
    base: usize,
    cached: Option<usize>,
    page: Block,
}
impl Entries<'_> {
    pub fn get(&mut self, disk: &impl Pages, i: usize) -> Result<Entry> {
        let page = self.base + i / ROWS;
        if self.cached != Some(page) {
            self.page = disk.load(self.dir.get(page).ok_or("directory capacity")?)?;
            self.cached = Some(page);
        }
        Ok(get(&self.page, i % ROWS * ROW))
    }
}

impl Directory {
    pub fn reader<'a>(&self, dir: &'a Runs) -> Entries<'a> {
        Entries {
            dir,
            base: self.base,
            cached: None,
            page: [0; BS],
        }
    }

    pub fn pair_start(&self) -> usize {
        self.pairs_at
    }

    fn row<'a>(&self, disk: &'a [Block], dir: &Runs, i: usize) -> &'a Entry {
        let off = i % ROWS * ROW;
        disk[dir.at(self.base + i / ROWS)][off..off + ROW]
            .try_into()
            .unwrap()
    }
    fn ordered<'a>(&self, disk: &'a [Block], map: &Map, h: &Header, i: usize) -> &'a Entry {
        // Address zero is the last batch for a density change.
        let pos = (i + usize::from(h.ipg[0] != h.ipg[1])) % self.counts[0];
        self.row(disk, &map.streams[1], pos)
    }
    fn data<'a>(&self, disk: &'a [Block], map: &Map, r: &Entry) -> &'a Block {
        &disk[map.streams[0].at(number(r, 8))]
    }
    fn pair_page<'a>(&self, disk: &'a [Block], map: &Map, i: usize) -> &'a Block {
        &disk[map.streams[0].at(self.pairs_at + i)]
    }
}

pub(super) fn digest(disk: &[Block], stream: &Runs) -> Result<Hash> {
    let mut hash = Sha256::new()?;
    for addr in stream.iter() {
        hash.update(&disk[addr])?;
    }
    hash.finish()
}

pub(super) fn copy(
    disk: &mut [Block],
    src: &Runs,
    dst: &Runs,
    left: &mut usize,
    io: &mut Io,
) -> Result<bool> {
    require(src.len() == dst.len(), "plan copy length")?;
    for (from, to) in src.iter().zip(dst.iter()) {
        if *left == 0 {
            return Ok(false);
        }
        *left -= 1;
        let data = disk[from];
        io.store(disk, to, &data)?;
        require(disk[to] == disk[from], "plan copy mismatch")?;
    }
    Ok(true)
}

fn descriptor(row: &mut [u8], addr: usize, batch: usize, new: &Block, old: Option<&Block>) {
    put(row, 0, addr);
    put(row, 8, batch);
    row[24..56].copy_from_slice(&sha256(new));
    if let Some(old) = old {
        put32(row, 16, 1);
        row[56..88].copy_from_slice(&sha256(old));
    }
}

impl Directory {
    pub fn assemble(
        &self,
        disk: &mut [Block],
        map: &Map,
        h: &Header,
        left: &mut usize,
        io: &mut Io,
    ) -> Result<Option<Hash>> {
        let r = h.staged()?;
        let [n, _, pairs] = self.counts;
        let (_, length) = r.sizes();
        let out = map.streams[2].slice(planning::STAGES..planning::STAGES + length);
        let mut future = h.next(PREPARED, 0);
        let changes = (0..n).map(|i| {
            let row = self.ordered(disk, map, h, i);
            let addr = number(row, 0);
            (
                addr,
                self.data(disk, map, row),
                (row[16] != 0).then_some(&disk[addr]),
            )
        });
        let moves = plan::Pairs::new(pairs, |i| {
            let page = self.pair_page(disk, map, i / 512);
            (word(page, i % 512 * 8), word(page, i % 512 * 8 + 4))
        });
        future.manifests = plan::roots(disk, h, map, changes, moves)?;
        let mut page = [0; BS];
        plan::prefix(&mut page, &future, self.counts, h.batches());
        let mut written = 0;
        let mut hash = Sha256::new()?;
        let mut emit = |disk: &mut [Block], b: &Block| -> Result<bool> {
            let addr = out.get(written).ok_or("excess plan block")?;
            if !planning::store(disk, std::iter::once(addr), b, left, io)? {
                return Ok(false);
            }
            hash.update(b)?;
            written += 1;
            Ok(true)
        };
        if !emit(disk, &page)? {
            return Ok(None);
        }
        for start in (0..n).step_by(46) {
            page.fill(0);
            for i in start..n.min(start + 46) {
                let row = self.ordered(disk, map, h, i);
                let a = number(row, 0);
                let off = 88 * (i - start);
                descriptor(
                    &mut page[off..off + 88],
                    a,
                    r.batch(i),
                    self.data(disk, map, row),
                    (row[16] != 0).then_some(&disk[a]),
                );
            }
            if !emit(disk, &page)? {
                return Ok(None);
            }
        }
        for i in 0..pairs.div_ceil(512) {
            page = *self.pair_page(disk, map, i);
            if !emit(disk, &page)? {
                return Ok(None);
            }
        }
        for undo in [false, true] {
            for i in 0..n {
                let row = self.ordered(disk, map, h, i);
                if undo && row[16] == 0 {
                    continue;
                }
                page = if undo {
                    disk[number(row, 0)]
                } else {
                    *self.data(disk, map, row)
                };
                if !emit(disk, &page)? {
                    return Ok(None);
                }
            }
        }
        require(written == length, "short plan stream")?;
        let sum = hash.finish()?;
        require(digest(disk, &out)? == sum, "staged plan mismatch")?;
        println!(
            "plan_stream blocks={length} directory_pages={} pair_pages={}",
            n.div_ceil(ROWS),
            pairs.div_ceil(512)
        );
        Ok(Some(sum))
    }
}

// At PREPARED both copies must be complete and identical, with no degraded
// reads. Check canonical index bytes and both manifests page by page.
pub(super) fn verify(disk: &[Block], map: &Map, h: &Header, hash: Hash) -> Result<()> {
    let recipe = h.staged()?;
    let [n, u, pairs] = recipe.counts();
    let (index, length) = recipe.sizes();
    let d = map.streams[0].slice(0..length);
    require(
        index == h.root_len
            && digest(disk, &d)? == hash
            && digest(disk, &d.slice(0..index))? == h.root
            && d.iter()
                .zip(map.streams[1].iter())
                .all(|(a, b)| disk[a] == disk[b]),
        "prepared copies differ",
    )?;
    let page = |i: usize| &disk[d.at(i)];
    let mut buf = [0; BS];
    plan::prefix(&mut buf, h, [n, u, pairs], h.batches());
    require(page(0) == &buf, "invalid prepared prefix")?;
    map.check_targets(disk, h, n, page)?;
    let row = |i: usize| &page(1 + i / 46)[i % 46 * 88..][..88];
    let mut undo = 0;
    let mut prev = None;
    for i in 0..n {
        let a = number(row(i), 0);
        let last = i + 1 == n && h.ipg[0] != h.ipg[1];
        let protected = word(row(i), 16) == 1;
        require(
            a < disk.len()
                && !recipe.excludes(a)
                && if last {
                    a == 0 && protected
                } else {
                    a != 0 && prev.is_none_or(|p| a > p)
                },
            "invalid prepared address",
        )?;
        prev = Some(a);
        if protected {
            require(
                undo < u && page(index + n + undo) == &disk[a],
                "prepared undo mismatch",
            )?;
            undo += 1;
        }
        if i % 46 == 0 {
            buf.fill(0);
        }
        let off = i % 46 * 88;
        descriptor(
            &mut buf[off..off + 88],
            a,
            recipe.batch(i),
            page(index + i),
            protected.then_some(&disk[a]),
        );
        if i % 46 == 45 || i + 1 == n {
            require(&buf == page(1 + i / 46), "prepared descriptor mismatch")?;
        }
    }
    require(undo == u, "prepared undo count")?;
    let pair_start = 1 + n.div_ceil(46);
    let moves = plan::Pairs::new(pairs, |i| {
        let p = page(pair_start + i / 512);
        (word(p, i % 512 * 8), word(p, i % 512 * 8 + 4))
    });
    let mut last = 10;
    for (a, b) in moves.iter() {
        require(a > last && b >= 11 && a != b, "invalid prepared pair")?;
        last = a;
    }
    if !pairs.is_multiple_of(512) {
        require(
            zero(&page(index - 1)[pairs % 512 * 8..]),
            "prepared pair padding",
        )?;
    }
    let changes = (0..n).map(|i| {
        let a = number(row(i), 0);
        (
            a,
            page(index + i),
            (word(row(i), 16) == 1).then_some(&disk[a]),
        )
    });
    require(
        plan::roots(disk, h, map, changes, moves)? == h.manifests,
        "prepared manifests differ",
    )
}

#[test]
fn fragmented_spool_and_multi_page_pairs() {
    // Nine directory pages, four merge passes and three move pages.
    const N: usize = 513;
    let cap = N + 20;
    let mut disk = vec![[0; BS]; cap * 2];
    let mut left = usize::MAX;
    let empty = Runs::default();
    let mut stage = Spool::new([
        (0..cap * 2).step_by(2).rev().collect(),
        (1..cap * 2).step_by(2).collect(),
    ]);
    assert!(size_of::<Spool>() < 3 * BS);
    scratch::project(&mut disk, 0..0, 16, &mut left, |disk| {
        for i in (0..N).rev() {
            if i == 200 {
                for j in 11..1036 {
                    stage.pair(disk, j, j + 1)?;
                }
            }
            let mut b = [0; BS];
            put(&mut b, 0, i);
            stage.record(disk, i as u64, i % 2 == 0, &b)?;
        }
        stage.finish(disk, (0..N).map(|i| Ok((i as u64, i % 2 == 0))))
    })
    .unwrap()
    .unwrap();
    let ([d0, d1], info) = stage.into_parts();
    let map = Map {
        streams: [d0, d1, empty],
        ..Map::default()
    };
    assert_eq!(info.counts, [N, 257, 1025]);
    for i in 0..N {
        let row = info.row(&disk, &map.streams[1], i);
        assert_eq!(number(info.data(&disk, &map, row), 0), i);
    }
    for i in 0..1025 {
        assert_eq!(
            word(info.pair_page(&disk, &map, i / 512), i % 512 * 8),
            i as u32 + 11
        );
    }
    assert!(zero(&info.pair_page(&disk, &map, 2)[8..]));
}
