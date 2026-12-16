// SPDX-License-Identifier: GPL-2.0-only
//! A directory of the latest sealed level of each multi-run sort, for the
//! single-threaded test harness. No process-local page IDs on disk.
mod prefix;
use super::*;
use crate::ffi::Sha256;
use crate::inventory::external::{FAN_IN, Paged, Sortable, scratch};
use crate::journal::budget::{MAX, ROW, first_fit};
use std::{cell::RefCell, ops::Range};
#[derive(Clone, Debug, PartialEq, Eq)]
struct Level {
    id: usize,
    tag: [u8; 4],
    size: usize,
    count: usize,
    width: usize,
    pass: usize,
    pages: Range<usize>,
    input: Hash,
    output: Hash,
}
impl Level {
    fn width_after(&self) -> Result<usize> {
        let mut width = self.width;
        require(width > 0 && width < self.count, "invalid merge width")?;
        for _ in 0..self.pass {
            require(width < self.count, "invalid merge pass")?;
            width = width.checked_mul(FAN_IN).ok_or("merge width overflow")?;
        }
        Ok(width)
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct Book(Vec<Level>);
impl Book {
    fn root(&self, h: &Header) -> Result<Block> {
        let wide = h.staged()?.wide_merges;
        let mut b = [0; BS];
        b[..8].copy_from_slice(b"E4GRCHK1");
        b[8..24].copy_from_slice(&h.op);
        put(&mut b, 24, h.progress);
        put32(&mut b, 32, if wide { 3 } else { 2 });
        put32(&mut b, 36, h.progress as u32);
        put(&mut b, 40, self.0.len() * ROW);
        b[48..80].copy_from_slice(&h.params);
        for (r, l) in b[80..].chunks_exact_mut(ROW).zip(&self.0) {
            let narrow = |n| u32::try_from(n).map_err(|_| "merge field overflow");
            put32(r, 0, narrow(l.id)?);
            r[4..8].copy_from_slice(&l.tag);
            if wide {
                // The length in pages is determined by count and row size.
                put(r, 8, l.count);
                put32(r, 28, narrow(l.size)?);
            } else {
                put32(r, 8, narrow(l.size)?);
                put32(r, 12, narrow(l.count)?);
                put32(r, 28, narrow(l.pages.len())?);
            }
            put32(r, 16, narrow(l.width)?);
            put32(r, 20, narrow(l.pass)?);
            put32(r, 24, narrow(l.pages.start)?);
            r[32..64].copy_from_slice(&l.input);
            r[64..96].copy_from_slice(&l.output);
        }
        Ok(b)
    }

    // Allocate before replacing the entry. Its old extent must survive both
    // slot publications even when the new level belongs to the same stream.
    fn allocate(&self, limit: usize, n: usize) -> Result<Range<usize>> {
        first_fit(self.0.iter().map(|l| l.pages.clone()), limit, n)
    }
}

fn extent(h: &Header, s: &Runs) -> Result<Runs> {
    let recipe = h.staged()?;
    require(
        recipe.fits(s.len(), recipe.scratch()),
        "merge scratch length",
    )?;
    Ok(s.slice(s.len() - recipe.saved_pages..s.len()))
}

fn decode_book(h: &Header, b: &Block) -> Result<Book> {
    let recipe = h.staged()?;
    let wide = recipe.wide_merges;
    require(
        word(b, 32) == if wide { 3 } else { 2 },
        "invalid merge checkpoint",
    )?;
    let bytes = number(b, 40);
    require(
        bytes > 0 && bytes <= MAX * ROW && bytes.is_multiple_of(ROW),
        "invalid merge directory",
    )?;
    let mut book = Book::default();
    let mut steps = 0;
    for r in b[80..80 + bytes].chunks_exact(ROW) {
        let field = |off| word(r, off) as usize;
        let start = field(24);
        let size = field(if wide { 28 } else { 8 });
        require((1..=BS).contains(&size), "invalid merge entry")?;
        let count = if wide { number(r, 8) } else { field(12) };
        let n = if wide {
            count.div_ceil(BS / size)
        } else {
            field(28)
        };
        require(
            start < recipe.saved_pages && n > 0 && n <= recipe.saved_pages - start,
            "invalid merge extent",
        )?;
        let level = Level {
            id: field(0),
            tag: get(r, 4),
            size,
            count,
            width: field(16),
            pass: field(20),
            pages: start..start + n,
            input: get(r, 32),
            output: get(r, 64),
        };
        require(
            level.id > 0
                && level.count.div_ceil(BS / level.size) == n
                && book.0.iter().all(|prev| {
                    prev.id < level.id && (prev.pages.end <= start || start + n <= prev.pages.start)
                }),
            "invalid merge entry",
        )?;
        if let Some(prev) = book.0.last() {
            require(prev.width_after()? >= prev.count, "unfinished merge stream")?;
        }
        level.width_after()?;
        steps += 1 + level.pass;
        book.0.push(level);
    }
    require(
        steps == h.progress && *b == book.root(h)?,
        "invalid merge checkpoint",
    )?;
    Ok(book)
}

#[test]
fn wide_merge_checkpoint_preserves_count_and_checks_derived_extent() -> Result<()> {
    let mut h = test_header();
    h.progress = 1;
    h.blocks = 1 << 30;
    h.volume_blocks = h.blocks;
    let mut recipe = Recipe::pending_inputs(h.ipg, [1, 0, 8])?
        .configure_for([64, 1, u32::MAX as usize], h.blocks, Vec::new())?
        .bounded_for(5, 5, 1 << 26, h.blocks)?;
    recipe.wide_merges = true;
    h.recipe = Some(recipe);
    let raw = h.encode();
    assert_eq!(word(&raw, 2572), 2);
    assert_eq!(Recipe::decode(&raw)?, h.recipe);
    let mut bad = raw;
    put32(&mut bad, 2572, 3);
    assert!(Recipe::decode(&bad).is_err());
    let rows = (1usize << 32) + 1;
    let book = Book(vec![Level {
        id: 1,
        tag: *b"WALK",
        size: 16,
        count: rows,
        width: 8192,
        pass: 0,
        pages: 1..1 + rows.div_ceil(256),
        input: [7; 32],
        output: [8; 32],
    }]);
    let root = book.root(&h)?;
    assert_eq!(word(&root, 32), 3);
    assert_eq!(number(&root, 88), rows);
    assert_eq!(word(&root, 108), 16);
    assert_eq!(decode_book(&h, &root)?, book);
    for (offset, value) in [
        (32, 2),
        (108, 0),
        (108, 4097),
        (104, 1 << 26),
        (92, u32::MAX),
    ] {
        let mut bad = root;
        put32(&mut bad, offset, value);
        assert!(decode_book(&h, &bad).is_err());
    }
    h.recipe.as_mut().unwrap().wide_merges = false;
    assert!(decode_book(&h, &root).is_err());
    assert!(book.root(&h).is_err());
    Ok(())
}

pub(super) fn read(
    h: &Header,
    b: &Block,
    scratch: usize,
    read: impl Fn(usize, &mut Block) -> Result<()>,
) -> Result<Option<Book>> {
    let recipe = h.staged()?;
    require(
        recipe.fits(scratch, recipe.scratch()),
        "merge scratch length",
    )?;
    let tail = scratch - recipe.saved_pages..scratch;
    let book = decode_book(h, b)?;
    for l in &book.0 {
        let mut hash = Sha256::new()?;
        let mut remaining = l.count;
        let mut padding = true;
        let mut page = [0; BS];
        for i in l.pages.clone() {
            read(tail.start + i, &mut page)?;
            let n = remaining.min(BS / l.size);
            hash.update(&page)?;
            padding &= zero(&page[n * l.size..]);
            remaining -= n;
        }
        if hash.finish()? != l.output {
            return Ok(None);
        }
        require(padding, "invalid merge padding")?;
    }
    Ok(Some(book))
}

use block_io::{BlockIo, FileBlocks};
use std::rc::Rc;
use stream::{Pages, Temporary};

pub(super) enum Store {
    Snapshot(Vec<Block>, Io),
    Live(FileBlocks, Rc<planning::Input>),
}

impl Pages for Store {
    fn len(&self) -> usize {
        match self {
            Self::Snapshot(disk, _) => disk.len(),
            Self::Live(file, _) => file.blocks() as usize,
        }
    }
    fn load(&self, addr: usize) -> Result<Block> {
        match self {
            Self::Snapshot(disk, _) => disk.load(addr),
            Self::Live(_, input) => {
                let mut page = [0; BS];
                input.page(addr, &mut page)?;
                Ok(page)
            }
        }
    }
}
impl Temporary for Store {
    fn save(&mut self, addr: usize, page: &Block) -> Result<()> {
        match self {
            Self::Snapshot(disk, _) => disk.save(addr, page),
            Self::Live(_, input) => input.temporary(addr, page),
        }
    }
}

impl Store {
    fn persist(&mut self, addr: usize, page: &Block, left: &mut usize) -> Result<bool> {
        match self {
            Self::Snapshot(disk, io) => {
                planning::store(disk, std::iter::once(addr), page, left, io)
            }
            Self::Live(file, input) => {
                input.check()?;
                file.store(addr as u64, page)?;
                input.written()?;
                *left -= 1;
                Ok(true)
            }
        }
    }
    fn publish(&mut self, h: &Header, next: &mut Header, left: &mut usize) -> Result<bool> {
        match self {
            Self::Snapshot(disk, io) => next.publish_until(disk, left, io),
            Self::Live(file, input) => {
                input.check()?;
                completion::direct::validate_next(h, next)?;
                completion::direct::publish(file, h, next)?;
                input.written()?;
                *left -= 2;
                Ok(true)
            }
        }
    }
}

struct Session {
    store: Store,
    h: Header,
    s: Runs,
    spool: Option<stream::Spool>,
    book: Book,
    saved: usize,
    started: usize,
    restored: usize,
    skipped: usize,
}

thread_local! {
    static CURRENT: RefCell<Option<Session>> = const { RefCell::new(None) };
}

pub(crate) fn streaming() -> bool {
    CURRENT.with_borrow(|s| s.as_ref().is_some_and(|s| s.spool.is_some()))
}

// Only pending PAR5 recipes can seal the actual number of merge points.
// Older runs may already have checkpoints from later placements. Replay
// that prefix in the original order and verify every saved stream first.
pub(crate) fn projection_complete() -> bool {
    CURRENT.with_borrow(|session| {
        session.as_ref().is_some_and(|s| {
            s.h.recipe.as_ref().is_some_and(Recipe::pending)
                && s.restored == s.saved
                && crate::sample::captured()
        })
    })
}

fn spool(f: impl FnOnce(&mut stream::Spool, &mut Store) -> Result<()>) -> Result<()> {
    CURRENT.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or("missing merge session")?;
        f(
            s.spool.as_mut().ok_or("missing temporary stream")?,
            &mut s.store,
        )
    })
}

pub(crate) fn record(addr: u64, undo: bool, data: &Block) -> Result<()> {
    spool(|w, disk| w.record(disk, addr, undo, data))
}
pub(crate) fn pair(from: u32, to: u32) -> Result<()> {
    spool(|w, disk| w.pair(disk, from, to))
}
pub(crate) fn complete(rows: impl Iterator<Item = Result<(u64, bool)>>) -> Result<()> {
    spool(|w, disk| w.finish(disk, rows))
}

pub(super) fn run<T>(
    disk: &mut Vec<Block>,
    h: &mut Header,
    [d0, d1, s]: [Runs; 3],
    book: Book,
    io: &mut Io,
    build: impl FnOnce() -> Result<T>,
) -> Result<(T, Option<stream::Directory>)> {
    if h.staged()?.levels == 0 && !h.staged()?.pending() {
        return Ok((build()?, None));
    }
    let store = Store::Snapshot(std::mem::take(disk), std::mem::take(io));
    let (store, result) = execute(store, h, [d0, d1, s], book, build);
    let Store::Snapshot(volume, transport) = store else {
        unreachable!()
    };
    *disk = volume;
    *io = transport;
    result
}

pub(super) fn execute<T>(
    store: Store,
    h: &mut Header,
    [d0, d1, s]: [Runs; 3],
    book: Book,
    build: impl FnOnce() -> Result<T>,
) -> (Store, Result<(T, Option<stream::Directory>)>) {
    let saved = book.0.len();
    let r = h.recipe.as_ref().expect("validated recipe");
    let live = matches!(store, Store::Live(..));
    let session = Session {
        store,
        h: h.clone(),
        s,
        spool: (live || r.pending()).then(|| stream::Spool::new([d0, d1])),
        book,
        saved,
        started: 0,
        restored: 0,
        skipped: 0,
    };
    assert!(CURRENT.replace(Some(session)).is_none());
    let result = build();
    let session = CURRENT.take().unwrap();
    *h = session.h;
    let result = (|| {
        let directory = session.spool.map(|w| w.into_parts().1);
        let projection = result?;
        require(
            (h.staged()?.pending() || h.progress == h.staged()?.levels)
                && session.saved == session.restored,
            "merge schedule mismatch",
        )?;
        println!(
            "restored_streams={} skipped_merges={} points={}",
            session.restored, session.skipped, h.progress
        );
        Ok((projection, directory))
    })();
    (session.store, result)
}

impl Session {
    fn publish<T: Sortable>(
        &mut self,
        mut l: Level,
        stream: &Stream,
        pages: &Paged<T>,
        reused: usize,
    ) -> Result<()> {
        let tail = extent(&self.h, &self.s)?;
        require(
            self.h.progress < self.h.staged()?.levels,
            "merge schedule mismatch",
        )?;
        l.pages = self
            .book
            .allocate(tail.len(), l.count.div_ceil(BS / l.size))?;
        let addresses = tail.slice(l.pages.clone());
        if let Some(prev) = self.book.0.last() {
            if prev.id == l.id {
                require(
                    prev.pass + 1 == l.pass && prev.input == l.input,
                    "merge stream discontinuity",
                )?;
                self.book.0.pop();
            } else {
                require(
                    prev.id < l.id && prev.width_after()? >= prev.count && l.pass == 0,
                    "merge stream discontinuity",
                )?;
            }
        }
        require(self.book.0.len() < MAX, "merge directory capacity")?;
        let mut next = self.h.next(PLANNING, self.h.progress + 1);
        next.root_start = self.h.progress % 2;
        next.root_len = 1;
        println!(
            "merge_point={} stream={} pass={} pages={}..{}",
            next.progress, l.id, l.pass, l.pages.start, l.pages.end
        );
        l.output = stream.snapshot(pages, l.width_after()?, |i, b| {
            if i < reused {
                return require(
                    self.store.load(addresses.at(i))? == *b,
                    "changed merge prefix",
                );
            }
            scratch::publish(|left| self.store.persist(addresses.at(i), b, left))
        })?;
        self.book.0.push(l);
        let root = self.book.root(&next)?;
        next.root = sha256(&root);
        scratch::publish(|left| {
            if !self
                .store
                .persist(self.s.at(next.root_start), &root, left)?
            {
                return Ok(false);
            }
            require(
                next.follows(&self.h)
                    && sha256(&self.store.load(self.s.at(next.root_start))?) == next.root,
                "merge verification",
            )?;
            if !self.store.publish(&self.h, &mut next, left)? {
                return Ok(false);
            }
            self.h = next;
            Ok(true)
        })
    }
}

// Replaying the source stream verifies its identity without sorting it.
// The unordered fingerprint separately checks preservation of every row.
#[derive(Default)]
pub(crate) struct Stream {
    id: usize,
    saved: Option<Level>,
    count: usize,
    input: Hash,
    bag: [u64; 4],
}
fn add(sum: &mut [u64; 4], bytes: &[u8]) {
    for (i, part) in sha256(bytes).chunks_exact(8).enumerate() {
        sum[i] = sum[i].wrapping_add(u64::from_le_bytes(part.try_into().unwrap()));
    }
}
impl Stream {
    pub(crate) fn start() -> Self {
        CURRENT.with_borrow_mut(|s| {
            let Some(s) = s else { return Self::default() };
            if s.h.recipe.as_ref().is_some_and(|r| r.levels == 0) {
                return Self::default();
            }
            s.started += 1;
            Self {
                id: s.started,
                saved: s.book.0.iter().find(|l| l.id == s.started).cloned(),
                ..Default::default()
            }
        })
    }
    pub(crate) fn push<T: Sortable>(&mut self, row: T) -> bool {
        if self.id == 0 {
            return false;
        }
        let mut buffer = [0; BS + 32];
        let encoded = &mut buffer[..32 + T::SIZE];
        encoded[..32].copy_from_slice(&self.input);
        row.encode(&mut encoded[32..]);
        self.input = sha256(encoded);
        add(&mut self.bag, &encoded[32..]);
        self.count += 1;
        self.saved.is_some()
    }
    pub(crate) fn finish<T: Sortable>(&self, pages: &mut Paged<T>, width: usize) -> Result<usize> {
        if self.id == 0 {
            scratch::observe(pages.len(), width, T::SIZE)?;
            return Ok(0);
        }
        let Some(l) = &self.saved else {
            self.save(pages, width, 0, 0)?;
            return Ok(0);
        };
        require(
            l.tag == T::TAG
                && l.size == T::SIZE
                && l.count == self.count
                && l.input == self.input
                && l.width == width,
            "merge input mismatch",
        )?;
        CURRENT.with_borrow_mut(|s| -> Result<()> {
            let s = s.as_mut().unwrap();
            s.restored += 1;
            s.skipped += l.pass;
            for addr in extent(&s.h, &s.s)?.slice(l.pages.clone()).iter() {
                let n = (l.count - pages.len()).min(BS / T::SIZE);
                for bytes in s.store.load(addr)?[..n * T::SIZE].chunks_exact(T::SIZE) {
                    pages.push(T::decode(bytes)?)?;
                }
            }
            Ok(())
        })?;
        pages.seal()?;
        require(
            self.snapshot(pages, l.width_after()?, |_, _| Ok(()))? == l.output,
            "merge roundtrip",
        )?;
        Ok(l.pass)
    }

    // Keep one checkpoint block in flight regardless of stream length.
    fn snapshot<T: Sortable>(
        &self,
        pages: &Paged<T>,
        width: usize,
        mut emit: impl FnMut(usize, &Block) -> Result<()>,
    ) -> Result<Hash> {
        require(pages.len() == self.count, "merge count mismatch")?;
        let mut hash = Sha256::new()?;
        let mut prev = None;
        let mut sum = [0; 4];
        let rows = BS / T::SIZE;
        for (page, start) in (0..self.count).step_by(rows).enumerate() {
            let mut raw = [0; BS];
            for (j, bytes) in raw
                .chunks_exact_mut(T::SIZE)
                .take(self.count - start)
                .enumerate()
            {
                let i = start + j;
                let row = pages.get(i)?;
                require(
                    i % width == 0 || prev.is_none_or(|p| p <= row.key()),
                    "merge order mismatch",
                )?;
                prev = Some(row.key());
                row.encode(bytes);
                add(&mut sum, bytes);
            }
            hash.update(&raw)?;
            emit(page, &raw)?;
        }
        require(sum == self.bag, "merge content mismatch")?;
        hash.finish()
    }
    pub(crate) fn save<T: Sortable>(
        &self,
        pages: &Paged<T>,
        width: usize,
        pass: usize,
        reused: usize,
    ) -> Result<()> {
        if self.id == 0 || self.count <= width {
            return Ok(());
        }
        let level = Level {
            id: self.id,
            tag: T::TAG,
            size: T::SIZE,
            count: self.count,
            width,
            pass,
            pages: 0..0,
            input: self.input,
            output: [0; 32],
        };
        CURRENT.with_borrow_mut(|s| s.as_mut().unwrap().publish(level, self, pages, reused))
    }
}
