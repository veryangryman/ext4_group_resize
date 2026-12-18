// SPDX-License-Identifier: GPL-2.0-only
//! Ephemeral indexes. Files never have names, and never contain native Rust layouts.
use super::{Budget, Entry, Kind, Reference, Span};
use crate::{Result, ffi};
use std::{cell::Cell, rc::Rc};
use std::{cell::RefCell, fs::File};
#[cfg(not(any(test, feature = "converter")))]
use std::{fs::File as Backing, os::unix::fs::FileExt};
#[cfg(any(test, feature = "converter"))]
pub(crate) mod scratch;
#[cfg(any(test, feature = "converter"))]
use scratch::Backing;

const PAGE: usize = 4096;
const HEADER: usize = 16;
pub(crate) const PAGE_DATA: usize = PAGE - HEADER;
pub(crate) const SORT_RESERVE: usize = 768 << 10;
pub(crate) const MAX_SORT_RECORD: usize = 32;
pub(crate) const SPAN_RECORD: usize = Span::SIZE;
pub(crate) const REFERENCE_RECORD: usize = Reference::SIZE;
pub(crate) const FAN_IN: usize = 8;
// Two 12-page sort caches, 48 target pages, 16 directory pages, plus
// cache metadata, merge cursors and the bounded resize-inode pointer list.
const RESERVED: usize = 512 * 1024;

pub(crate) trait Record: Copy {
    const SIZE: usize;
    const TAG: [u8; 4];
    const PER_PAGE: usize = PAGE_DATA / Self::SIZE;
    fn encode(self, b: &mut [u8]);
    fn decode(b: &[u8]) -> Result<Self>;
}

pub(crate) trait Sortable: Record {
    type Key: Ord + Copy;
    fn key(&self) -> Self::Key;
}
impl Sortable for Span {
    type Key = (u64, Kind, u32);
    fn key(&self) -> Self::Key {
        Span::key(self)
    }
}
impl Sortable for Reference {
    type Key = (u32, u64, u16);
    fn key(&self) -> Self::Key {
        (self.target, self.block, self.offset)
    }
}
impl Record for Reference {
    const SIZE: usize = 20;
    const TAG: [u8; 4] = *b"REFS";
    fn encode(self, b: &mut [u8]) {
        b[..8].copy_from_slice(&self.block.to_le_bytes());
        b[8..12].copy_from_slice(&self.dir.to_le_bytes());
        b[12..16].copy_from_slice(&self.target.to_le_bytes());
        b[16..18].copy_from_slice(&self.offset.to_le_bytes());
        b[18] = self.kind as u8;
        b[19] = self.file_type;
    }
    fn decode(b: &[u8]) -> Result<Self> {
        Ok(Self {
            block: u64::from_le_bytes(b[..8].try_into().unwrap()),
            dir: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            target: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            offset: u16::from_le_bytes(b[16..18].try_into().unwrap()),
            file_type: b[19],
            kind: *[Entry::Name, Entry::Dot, Entry::Parent]
                .get(b[18] as usize)
                .ok_or("bad reference type")?,
        })
    }
}

impl Record for Span {
    const SIZE: usize = 24;
    const TAG: [u8; 4] = *b"SPAN";
    fn encode(self, b: &mut [u8]) {
        b[..8].copy_from_slice(&self.start.to_le_bytes());
        b[8..12].copy_from_slice(&self.len.to_le_bytes());
        b[12..16].copy_from_slice(&self.owner.to_le_bytes());
        b[16..20].copy_from_slice(&self.logical.to_le_bytes());
        b[20..22].copy_from_slice(&self.count.to_le_bytes());
        b[22] = self.kind as u8;
        b[23] = u8::from(self.first_data);
    }
    fn decode(b: &[u8]) -> Result<Self> {
        use Kind::*;
        let kinds = [
            Super,
            Gdt,
            ReservedGdt,
            BlockBitmap,
            InodeBitmap,
            Table,
            ResizeIndex,
            Journal,
            Orphan,
            Directory,
            File,
            Unwritten,
            Symlink,
            ExtentNode,
            Xattr,
        ];
        if b[23] > 1 {
            return Err("invalid index flags".into());
        }
        Ok(Self {
            start: u64::from_le_bytes(b[..8].try_into().unwrap()),
            len: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            owner: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            logical: u32::from_le_bytes(b[16..20].try_into().unwrap()),
            count: u16::from_le_bytes(b[20..22].try_into().unwrap()),
            kind: *kinds.get(b[22] as usize).ok_or("invalid index kind")?,
            first_data: b[23] != 0,
        })
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct Traffic {
    pub read: u64,
    pub written: u64,
}
impl std::ops::Add for Traffic {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        Self {
            read: self.read + other.read,
            written: self.written + other.written,
        }
    }
}

struct Page {
    number: u64,
    tick: u64,
    dirty: bool,
    bytes: [u8; PAGE],
}
impl Page {
    fn flush(&mut self, file: &Backing, io: &mut Traffic) -> Result<()> {
        if self.dirty {
            let crc = ffi::crc32c(!0, &self.bytes[4..]);
            self.bytes[..4].copy_from_slice(&crc.to_le_bytes());
            file.write_all_at(&self.bytes, self.number * PAGE as u64)
                .map_err(|e| format!("write external index page {}: {e}", self.number))?;
            io.written += PAGE as u64;
            self.dirty = false;
        }
        Ok(())
    }
}

struct Cache {
    pages: Vec<Page>,
    last: usize,
    clock: u64,
    io: Traffic,
}

// Include dynamically created and already closed assignment streams in the
// total. The original owner sort and link caches have their own counters.
#[derive(Default)]
struct Meter {
    live: Cell<u64>,
    peak: Cell<u64>,
    closed: Cell<Traffic>,
    sorts: Cell<usize>,
    runs: Cell<usize>,
    passes: Cell<usize>,
    survey: RefCell<Option<crate::journal::budget::Survey>>,
}

pub(crate) struct Workspace {
    dir: File,
    budget: usize,
    meter: Rc<Meter>,
}
impl Workspace {
    pub fn new(dir: File, budget: usize) -> Self {
        Self {
            dir,
            budget,
            meter: Rc::default(),
        }
    }
    pub(super) fn enable_survey(&self) {
        self.meter.survey.replace(Some(Default::default()));
    }
    pub(super) fn observe_owners(&self, owners: &Runs<Span>) {
        owners.observe(&self.meter);
    }
    pub(crate) fn observe_plan(&self, blocks: u64, full_search: bool) {
        if let Some(s) = self.meter.survey.borrow_mut().as_mut() {
            s.plan(blocks, full_search);
        }
    }
    pub(super) fn scratch_estimate(
        &self,
        owners: &Runs<Span>,
        links: u64,
    ) -> Option<crate::journal::budget::Assessment> {
        self.meter.survey.borrow().as_ref().map(|s| {
            let peak = owners.peak_bytes(links, self.peak()) / PAGE as u64;
            s.assess(peak, owners.passes + self.meter.passes.get())
        })
    }
    pub fn pages<T: Record>(&self, n: usize) -> Result<Paged<T>> {
        let mut p = Paged::new(&self.dir, n)?;
        p.meter = Some(self.meter.clone());
        Ok(p)
    }
    pub fn sort<T: Sortable>(&self, v: &mut Vec<T>) -> Result<Runs<T>> {
        // During planning the original inventory stays resident. Reserve
        // another 256 KiB for the additional caches and merge cursors.
        let width = (self.budget - SORT_RESERVE) / size_of::<T>();
        #[cfg(any(test, feature = "converter"))]
        let width = scratch::run_width(width);
        Runs::allocate(self.pages(10)?, self.pages(10)?, width, v)
    }
    pub fn report(&self) -> crate::Result<()> {
        let m = &self.meter;
        crate::output::stats(format_args!(
            "assignment_sorts={} assignment_runs={} assignment_merge_passes={} peak_assignment_bytes={}",
            m.sorts.get(),
            m.runs.get(),
            m.passes.get(),
            m.peak.get()
        ))
    }
    pub fn peak(&self) -> u64 {
        self.meter.peak.get()
    }
    pub(super) fn closed(&self) -> Traffic {
        self.meter.closed.get()
    }
}

pub(crate) struct Paged<T: Record> {
    meter: Option<Rc<Meter>>,
    file: Backing,
    cache: RefCell<Cache>,
    len: usize,
    marker: std::marker::PhantomData<T>,
}
impl<T: Record> Drop for Paged<T> {
    fn drop(&mut self) {
        if let Some(m) = &self.meter {
            m.closed.set(m.closed.get() + self.traffic());
            m.live.set(m.live.get() - self.bytes());
        }
    }
}
impl<T: Record> Paged<T> {
    pub fn new(dir: &File, pages: usize) -> Result<Self> {
        let mut buffers = Vec::new();
        buffers
            .try_reserve_exact(pages)
            .map_err(|_| "cannot reserve external page cache")?;
        Ok(Self {
            #[cfg(not(any(test, feature = "converter")))]
            file: ffi::temporary(dir)?,
            #[cfg(any(test, feature = "converter"))]
            file: Backing::open(dir)?,
            meter: None,
            len: 0,
            cache: RefCell::new(Cache {
                pages: buffers,
                last: 0,
                clock: 0,
                io: Traffic::default(),
            }),
            marker: std::marker::PhantomData,
        })
    }
    pub(super) fn traffic(&self) -> Traffic {
        self.cache.borrow().io
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn bytes(&self) -> u64 {
        self.len.div_ceil(T::PER_PAGE) as u64 * PAGE as u64
    }

    fn access(&self, i: usize, value: Option<T>) -> Result<T> {
        if i >= self.len && !(i == self.len && value.is_some()) {
            return Err("index row out of bounds".into());
        }
        let number = (i / T::PER_PAGE) as u64;
        let offset = number
            .checked_mul(PAGE as u64)
            .ok_or("index offset overflow")?;
        let pos = HEADER + i % T::PER_PAGE * T::SIZE;
        let c = &mut *self.cache.borrow_mut();
        c.clock += 1;
        if c.pages.get(c.last).is_none_or(|p| p.number != number) {
            if let Some(hit) = c.pages.iter().position(|p| p.number == number) {
                c.last = hit;
            } else {
                let mut page = Page {
                    number,
                    tick: 0,
                    dirty: false,
                    bytes: [0; PAGE],
                };
                let b = &mut page.bytes;
                if i == self.len && pos == HEADER {
                    b[4..8].copy_from_slice(&T::TAG);
                    b[8..16].copy_from_slice(&number.to_le_bytes());
                } else {
                    self.file
                        .read_exact_at(b, offset)
                        .map_err(|e| format!("read external index page {number}: {e}"))?;
                    c.io.read += PAGE as u64;
                    if b[4..8] != T::TAG
                        || b[8..16] != number.to_le_bytes()
                        || b[..4] != ffi::crc32c(!0, &b[4..]).to_le_bytes()
                    {
                        return Err(format!("invalid external index page {number}"));
                    }
                }
                if c.pages.len() == c.pages.capacity() {
                    let victim = c
                        .pages
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, p)| p.tick)
                        .unwrap()
                        .0;
                    c.pages[victim].flush(&self.file, &mut c.io)?;
                    c.pages[victim] = page;
                    c.last = victim;
                } else {
                    c.last = c.pages.len();
                    c.pages.push(page);
                }
            }
        }
        let page = &mut c.pages[c.last];
        page.tick = c.clock;
        let bytes = &mut page.bytes[pos..pos + T::SIZE];
        if let Some(v) = value {
            v.encode(bytes);
            page.dirty = true;
            Ok(v)
        } else {
            T::decode(bytes)
        }
    }
    // During a read-only phase, reuse space otherwise reserved for the
    // external sort. Release the extra pages before starting another run.
    pub fn with_read_cache<U>(&self, pages: usize, f: impl FnOnce() -> Result<U>) -> Result<U> {
        let reset = |size: usize| -> Result<()> {
            let c = &mut *self.cache.borrow_mut();
            if size == 0 || c.pages.iter().any(|p| p.dirty) {
                return Err("cannot replace an active index write cache".into());
            }
            c.pages = Vec::new();
            c.last = 0;
            c.pages
                .try_reserve_exact(size)
                .map_err(|_| "cannot reserve temporary read cache".to_owned())
        };
        let original = self.cache.borrow().pages.capacity();
        reset(pages)?;
        let result = f();
        reset(original)?;
        result
    }

    pub fn get(&self, i: usize) -> Result<T> {
        self.access(i, None)
    }
    pub fn put(&mut self, i: usize, value: T) -> Result<()> {
        if i >= self.len {
            return Err("index update out of bounds".into());
        }
        self.access(i, Some(value)).map(|_| ())
    }
    pub fn push(&mut self, value: T) -> Result<()> {
        self.access(self.len, Some(value))?;
        if let Some(m) = &self.meter
            && self.len.is_multiple_of(T::PER_PAGE)
        {
            let bytes = m.live.get() + PAGE as u64;
            m.live.set(bytes);
            m.peak.set(bytes.max(m.peak.get()));
        }
        self.len += 1;
        Ok(())
    }
    pub fn seal(&mut self) -> Result<()> {
        let c = self.cache.get_mut();
        for p in &mut c.pages {
            p.flush(&self.file, &mut c.io)?;
        }
        self.file
            .sync_data()
            .map_err(|e| format!("sync external index: {e}"))?;
        c.pages.clear();
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn truncate_for_test(&mut self, bytes: u64) {
        self.seal().unwrap();
        self.file.set_len(bytes).unwrap();
    }

    fn discard(&mut self) -> Result<()> {
        self.cache.get_mut().pages.clear();
        self.file
            .set_len(0)
            .map_err(|e| format!("truncate external index: {e}"))?;
        if let Some(m) = &self.meter {
            m.live.set(m.live.get() - self.bytes());
        }
        self.len = 0;
        Ok(())
    }
}

pub(crate) enum Index<T: Record> {
    Ram(Vec<T>),
    Disk(Paged<T>),
}
impl<T: Record> Default for Index<T> {
    fn default() -> Self {
        Self::Ram(Vec::new())
    }
}
impl<T: Record> Index<T> {
    pub fn temporary(w: Option<&Workspace>, pages: usize) -> Result<Self> {
        match w {
            None => Ok(Self::default()),
            Some(w) => Ok(Self::Disk(w.pages(pages)?)),
        }
    }
    // Address lists use the placement budget in RAM mode. Inventory link
    // records use push() below, which charges their allocation to Budget.
    pub fn append(&mut self, v: T) -> Result<()> {
        match self {
            Self::Ram(rows) => {
                rows.push(v);
                Ok(())
            }
            Self::Disk(d) => d.push(v),
        }
    }
    pub fn len(&self) -> usize {
        match self {
            Self::Ram(v) => v.len(),
            Self::Disk(d) => d.len(),
        }
    }
    pub(super) fn traffic(&self) -> Traffic {
        match self {
            Self::Ram(_) => Traffic::default(),
            Self::Disk(d) => d.traffic(),
        }
    }
    pub fn bytes(&self) -> u64 {
        match self {
            Self::Ram(_) => 0,
            Self::Disk(d) => d.bytes(),
        }
    }
    pub fn seal(&mut self) -> Result<()> {
        match self {
            Self::Ram(_) => Ok(()),
            Self::Disk(d) => d.seal(),
        }
    }
    pub(super) fn push(&mut self, budget: &mut Budget, v: T) -> Result<()> {
        match self {
            Self::Ram(rows) => budget.push(rows, v),
            Self::Disk(d) => d.push(v),
        }
    }
    pub fn get(&self, i: usize) -> Result<T> {
        match self {
            Self::Ram(v) => v
                .get(i)
                .copied()
                .ok_or_else(|| "index row out of bounds".into()),
            Self::Disk(d) => d.get(i),
        }
    }
    pub fn put(&mut self, i: usize, x: T) -> Result<()> {
        match self {
            Self::Ram(v) => {
                v[i] = x;
                Ok(())
            }
            Self::Disk(d) => d.put(i, x),
        }
    }
    pub fn partition(&self, before: impl Fn(T) -> bool) -> Result<usize> {
        let (mut lo, mut hi) = (0, self.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if before(self.get(mid)?) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }
    pub fn find(&self, ino: u32, key: impl Fn(T) -> u32) -> Result<Option<(usize, T)>> {
        let i = self.partition(|t| key(t) < ino)?;
        if i == self.len() {
            return Ok(None);
        }
        let t = self.get(i)?;
        Ok((key(t) == ino).then_some((i, t)))
    }
}

pub(crate) struct Runs<T: Sortable> {
    #[cfg(test)]
    v6: Option<crate::journal::indexes::Stream>,
    sorted: Paged<T>,
    spare: Paged<T>,
    width: usize,
    passes: usize,
    #[cfg(any(test, feature = "converter"))]
    checkpoint: crate::journal::merge::Stream,
}
impl Runs<Span> {
    pub fn new(dir: &File, limit: usize, spans: &mut Vec<Span>) -> Result<Self> {
        // Keep a large user limit from forcing a huge upfront allocation.
        let width = limit.min(64 << 20).saturating_sub(RESERVED) / size_of::<Span>();
        Self::allocate(Paged::new(dir, 12)?, Paged::new(dir, 12)?, width, spans)
    }
}
impl<T: Sortable> Runs<T> {
    fn allocate(
        sorted: Paged<T>,
        spare: Paged<T>,
        width: usize,
        spans: &mut Vec<T>,
    ) -> Result<Self> {
        // The bootstrap estimate uses the native bound for run width.
        // Disk pages use each stream's encoded T::SIZE.
        const {
            assert!(size_of::<T>() <= MAX_SORT_RECORD && T::SIZE <= MAX_SORT_RECORD);
        }
        if width == 0 {
            return Err("insufficient external index budget".into());
        }
        spans
            .try_reserve_exact(width)
            .map_err(|_| "cannot reserve sort buffer")?;
        if spans.capacity() > width {
            return Err("sort buffer exceeds budget".into());
        }
        Ok(Self {
            sorted,
            spare,
            width,
            passes: 0,
            #[cfg(test)]
            v6: crate::journal::indexes::Stream::start(),
            #[cfg(any(test, feature = "converter"))]
            checkpoint: crate::journal::merge::Stream::start(),
        })
    }
    pub fn budget(&self) -> usize {
        RESERVED + self.width * size_of::<T>()
    }
    pub fn push(&mut self, spans: &mut Vec<T>, s: T) -> Result<()> {
        #[cfg(any(test, feature = "converter"))]
        if self.checkpoint.push(s) {
            return Ok(());
        }
        if spans.len() == self.width {
            self.flush(spans)?;
        }
        spans.push(s);
        Ok(())
    }
    fn flush(&mut self, spans: &mut Vec<T>) -> Result<()> {
        #[cfg(test)]
        if let Some(stream) = &self.v6 {
            return stream.initial(self.width, spans, &mut self.sorted);
        }
        spans.sort_unstable_by_key(T::key);
        for s in spans.drain(..) {
            self.sorted.push(s)?;
        }
        Ok(())
    }
    pub fn finish(&mut self, spans: &mut Vec<T>) -> Result<()> {
        self.flush(spans)?;
        *spans = Vec::new();
        self.sorted.seal()?;
        #[cfg(any(test, feature = "converter"))]
        {
            self.passes = self.checkpoint.finish(&mut self.sorted, self.width)?;
        }
        let n = self.sorted.len();
        let mut width = self.width;
        #[cfg(any(test, feature = "converter"))]
        for _ in 0..self.passes {
            width = width.saturating_mul(FAN_IN);
        }
        // Fixed-width runs: no list of runs or open file per run.
        while width < n {
            let chunk = width.saturating_mul(FAN_IN);
            #[cfg(any(test, feature = "converter"))]
            let mut prefix = self
                .checkpoint
                .resume(&self.sorted, &mut self.spare, width)?;
            let first = self.spare.len() / chunk * chunk;
            for start in (first..n).step_by(chunk) {
                let end = n.min(start.saturating_add(chunk));
                #[cfg(test)]
                let pending = if let Some(stream) = &self.v6 {
                    let Some(piece) = stream.merge(
                        self.passes + 1,
                        width,
                        start..end,
                        &self.sorted,
                        &mut self.spare,
                    )?
                    else {
                        continue;
                    };
                    Some(piece)
                } else {
                    None
                };
                let mut heads = [None; FAN_IN];
                for (id, i) in (start..end).step_by(width).enumerate() {
                    let stop = end.min(i.saturating_add(width));
                    #[cfg(any(test, feature = "converter"))]
                    let i = i + prefix.consumed(start, id);
                    if i < stop {
                        heads[id] = Some((self.sorted.get(i)?, i, stop));
                    }
                }
                let mut prev = if self.spare.len() > start {
                    Some(self.spare.get(self.spare.len() - 1)?.key())
                } else {
                    None
                };
                for _ in self.spare.len()..end {
                    let head = heads
                        .iter_mut()
                        .filter(|v| v.is_some())
                        .min_by_key(|v| v.unwrap().0.key())
                        .ok_or("short external merge")?;
                    let (s, i, stop) = head.take().unwrap();
                    if prev.is_some_and(|p| p > s.key()) {
                        return Err("unordered external merge".into());
                    }
                    prev = Some(s.key());
                    self.spare.push(s)?;
                    if i + 1 < stop {
                        *head = Some((self.sorted.get(i + 1)?, i + 1, stop));
                    }
                    #[cfg(any(test, feature = "converter"))]
                    if self.spare.len() == prefix.next {
                        let mut taken = [0; FAN_IN];
                        if self.spare.len() < end {
                            for (id, base) in (start..end).step_by(width).enumerate() {
                                let stop = end.min(base.saturating_add(width));
                                taken[id] = heads[id].map_or(stop, |(_, i, _)| i) - base;
                            }
                        }
                        prefix.save(&self.spare, taken)?;
                    }
                }
                #[cfg(test)]
                if let Some(piece) = pending {
                    piece.save(&self.spare)?;
                }
            }
            if self.spare.len() != n {
                return Err("external merge count mismatch".into());
            }
            self.spare.seal()?;
            std::mem::swap(&mut self.sorted, &mut self.spare);
            self.spare.discard()?;
            self.passes += 1;
            #[cfg(any(test, feature = "converter"))]
            {
                scratch::merged();
                self.checkpoint
                    .save(&self.sorted, self.width, self.passes, prefix.pages())?;
            }
            width = chunk;
        }
        Ok(())
    }
    fn observe(&self, meter: &Meter) {
        if let Some(s) = meter.survey.borrow_mut().as_mut() {
            s.sort(self.sorted.len(), self.width, T::SIZE);
        }
    }
    pub fn complete(mut self, v: &mut Vec<T>) -> Result<Paged<T>> {
        self.finish(v)?;
        if let Some(m) = &self.sorted.meter {
            self.observe(m);
            m.sorts.set(m.sorts.get() + 1);
            m.runs
                .set(m.runs.get() + self.sorted.len().div_ceil(self.width));
            m.passes.set(m.passes.get() + self.passes);
        }
        Ok(self.sorted)
    }
    pub(super) fn traffic(&self) -> Traffic {
        self.sorted.traffic() + self.spare.traffic()
    }
    fn peak_bytes(&self, links: u64, assignment_peak: u64) -> u64 {
        let bytes = self.sorted.bytes();
        bytes + links + assignment_peak.max(bytes * u64::from(self.passes != 0))
    }
    pub fn report(&self, links: u64, retained: u64, assignment_peak: u64) -> crate::Result<()> {
        let bytes = self.sorted.bytes();
        let backing = "anonymous";
        #[cfg(any(test, feature = "converter"))]
        let backing = if scratch::active() {
            "journal_s"
        } else {
            backing
        };
        reportln!(
            "external_index={backing} runs={} merge_passes={} index_bytes={} peak_index_bytes={}",
            self.sorted.len().div_ceil(self.width),
            self.passes,
            bytes + links + retained,
            self.peak_bytes(links, assignment_peak)
        )
    }
}

#[cfg(any(test, feature = "converter"))]
type Replay<'a> = (usize, &'a dyn Fn(usize) -> Result<Span>);

#[derive(Clone, Copy)]
pub(super) struct Rows<'a> {
    #[cfg(any(test, feature = "converter"))]
    replay: Option<Replay<'a>>,
    memory: &'a [Span],
    disk: Option<&'a Paged<Span>>,
}
impl<'a> Rows<'a> {
    pub fn new(memory: &'a [Span], runs: Option<&'a Runs<Span>>) -> Self {
        Self {
            memory,
            disk: runs.map(|r| &r.sorted),
            #[cfg(any(test, feature = "converter"))]
            replay: None,
        }
    }
    #[cfg(any(test, feature = "converter"))]
    pub fn replay(len: usize, get: &'a dyn Fn(usize) -> Result<Span>) -> Self {
        Self {
            memory: &[],
            disk: None,
            replay: Some((len, get)),
        }
    }
    pub fn len(self) -> usize {
        #[cfg(any(test, feature = "converter"))]
        if let Some((len, _)) = self.replay {
            return len;
        }
        self.disk.map_or(self.memory.len(), Paged::len)
    }
    pub fn get(self, i: usize) -> Result<Span> {
        #[cfg(any(test, feature = "converter"))]
        if let Some((_, get)) = self.replay {
            return get(i);
        }
        match self.disk {
            Some(p) => p.get(i),
            None => self
                .memory
                .get(i)
                .copied()
                .ok_or_else(|| "missing owner row".into()),
        }
    }
    pub fn iter(self) -> impl Iterator<Item = Result<Span>> + 'a {
        (0..self.len()).map(move |i| self.get(i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn directory() -> File {
        ffi::index_dir(&std::env::temp_dir()).unwrap()
    }

    #[test]
    fn read_cache_returns_memory_on_error_and_preserves_pending_writes() {
        let mut p = Paged::<Span>::new(&directory(), 1).unwrap();
        p.push(Span::new(1, 1, Kind::File, 12)).unwrap();
        assert!(p.with_read_cache(52, || Ok(())).is_err());
        p.seal().unwrap();
        let err = p.with_read_cache(52, || -> Result<()> {
            assert_eq!(p.get(0)?.owner, 12);
            assert_eq!(p.cache.borrow().pages.capacity(), 52);
            Err("stop".into())
        });
        assert_eq!(err.unwrap_err(), "stop");
        assert_eq!(p.cache.borrow().pages.capacity(), 1);
        assert_eq!(p.get(0).unwrap().owner, 12);
        assert_eq!(p.traffic().read, 2 * PAGE as u64);
    }

    #[test]
    fn rejects_corruption_swaps_and_short_reads() {
        let mut pages = Paged::<Span>::new(&directory(), 1).unwrap();
        for n in 0..=Span::PER_PAGE {
            pages.push(Span::new(n as u64, 1, Kind::File, 12)).unwrap();
        }
        pages.seal().unwrap();
        assert!(pages.get(pages.len()).is_err());
        let mut buf = [0; PAGE];
        pages.file.read_exact_at(&mut buf, 0).unwrap();
        pages.file.write_all_at(&buf, PAGE as u64).unwrap();
        assert!(
            pages
                .get(Span::PER_PAGE)
                .unwrap_err()
                .contains("invalid external index page 1")
        );
        buf[HEADER] ^= 1;
        pages.file.write_all_at(&buf, 0).unwrap();
        assert!(
            pages
                .get(0)
                .unwrap_err()
                .contains("invalid external index page 0")
        );
        pages.file.set_len(100).unwrap();
        assert!(
            pages
                .get(0)
                .unwrap_err()
                .contains("read external index page")
        );
    }

    #[test]
    fn merge_preserves_all_owners_across_run_boundaries() {
        let mut v = vec![];
        let mut r = Runs::new(&directory(), 1 << 20, &mut v).unwrap();
        r.width = Span::PER_PAGE + 3;
        let n = r.width * (FAN_IN * FAN_IN + 1);
        for i in (0..n).rev() {
            let mut s = Span::new((i % 997) as u64 + 1, 1, Kind::Xattr, i as u32 + 11);
            s.count = ((n - 1 - i % 997) / 997 + 1) as u16;
            r.push(&mut v, s).unwrap();
        }
        r.finish(&mut v).unwrap();
        assert_eq!(r.passes, 3);
        let rows = Rows::new(&v, Some(&r));
        assert_eq!(rows.len(), n);
        for (row, i) in rows.iter().zip((0..997).flat_map(|i| (i..n).step_by(997))) {
            assert_eq!(row.unwrap().owner, i as u32 + 11);
        }
        let totals = super::super::account_rows(rows, 1000).unwrap();
        assert_eq!((totals.shared, totals.used), (997, 997));
    }
}
