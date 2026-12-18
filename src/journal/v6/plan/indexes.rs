// SPDX-License-Identifier: GPL-2.0-only
//! Test-only bridge between the planner's actual Runs<T> and v6 PLANNING.
//! T is a disposable page cache. Z owns the immutable completed runs.
use super::*;
use crate::{
    ffi::{Sha256, try_sha256},
    inventory::external::{Paged, Sortable, scratch},
    sample::{Projection, feed},
};
use std::{cell::RefCell, rc::Rc};
mod directory;
pub(super) use directory::verify_handoff;
use directory::{Area, Book, Entry};

thread_local! {
    static CURRENT: RefCell<Option<Session>> = const {RefCell::new(None)};
}

#[derive(Debug, Default)]
pub(super) struct Stats {
    pub restored: usize,
    pub created: usize,
    pub saved_pages: u64,
    pub levels: usize,
    pub tags: std::collections::BTreeSet<[u8; 4]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
    Never,
    BeforeSeal(usize),
    AfterSeal(usize),
    AfterMerge(u64),
    Build(Step),
    Restart,
}

struct Session {
    area: Rc<Area>,
    h: Header,
    book: Book,
    streams: u64,
    seen: usize,
    stats: Stats,
    stop: Stop,
}

pub(crate) struct Stream(u64);

pub(crate) struct Piece(Entry);

impl Stream {
    pub(crate) fn start() -> Option<Self> {
        CURRENT.with_borrow_mut(|active| {
            let session = active.as_mut()?;
            session.streams += 1;
            Some(Self(session.streams))
        })
    }

    pub(crate) fn initial<T: Sortable>(
        &self,
        width: usize,
        rows: &mut Vec<T>,
        out: &mut Paged<T>,
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let start = out.len();
        let pending = self.begin(
            0,
            width,
            start..start + rows.len(),
            |i| Ok(rows[i - start]),
            out,
        )?;
        if let Some(piece) = pending {
            rows.sort_unstable_by_key(T::key);
            for row in rows.drain(..) {
                out.push(row)?;
            }
            piece.save(out)?;
        } else {
            rows.clear();
        }
        Ok(())
    }

    pub(crate) fn merge<T: Sortable>(
        &self,
        pass: usize,
        width: usize,
        range: Range<usize>,
        input: &Paged<T>,
        out: &mut Paged<T>,
    ) -> Result<Option<Piece>> {
        self.begin(pass, width, range, |i| input.get(i), out)
    }

    fn begin<T: Sortable>(
        &self,
        pass: usize,
        width: usize,
        range: Range<usize>,
        get: impl Fn(usize) -> Result<T>,
        out: &mut Paged<T>,
    ) -> Result<Option<Piece>> {
        require(
            out.len() == range.start && !range.is_empty(),
            "index output position",
        )?;
        let mut hash = Sha256::new()?;
        let mut bytes = [0; 32];
        for i in range.clone() {
            let raw = &mut bytes[..T::SIZE];
            get(i)?.encode(raw);
            hash.update(raw)?;
        }
        let mut entry = Entry {
            tag: T::TAG,
            size: T::SIZE as u32,
            id: self.0,
            pass: pass as u64,
            width: width as u64,
            start: range.start as u64,
            count: range.len() as u64,
            input: hash.finish()?,
            offset: 0,
            output: ZERO,
        };
        CURRENT.with_borrow_mut(|active| {
            let s = active.as_mut().ok_or("inactive index session")?;
            s.stats.tags.insert(T::TAG);
            s.stats.levels = s.stats.levels.max(pass);
            if let Some(saved) = s.book.entries.get(s.seen) {
                entry.offset = saved.offset;
                entry.output = saved.output;
                require(&entry == saved, "different external sort input")?;
                let mut previous = None;
                let mut left = range.len();
                let digest = s.area.scan(saved, |page| {
                    for raw in page.chunks_exact(T::SIZE).take(left) {
                        let row = T::decode(raw)?;
                        require(
                            previous.is_none_or(|k| k <= row.key()),
                            "unordered saved index",
                        )?;
                        previous = Some(row.key());
                        out.push(row)?;
                        left -= 1;
                    }
                    Ok(())
                })?;
                require(
                    left == 0 && digest == saved.output,
                    "saved index changed while restoring",
                )?;
                s.seen += 1;
                s.stats.restored += 1;
                Ok(None)
            } else {
                require(
                    !s.book.closed && s.h.built == 0,
                    "unexpected additional index",
                )?;
                entry.offset = s.book.end;
                s.area.check_limit(s.seen + 1, entry.end()?)?;
                Ok(Some(Piece(entry)))
            }
        })
    }
}

impl Piece {
    pub(crate) fn save<T: Sortable>(self, out: &Paged<T>) -> Result<()> {
        CURRENT.with_borrow_mut(|active| {
            let s = active.as_mut().ok_or("inactive index session")?;
            let mut entry = self.0;
            let area = &s.area;
            require(
                entry.start + entry.count == out.len() as u64 && s.seen == s.book.entries.len(),
                "incomplete external sort",
            )?;
            area.image.confirm(&s.h)?;
            let mut hash = Sha256::new()?;
            let mut i = entry.start as usize;
            let mut previous = None;
            for x in entry.offset..entry.end()? {
                let mut page = [0; 4096];
                for raw in page.chunks_exact_mut(T::SIZE).take(out.len() - i) {
                    let row = out.get(i)?;
                    require(
                        previous.is_none_or(|k| k <= row.key()),
                        "unordered external output",
                    )?;
                    previous = Some(row.key());
                    row.encode(raw);
                    i += 1;
                }
                hash.update(&page)?;
                area.save(x, &page)?;
            }
            require(i == out.len(), "external run length")?;
            entry.output = hash.finish()?;
            s.book.end = entry.end()?;
            let pass = entry.pass;
            s.book.entries.push(entry);
            s.seen += 1;
            s.book.publish(area, &mut s.h, false, s.stop)?;
            s.stats.created += 1;
            require(
                s.stop != Stop::AfterSeal(s.seen) && s.stop != Stop::AfterMerge(pass),
                "index cut",
            )
        })
    }
}

pub(super) fn prepare_indexes(
    image: &Image,
    expected: &Header,
    stop: Stop,
    project: impl Fn(&Header, &fixed::Params) -> Result<Projection> + Send,
) -> Result<(Header, Stats)> {
    let (session, selected, loaded) = image.recover_fixed()?;
    let mut h = selected.header;
    require(
        image.audit == Audit::Ext4 && h == *expected && h.phase == Phase::Planning,
        "unexpected index state",
    )?;
    let loaded = loaded.ok_or("missing index dependencies")?;
    require(loaded.copies == [3, 3], "need both fixed copies to index")?;
    let area = Rc::new(Area::new(session, h.clone(), loaded.fixed)?);
    sort::verify_source(&area.store(), &h)?;
    if selected.missing.is_some() {
        area.image.repair(&h)?;
    }
    let book = match area.load(&h)? {
        Some(b) => b,
        None => {
            h = sort::restart(&area.store(), &h)?;
            require(stop != Stop::Restart, "index cut")?;
            Book::default()
        }
    };
    area.image.confirm(&h)?;
    let state = Session::new(area, h, book, stop);
    let ((rows, pairs, assignment), mut s) =
        state.execute(|h, params| feed::run(None, None, || project(h, params)))?;
    let outline = pump::Outline {
        rows,
        pairs,
        assignment,
    };
    s.stats.saved_pages = s.book.end;
    // Only slot 0 survives the first writer checkpoint. Complete the handoff
    // before starting a producer which may use T but can never extend Z.
    if s.seen % 2 == 1 && !s.book.closed {
        s.book.publish(&s.area, &mut s.h, true, stop)?;
    }
    let bookmark = s.book.bookmark()?;
    s.book.closed = true;
    let area = Rc::try_unwrap(s.area).map_err(|_| "index area still in use")?;
    let frozen = s.h.clone();
    let produce = move || {
        let state = Session::new(Rc::new(area), frozen, s.book, Stop::Never);
        let (output, replayed) = state.execute(project)?;
        require(
            replayed.stats.restored == replayed.seen && replayed.stats.created == 0,
            "external index changed during delivery",
        )?;
        Ok(output)
    };
    let ready = outline.deliver(image, &s.h, false, Some(bookmark), produce, |step, _| {
        require(stop != Stop::Build(step), "index cut")
    })?;
    Ok((ready, s.stats))
}

impl Session {
    fn new(area: Rc<Area>, h: Header, book: Book, stop: Stop) -> Self {
        Self {
            area,
            h,
            book,
            streams: 0,
            seen: 0,
            stats: Stats::default(),
            stop,
        }
    }

    fn execute<T>(
        self,
        project: impl FnOnce(&Header, &fixed::Params) -> Result<T>,
    ) -> Result<(T, Self)> {
        let area = self.area.clone();
        let params = &area.fixed.params;
        let h = self.h.clone();
        require(CURRENT.with_borrow(Option::is_none), "nested index session")?;
        CURRENT.set(Some(self));
        let result = scratch::direct(
            Box::new(area.clone()),
            params.scratch as usize,
            usize::MAX,
            || project(&h, params),
        );
        let session = CURRENT.take().unwrap();
        let output = result?;
        require(
            session.seen == session.book.entries.len() && session.seen > 0,
            "incomplete external index replay",
        )?;
        Ok((output, session))
    }
}
