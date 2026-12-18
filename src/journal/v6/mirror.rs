// SPDX-License-Identifier: GPL-2.0-only
//! The volume alone selects a header. A mirror is a per-invocation attachment.
mod log;
mod repair;

use super::{
    boundary::Receipt,
    fixed::Fixed,
    plan::{io::Store, reader},
    slots::{Image, Selected},
    *,
};
use log::{FINISH, Log, PAIR, PLAN, SEED};
use std::{
    fs::File,
    os::unix::fs::FileExt,
    path::Path,
    sync::{Arc, Mutex},
};

fn io(e: std::io::Error) -> String {
    format!("mirror: {e}")
}

pub(super) type Session = Arc<Mutex<Mirror>>;

pub(super) struct Mirror {
    log: Log,
    init: Header,
    fixed: Fixed,
    last: Option<Header>,
    staged: Option<(Header, u64)>,
    finished: bool,
    failed: bool,
}

pub(super) struct Comparison<'a> {
    pub header: &'a Header,
    pub event: &'static str,
    pub pair_seq: Option<u64>,
    pub relation: &'static str,
}

// A gap is possible after an invocation without the option. Only bridge
// preparation on the same binding. Never infer decisions across a gap.
fn follows(old: &Header, new: &Header) -> Result<()> {
    if new.seq.checked_sub(old.seq) == Some(1) {
        return new.follows(old);
    }
    require(
        new.seq > old.seq
            && matches!(old.phase, Phase::Init | Phase::Planning)
            && matches!(new.phase, Phase::Planning | Phase::Prepared)
            && new.epoch >= old.epoch
            && new.replacements.starts_with(&old.replacements)
            && new.streams.iter().zip(old.streams).all(|(a, b)| {
                a.cap == b.cap
                    && a.high >= b.high
                    && (new.epoch > old.epoch || a.sealed >= b.sealed)
            }),
        "incompatible mirror history",
    )?;
    let mut expected = old.clone();
    expected.seq = new.seq;
    expected.previous = new.previous;
    expected.phase = new.phase;
    expected.published = new.published;
    expected.writer = new.writer;
    expected.writer_hash = new.writer_hash;
    expected.epoch = new.epoch;
    expected.replacements.clone_from(&new.replacements);
    expected.streams = new.streams;
    expected.built = new.built;
    expected.checkpoint = new.checkpoint;
    expected.moves = new.moves;
    expected.packets = new.packets;
    expected.writes = new.writes;
    expected.undo = new.undo;
    expected.plan = new.plan;
    expected.target = new.target;
    require(expected == *new, "changed mirror identity or geometry")
}

impl Mirror {
    pub(super) fn inspect(path: &Path) -> Result<Self> {
        Self::open(path, true)
    }

    // PLAN is staged before the first PREPARED slot. It does not confirm
    // that generation, even when every byte of the staged header matches.
    pub(super) fn compare(&self, selected: Option<&Selected>) -> Comparison<'_> {
        let pair_seq = self.last.as_ref().map(|h| h.seq);
        let (event, header) = match (&self.last, &self.staged) {
            (None, _) => ("seed", &self.init),
            (Some(last), Some((plan, _))) if last.plan == ZERO => ("plan", plan),
            (Some(last), _) => (if self.finished { "finish" } else { "pair" }, last),
        };
        let relation = if let Some(disk) = selected {
            let h = &disk.header;
            if h.operation != header.operation
                || h.command != header.command
                || h.binding != header.binding
                || h.uuid != header.uuid
                || h.bytes != header.bytes
                || h.offset != header.offset
            {
                "foreign"
            } else if header.seq < h.seq {
                "behind"
            } else if header.seq > h.seq {
                "ahead"
            } else if header != h {
                "conflict"
            } else if self.last.as_ref() != Some(h) {
                "unconfirmed"
            } else if disk.missing.is_some() {
                "incomplete_pair"
            } else {
                "exact"
            }
        } else {
            "no_header"
        };
        Comparison {
            header,
            event,
            pair_seq,
            relation,
        }
    }

    fn new(log: Log, init: Header, fixed: Fixed) -> Self {
        Self {
            log,
            init,
            fixed,
            last: None,
            staged: None,
            finished: false,
            failed: false,
        }
    }
    pub(super) fn create(path: &Path, init: &Header, fixed: &Fixed) -> Result<Session> {
        let objects = fixed.pages(init)?;
        let mut log = Log::open(path, true, false)?;
        log.append(SEED, init, |emit| {
            emit(&objects[0])?;
            emit(&objects[1])
        })?;
        Ok(Arc::new(Mutex::new(Self::new(
            log,
            init.clone(),
            fixed.clone(),
        ))))
    }

    fn open(path: &Path, readonly: bool) -> Result<Self> {
        let mut log = Log::open(path, false, readonly)?;
        let seed = log.next()?.ok_or("empty mirror")?;
        require(seed.kind == SEED, "missing mirror seed")?;
        let h = seed.h;
        let mut pages = vec![[0; 4096]; (h.fixed[0][1] + h.fixed[2][1]) as usize];
        log.file
            .read_exact_at(pages.as_flattened_mut(), seed.start)
            .map_err(io)?;
        let fixed = Fixed::authenticated(&h, &pages)?;
        let mut m = Self::new(log, h, fixed);
        while let Some(frame) = m.log.next()? {
            let h = frame.h;
            require(!m.finished, "mirror past finish")?;
            match frame.kind {
                PLAN => {
                    m.accept(&h)?;
                    require(m.staged.is_none(), "duplicate mirror plan")?;
                    m.staged = Some((h, frame.start));
                }
                PAIR => {
                    m.accept(&h)?;
                    require(h.plan == ZERO || m.staged.is_some(), "missing mirror plan")?;
                    m.last = Some(h);
                }
                FINISH => {
                    require(
                        h.phase == Phase::Release && m.last.as_ref() == Some(&h),
                        "invalid finish receipt",
                    )?;
                    m.finished = true;
                }
                _ => return Err("unexpected mirror event".into()),
            }
        }
        m.log.check()?;
        Ok(m)
    }

    fn accept(&self, h: &Header) -> Result<()> {
        require(!self.finished, "closed mirror")?;
        if let Some(last) = &self.last {
            follows(last, h)?;
        } else {
            require(h == &self.init, "unconfirmed seed")?;
        }
        if let Some((stage, _)) = &self.staged {
            require(
                if self.last.as_ref().is_some_and(|x| x.plan != ZERO) {
                    h.plan == stage.plan && h.target == stage.target
                } else {
                    h == stage
                },
                "mirror plan conflict",
            )?;
        }
        Ok(())
    }

    fn check(&self, h: &Header) -> Result<()> {
        self.log.check()?;
        require(
            (!self.finished || h.phase == Phase::Release) && self.last.as_ref() == Some(h),
            "mirror out of sync",
        )
    }

    pub(super) fn check_boundary(&self, h: &Header) -> Result<()> {
        self.log.check()?;
        require(
            if self.finished {
                h.phase == Phase::Release && self.last.as_ref() == Some(h)
            } else {
                self.last.is_none()
                    && self.staged.is_none()
                    && self.init == *h
                    && h.phase == Phase::Init
            },
            "mirror boundary changed",
        )
    }

    fn view(&self, image: &Image, h: &Header) -> Result<Image> {
        let (_, at) = self.staged.as_ref().ok_or("no staged plan")?;
        let (mut view, _) = image.reopen()?;
        view.external = Some((self.log.file.try_clone().map_err(io)?, *at));
        self.fixed.validate(h)?;
        Ok(view)
    }

    fn verify(&self, image: &Image, h: &Header) -> Result<()> {
        reader::verify(&self.view(image, h)?, h, &self.fixed, true)
    }

    fn before(&mut self, image: &Image, h: &Header) -> Result<()> {
        self.log.check()?;
        if self.last.as_ref() == Some(h) {
            return self.check(h);
        }
        self.accept(h)?;
        if h.phase == Phase::Prepared {
            if self.staged.is_none() {
                self.fixed.validate(h)?;
                let store = Store {
                    image,
                    fixed: &self.fixed,
                };
                let at = self.log.append(PLAN, h, |emit| {
                    let mut buf = vec![[0; 4096]; 64];
                    for stream in 1..=4 {
                        let end = h.streams[stream].sealed;
                        for start in (0..end).step_by(64) {
                            let pages = &mut buf[..(end - start).min(64) as usize];
                            store.read_sealed(h, stream, 0, start, pages)?;
                            emit(pages)?;
                        }
                    }
                    Ok(())
                })?;
                self.staged = Some((h.clone(), at));
            }
            self.verify(image, h)?;
        }
        require(
            h.plan == ZERO || self.staged.is_some(),
            "missing plan before publication",
        )
    }

    fn pair(&mut self, h: &Header) -> Result<()> {
        if self.last.as_ref() == Some(h) {
            return self.check(h);
        }
        self.accept(h)?;
        require(
            h.plan == ZERO || self.staged.is_some(),
            "missing mirror plan",
        )?;
        self.log.append(PAIR, h, |_| Ok(()))?;
        self.last = Some(h.clone());
        Ok(())
    }

    pub(super) fn receipt(path: &Path) -> Result<(Self, Receipt)> {
        let m = Self::open(path, true)?;
        let h = if m.finished {
            m.last.as_ref().unwrap()
        } else {
            require(
                m.last.is_none() && m.staged.is_none(),
                "mirror has no boundary receipt at tail",
            )?;
            &m.init
        };
        let receipt = Receipt::new(h, &m.fixed)?;
        Ok((m, receipt))
    }
}

impl Image {
    fn with_mirror(&self, f: impl FnOnce(&mut Mirror) -> Result<()>) -> Result<()> {
        if let Some(session) = &self.mirror {
            let mut m = session.lock().map_err(|_| "failed mirror session")?;
            require(!m.failed, "reopen after mirror error")?;
            if let Err(e) = f(&mut m) {
                m.failed = true;
                return Err(e);
            }
        }
        Ok(())
    }
    pub(super) fn check_mirror(&self, h: &Header) -> Result<()> {
        self.with_mirror(|m| m.check(h))
    }
    pub(super) fn before_pair(&self, current: Option<&Header>, next: &Header) -> Result<()> {
        self.with_mirror(|m| {
            if let Some(h) = current {
                m.check(h)?;
            }
            m.before(self, next)
        })
    }
    pub(super) fn record_pair(&self, h: &Header) -> Result<()> {
        self.confirm(h)?;
        self.with_mirror(|m| m.pair(h))
    }
    pub(super) fn finish_mirror(&self, h: &Header) -> Result<()> {
        self.with_mirror(|m| {
            if m.finished {
                m.log.check()?;
                return require(m.last.as_ref() == Some(h), "wrong finish");
            }
            m.check(h)?;
            m.log.append(FINISH, h, |_| Ok(()))?;
            m.finished = true;
            Ok(())
        })
    }
    pub(super) fn resume_mirrored(file: &File, path: &Path) -> Result<(Self, Selected)> {
        let (image, selected) = Self::from_snapshot(file, Audit::Ext4)?;
        image.attach_mirror(selected, path)
    }

    pub(super) fn attach_mirror(self, selected: Selected, path: &Path) -> Result<(Self, Selected)> {
        let mut image = self;
        let h = &selected.header;
        let mut m = Mirror::open(path, false)?;
        // Only execution is allowed to publish replacements. Probe here
        // so a damaged fixed page does not prevent attaching the mirror.
        image.reads.start();
        let loaded = image.dependencies(h)?;
        if let Some(objects) = loaded {
            require(objects.fixed == m.fixed, "mirror objects differ")?;
        }
        if m.finished {
            require(m.last.as_ref() == Some(h), "closed mirror")?;
        } else {
            if matches!(
                h.phase,
                Phase::Prepared | Phase::Applying | Phase::Rollback | Phase::Verified
            ) {
                reader::verify(&image, h, &m.fixed, m.staged.is_none())?;
                if m.last.as_ref() == Some(h) {
                    m.verify(&image, h)?;
                }
            }
            m.before(&image, h)?;
            if selected.missing.is_none() {
                image.confirm(h)?;
                m.pair(h)?;
            }
        }
        image.reads.finish()?;
        image.mirror = Some(Arc::new(Mutex::new(m)));
        Ok((image, selected))
    }
}
