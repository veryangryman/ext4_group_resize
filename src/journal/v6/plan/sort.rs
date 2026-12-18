// SPDX-License-Identifier: GPL-2.0-only
//! Restartable PAIRS sort on the private v6 image. Only the confirmed header
//! selects a checkpoint. T and Z pages never supply addresses or lengths.
use super::*;
use crate::ffi::{Sha256, try_sha256};
use std::os::unix::fs::FileExt;
mod runs;
#[cfg(test)]
mod tests;

type Pair = (u32, u32);
const ROWS: usize = 512;
const FAN: usize = 4;

// The producer may regenerate records or read an independent index. A
// restart fingerprints the input again, but sorts only missing runs.
#[derive(Clone, Copy)]
pub(super) struct Input<'a> {
    pub len: usize,
    pub get: &'a dyn Fn(usize) -> Result<Pair>,
}

impl Input<'_> {
    fn chunk(&self, rows: Range<usize>, mut collect: impl FnMut(Pair)) -> Result<Hash> {
        let mut hash = Sha256::new()?;
        for i in rows {
            let (a, b) = (self.get)(i)?;
            hash.update(&a.to_le_bytes())?;
            hash.update(&b.to_le_bytes())?;
            collect((a, b));
        }
        hash.finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Event {
    Data(usize),
    Checked(usize),
    Sealed(usize),
    Restart,
    Build(Step),
}

struct Task {
    rows: Range<usize>,
    // Empty for initial runs. Otherwise indices of immediately preceding level.
    children: Range<usize>,
    offset: u64,
    raw: Option<Hash>,
}

struct Schedule {
    tasks: Vec<Task>,
    z: u64,
    pages: usize,
    input: Hash,
}

impl Schedule {
    fn new(fixed: &Fixed, pairs: Input<'_>, target: Hash) -> Result<Self> {
        let p = &fixed.params;
        let n = pairs.len;
        require(
            n > 0 && n <= u32::MAX as usize && target != ZERO,
            "invalid sort input",
        )?;
        let chunk = p.sort_mib as usize * 65536; // half of M, page-aligned
        let count = n.div_ceil(chunk);
        let pages = count.div_ceil(128);
        let bank = n.div_ceil(ROWS) as u64;
        require(count as u64 <= p.run_limit, "sort run limit")?;
        require(
            bank * if count == 1 { 1 } else { 2 } <= p.scratch && 2 * pages as u64 <= p.saved,
            "insufficient T or Z",
        )?;
        // Bound metadata independently of the untrusted passport.
        require(count * 512 <= chunk * 8, "sort directory exceeds budget")?;
        let mut hash = Sha256::new()?;
        hash.update(b"E4GR/v6/sort-pairs\0")?;
        hash.update(&target)?;
        hash.update(&(n as u64).to_le_bytes())?;
        let mut tasks = Vec::with_capacity(2 * count);
        for start in (0..n).step_by(chunk) {
            let rows = start..start.saturating_add(chunk).min(n);
            let raw = pairs.chunk(rows.clone(), |_| {})?;
            hash.update(&raw)?;
            tasks.push(Task {
                rows,
                children: 0..0,
                offset: 2 + (start / ROWS) as u64,
                raw: Some(raw),
            });
        }
        let mut level = 0..count;
        let mut base = bank;
        while level.len() > 1 {
            for i in level.clone().step_by(FAN) {
                let end = (i + FAN).min(level.end);
                let start = tasks[i].rows.start;
                tasks.push(Task {
                    rows: start..tasks[end - 1].rows.end,
                    children: i..end,
                    offset: 2 + base + (start / ROWS) as u64,
                    raw: None,
                });
            }
            level = level.end..tasks.len();
            base = bank - base;
        }
        Ok(Self {
            tasks,
            z: 2 + p.scratch,
            pages,
            input: hash.finish()?,
        })
    }

    // Finished children are dequeued in creation order. Live tasks always
    // form one interval, even half way through a merge level.
    fn live(&self, done: usize) -> Range<usize> {
        self.tasks[done - 1].children.end..done
    }

    fn slot(&self, done: usize) -> u64 {
        // The final sort root MUST be in slot 0. Build packet 1 uses slot 1.
        ((self.tasks.len() - done) % 2) as u64
    }

    fn directory(&self, done: usize) -> Range<u64> {
        let start = self.z + self.slot(done) * self.pages as u64;
        start..start + self.live(done).len().div_ceil(128) as u64
    }

    fn root(&self, h: &Header, done: usize, directory: &[Page]) -> Result<Page> {
        let mut page = [0; 4096];
        page[..8].copy_from_slice(b"E4GRSRT6");
        page[8..24].copy_from_slice(&h.operation);
        for (dst, n) in page[24..64].chunks_exact_mut(8).zip([
            h.epoch,
            done as u64,
            self.tasks.len() as u64,
            self.tasks[done - 1].rows.end as u64,
            self.live(done).len() as u64,
        ]) {
            dst.copy_from_slice(&n.to_le_bytes());
        }
        for (dst, hash) in page[64..224].chunks_exact_mut(32).zip([
            h.map,
            h.params,
            h.source,
            self.input,
            try_sha256(directory.as_flattened())?,
        ]) {
            dst.copy_from_slice(&hash);
        }
        Ok(page)
    }

    // None means a readable, damaged temporary dependency. Errors (including
    // I/O, unsupported formats and input mismatch) must never trigger a reset.
    fn recover(&self, store: &Store<'_>, h: &Header, hashes: &mut [Hash]) -> Result<Option<usize>> {
        if h.checkpoint == ZERO {
            return Ok(Some(0));
        }
        let total = self.tasks.len();
        let done = if h.built > 0 {
            let page = store.read_x(h, h.built % 2)?;
            require(
                codec::checkpoint(&page)? == h.checkpoint
                    && &page[..8] == b"E4GRBLD6"
                    && &page[288..296] == b"E4GRSRT6"
                    && page[296..328] == self.input,
                "different or damaged build checkpoint",
            )?;
            hashes[total - 1].copy_from_slice(&page[328..360]);
            total
        } else {
            let mut found = None;
            for slot in 0..2 {
                let page = store.read_x(h, slot)?;
                if codec::checkpoint(&page)? == h.checkpoint {
                    require(found.is_none(), "ambiguous sort root")?;
                    found = Some((slot, page));
                }
            }
            let Some((slot, page)) = found else {
                return Ok(None);
            };
            let done = usize::try_from(u64::from_le_bytes(page[32..40].try_into().unwrap()))
                .map_err(|_| "sort cursor overflow")?;
            require(
                (1..=total).contains(&done)
                    && slot == self.slot(done)
                    && &page[..8] == b"E4GRSRT6"
                    && page[160..192] == self.input,
                "wrong sort input or cursor",
            )?;
            let dir = self
                .directory(done)
                .map(|x| store.read_x(h, x))
                .collect::<Result<Vec<_>>>()?;
            if try_sha256(dir.as_flattened())? != page[192..224] {
                return Ok(None);
            }
            let live = self.live(done);
            require(
                self.root(h, done, &dir)? == page
                    && dir.as_flattened()[live.len() * 32..]
                        .iter()
                        .all(|&x| x == 0),
                "noncanonical sort checkpoint",
            )?;
            for (hash, src) in hashes[live]
                .iter_mut()
                .zip(dir.as_flattened().chunks_exact(32))
            {
                hash.copy_from_slice(src);
            }
            done
        };
        for i in self.live(done) {
            if !self.tasks[i].verify(store, h, hashes[i])? {
                return Ok(None);
            }
        }
        Ok(Some(done))
    }
}

pub(super) fn write(store: &Store<'_>, h: &Header, offset: u64, page: &Page) -> Result<()> {
    store.image.check_mirror(h)?;
    let block = store.x_block(h, offset)?;
    store
        .image
        .file
        .write_all_at(page, block * BLOCK)
        .map_err(|e| e.to_string())
}

pub(super) fn verify_source(store: &Store<'_>, h: &Header) -> Result<()> {
    require(
        store.image.audit == Audit::Ext4
            && reader::stream::source(&store.image.file, h, store.fixed, std::iter::empty())?
                == h.source,
        "changed sort source",
    )
}

pub(super) fn restart(store: &Store<'_>, h: &Header) -> Result<Header> {
    verify_source(store, h)?;
    let mut next = h.successor(Phase::Planning)?;
    next.epoch = h.epoch.checked_add(1).ok_or("epoch exhausted")?;
    next.checkpoint = ZERO;
    next.built = 0;
    next.writes = 0;
    next.undo = 0;
    next.moves = 0;
    next.packets = 0;
    for s in &mut next.streams {
        s.sealed = 0;
    }
    store.image.publish(&next)?;
    Ok(next)
}

pub(super) fn prepare_sorted(
    image: &Image,
    expected: &Header,
    target: Hash,
    pairs: Input<'_>,
    changes: impl Iterator<Item = Result<Change>>,
    mut event: impl FnMut(Event, &Header) -> Result<()>,
) -> Result<Header> {
    let (session, selected, loaded) = image.recover_fixed()?;
    let mut h = selected.header;
    require(
        h == *expected && h.phase == Phase::Planning,
        "unexpected sort state",
    )?;
    let loaded = loaded.ok_or("missing sort dependencies")?;
    require(loaded.copies == [3, 3], "need both fixed copies to sort")?;
    let store = Store {
        image: &session,
        fixed: &loaded.fixed,
    };
    require(
        (pairs.len as u64).div_ceil(504) <= h.streams[1].cap,
        "PAIRS exceeds reservation",
    )?;
    let schedule = Schedule::new(store.fixed, pairs, target)?;
    if session.audit != Audit::Synthetic {
        verify_source(&store, &h)?;
    }
    if selected.missing.is_some() {
        session.repair(&h)?;
    }
    let mut hashes = vec![ZERO; schedule.tasks.len()];
    let done = match schedule.recover(&store, &h, &mut hashes)? {
        Some(n) => n,
        None => {
            // No fallback to an older root. Preserve every high-water mark.
            h = restart(&store, &h)?;
            event(Event::Restart, &h)?;
            0
        }
    };
    for i in done..schedule.tasks.len() {
        session.confirm(&h)?;
        let task = &schedule.tasks[i];
        hashes[i] = task.generate(&store, &h, &schedule.tasks, &hashes, pairs)?;
        event(Event::Data(i + 1), &h)?;
        let range = schedule.directory(i + 1);
        let mut dir = vec![[0u8; 4096]; (range.end - range.start) as usize];
        for (dst, hash) in dir
            .as_flattened_mut()
            .chunks_exact_mut(32)
            .zip(&hashes[schedule.live(i + 1)])
        {
            dst.copy_from_slice(hash);
        }
        for (x, page) in range.clone().zip(&dir) {
            write(&store, &h, x, page)?;
        }
        let root = schedule.root(&h, i + 1, &dir)?;
        let slot = schedule.slot(i + 1);
        write(&store, &h, slot, &root)?;
        session.file.sync_data().map_err(|e| e.to_string())?;
        require(
            task.verify(&store, &h, hashes[i])?,
            "bad sorted run readback",
        )?;
        for (x, page) in range.zip(dir) {
            require(store.read_x(&h, x)? == page, "bad directory readback")?;
        }
        require(store.read_x(&h, slot)? == root, "bad sort root readback")?;
        event(Event::Checked(i + 1), &h)?;
        let mut next = h.successor(Phase::Planning)?;
        next.checkpoint = codec::checkpoint(&root)?;
        session.publish_slots(&next)?;
        h = next;
        event(Event::Sealed(i + 1), &h)?;
    }
    let run = *hashes.last().unwrap();
    let mut cursor = runs::Cursor::new(schedule.tasks.last().unwrap(), run)?;
    let mut writer = Writer {
        store,
        h: h.clone(),
        target: Target::Sorted {
            target,
            input: schedule.input,
            run,
        },
        prefix: Prefix::default(),
        event: |step, header: &Header| event(Event::Build(step), header),
    };
    let input = std::iter::from_fn(|| cursor.next(&store, &h).transpose());
    writer.pairs(input)?;
    writer.changes(changes)?;
    writer.finish()
}
