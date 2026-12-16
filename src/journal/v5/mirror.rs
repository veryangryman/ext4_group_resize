// SPDX-License-Identifier: GPL-2.0-only
//! Optional logical journal mirror. Only the locked image drives recovery.
//! A seed (initial header + map) precedes the first image write. Append
//! confirmed pairs, including the plan once, and finally a cleanup receipt.
use super::*;
use crate::ffi::{Sha256, try_sha256};
use block_io::{BlockIo, FileBlocks, Stamp};
use std::{
    fs::{self, File},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

mod restore;
pub(super) use restore::repair_journal;

const MAGIC: &[u8; 8] = b"E4GRMIR1";
const SEED: usize = 1;
const PAIR: usize = 2;
const CLEAN: usize = 3;

pub(super) fn error(e: String) -> String {
    format!("journal mirror: {e}")
}

fn io(e: std::io::Error) -> String {
    e.to_string()
}

fn private(m: &fs::Metadata) -> Result<()> {
    require(
        m.is_file() && m.nlink() == 1 && m.mode() & 0o077 == 0,
        "expected private regular file (0600)",
    )
}

fn open(path: &Path, create: bool, readonly: bool) -> Result<File> {
    if !create {
        private(&fs::symlink_metadata(path).map_err(io)?)?;
    }
    let f = File::options()
        .read(true)
        .write(!readonly)
        .create_new(create)
        .mode(0o600)
        .custom_flags(0o400000 | 0o4000) // Linux O_NOFOLLOW | O_NONBLOCK
        .open(path)
        .map_err(io)?;
    if readonly {
        f.try_lock_shared()
    } else {
        f.try_lock()
    }
    .map_err(|e| format!("lock: {e}"))?;
    same_file(path, &f)?;
    Ok(f)
}

fn same_file(path: &Path, f: &File) -> Result<()> {
    let m = f.metadata().map_err(io)?;
    let named = fs::symlink_metadata(path).map_err(io)?;
    private(&m)?;
    require(
        named.is_file() && (named.dev(), named.ino()) == (m.dev(), m.ino()),
        "file replaced",
    )
}

#[derive(Default)]
struct Tail {
    end: u64,
    digest: Hash,
    event: usize,
    last: Option<Header>,
    // Byte offsets of the authenticated logical bodies. Commands never
    // obtain a physical write address from a mirror record header.
    map_start: Option<u64>,
    plan_start: Option<u64>,
}

fn has_plan(h: &Header) -> bool {
    !matches!(h.phase, PLANNING | CANCELLED)
}

impl Tail {
    fn accepts(&self, h: &Header) -> Result<()> {
        let old = self.last.as_ref().ok_or("missing seed")?;
        require(self.event != CLEAN, "already cleaned")?;
        if h == old {
            return Ok(());
        }
        require(h.op == old.op, "wrong operation")?;
        require(h.seq > old.seq, "conflicting or newer mirror")?;
        if h.seq == old.seq + 1 {
            return require(h.follows(old), "conflicting transition");
        }
        // The option may have been omitted on intervening invocations.
        // Do not infer a binding change or a different branch across a gap.
        require(
            h.same_origin(old)
                && h.binding == old.binding
                && h.uuid == old.uuid
                && h.volume_blocks == old.volume_blocks
                && h.blocks == old.blocks
                && h.slots == old.slots
                && h.maps == old.maps
                && h.map_hash == old.map_hash
                && h.ipg == old.ipg
                && h.original.starts_with(&old.original)
                && (!has_plan(old)
                    || (h.root == old.root
                        && h.params == old.params
                        && h.manifests == old.manifests))
                && (!old.terminal() || old.phase == h.phase)
                && (old.phase != ROLLBACK || matches!(h.phase, ROLLBACK | ROLLED_BACK))
                && (h.phase != old.phase || h.progress >= old.progress)
                && h.phase >= old.phase,
            "incompatible history across gap",
        )
    }

    fn pages(&self, h: &Header, event: usize) -> Result<usize> {
        if self.last.is_none() {
            require(
                event == SEED && h.phase == PLANNING && h.seq == 1,
                "invalid seed",
            )?;
            return Ok(h.map_len());
        }
        self.accepts(h)?;
        if event == CLEAN {
            require(
                h.cleanup == 2 && self.last.as_ref() == Some(h),
                "invalid cleanup receipt",
            )?;
            return Ok(0);
        }
        require(
            event == PAIR && (self.event == SEED || self.last.as_ref() != Some(h)),
            "invalid pair",
        )?;
        if has_plan(h) && !self.last.as_ref().is_some_and(has_plan) {
            require(!h.terminal(), "cannot copy plan during cleanup")?;
            return Ok(h.staged()?.sizes().1);
        }
        Ok(0)
    }

    // Only accept a complete chain. Never truncate an unknown or torn file.
    fn read(&mut self, f: &File, len: u64) -> Result<()> {
        let mut prefix = [0; 24];
        let mut pos = self.end;
        f.read_exact_at(&mut prefix, pos).map_err(io)?;
        require(prefix.starts_with(MAGIC), "bad magic")?;
        let event = number(&prefix, 8);
        let pages = number(&prefix, 16);
        require(
            len.saturating_sub(pos) >= 24 + BS as u64 + 32
                && pages as u64 <= (len - pos - 24 - BS as u64 - 32) / BS as u64,
            "truncated record",
        )?;
        pos += 24;
        let mut b = [0; BS];
        f.read_exact_at(&mut b, pos).map_err(io)?;
        require(
            b.starts_with(b"E4GRJNL5") && try_sha256(&b[..4064])? == b[4064..],
            "header checksum",
        )?;
        let h = Header::decode(
            &b,
            number(&b, 80) / BS,
            [number(&b, 96), number(&b, 104)],
            number(&b, 24) % 2,
        )?;
        require(self.pages(&h, event)? == pages, "unexpected body length")?;
        let mut sum = Sha256::new()?;
        sum.update(&self.digest)?;
        sum.update(&prefix)?;
        sum.update(&b)?;
        pos += BS as u64;
        if pages > 0 {
            let start = pos;
            let mut body_hash = Sha256::new()?;
            let main = if event == SEED { pages } else { h.root_len };
            require(main <= pages, "invalid index length")?;
            for i in 0..main {
                f.read_exact_at(&mut b, pos).map_err(io)?;
                if i == 0 && event == PAIR {
                    reader::counts(&h, pages, &b)?;
                }
                sum.update(&b)?;
                body_hash.update(&b)?;
                pos += BS as u64;
            }
            let expected = if event == SEED { h.map_hash } else { h.root };
            require(body_hash.finish()? == expected, "map or index checksum")?;
            if event == PAIR {
                payloads(f, start, &h, |_, expected| {
                    f.read_exact_at(&mut b, pos).map_err(io)?;
                    require(try_sha256(&b)? == expected, "payload checksum")?;
                    sum.update(&b)?;
                    pos += BS as u64;
                    Ok(())
                })?;
            }
            require(pos - start == (pages * BS) as u64, "body length mismatch")?;
        }
        let mut digest = [0; 32];
        f.read_exact_at(&mut digest, pos).map_err(io)?;
        require(sum.finish()? == digest, "record checksum")?;
        if pages != 0 {
            let start = self.end + 24 + BS as u64;
            if event == SEED {
                self.map_start = Some(start);
            } else {
                self.plan_start = Some(start);
            }
        }
        self.end = pos + 32;
        self.last = Some(h);
        self.event = event;
        self.digest = digest;
        Ok(())
    }

    fn scan(f: &File) -> Result<Self> {
        let before = Stamp::read(f)?;
        let len = f.metadata().map_err(io)?.len();
        let mut tail = Self::default();
        while tail.end < len {
            tail.read(f, len)
                .map_err(|e| format!("{e} (verified prefix {} bytes)", tail.end))?;
        }
        require(
            tail.last.is_some() && before == Stamp::read(f)?,
            "empty or changed mirror",
        )?;
        Ok(tail)
    }
}

// Hold the shared lock through the filesystem scan. Never search an
// older prefix for an event that better fits the requested boundary.
pub(super) fn with_boundary<T>(path: &Path, check: impl FnOnce(&Header) -> Result<T>) -> Result<T> {
    let f = open(path, false, true).map_err(error)?;
    let stamp = Stamp::read(&f)?;
    let tail = Tail::scan(&f).map_err(error)?;
    let h = tail.last.as_ref().ok_or("missing mirror header")?;
    require(
        tail.event == SEED || (matches!(tail.event, PAIR | CLEAN) && h.cleanup == 2),
        "journal mirror: latest event is not a boundary",
    )?;
    let result = check(h)?;
    same_file(path, &f).map_err(error)?;
    require(
        stamp == Stamp::read(&f)?,
        "journal mirror changed during boundary check",
    )?;
    Ok(result)
}

// One append at a time. Check the record against its in-memory digest
// after fsync, before any subsequent journal or filesystem modification.
struct Append<'a> {
    file: &'a File,
    pos: u64,
    sum: Sha256,
}

impl Append<'_> {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        meter::check()?;
        let end = self
            .pos
            .checked_add(data.len() as u64)
            .ok_or("mirror overflow")?;
        require(
            self.file.write_at(data, self.pos).map_err(io)? == data.len(),
            "short write",
        )?;
        self.sum.update(data)?;
        self.pos = end;
        Ok(())
    }
}

pub(super) struct Mirror {
    path: PathBuf,
    file: Option<File>,
    tail: Tail,
    stamp: Option<Stamp>,
}

impl Mirror {
    pub fn pending(path: PathBuf) -> Self {
        Self {
            path,
            file: None,
            tail: Tail::default(),
            stamp: None,
        }
    }

    pub fn create(&mut self, h: &Header, map: impl Fn(usize) -> Block) -> Result<()> {
        self.file = Some(open(&self.path, true, false)?);
        self.append(h, SEED, |out, pages| {
            let mut hash = Sha256::new()?;
            for i in 0..pages {
                let b = map(i);
                hash.update(&b)?;
                out.write(&b)?;
            }
            require(hash.finish()? == h.map_hash, "map checksum")
        })?;
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(dir).and_then(|f| f.sync_all()).map_err(io)
    }

    pub fn check(&mut self, h: &Header) -> Result<()> {
        if self.file.is_none() {
            let f = open(&self.path, false, false)?;
            self.tail = Tail::scan(&f)?;
            f.sync_all().map_err(io)?;
            self.stamp = Some(Stamp::read(&f)?);
            self.file = Some(f);
        }
        self.unchanged()?;
        self.tail.accepts(h)?;
        if self.tail.last.as_ref() != Some(h) {
            self.tail.pages(h, PAIR)?;
        }
        Ok(())
    }

    fn unchanged(&self) -> Result<&File> {
        let f = self.file.as_ref().ok_or("mirror not open")?;
        same_file(&self.path, f)?;
        require(
            f.metadata().map_err(io)?.len() == self.tail.end
                && self.stamp.is_none_or(|s| Stamp::read(f) == Ok(s)),
            "mirror changed",
        )?;
        Ok(f)
    }

    pub fn record(&mut self, image: &FileBlocks, h: &Header, cleaned: bool) -> Result<()> {
        self.unchanged()?;
        if !cleaned && self.tail.event == PAIR && self.tail.last.as_ref() == Some(h) {
            return Ok(());
        }
        let event = if cleaned { CLEAN } else { PAIR };
        self.append(h, event, |out, pages| {
            if pages != 0 {
                copy_plan(image, h, out)?;
            }
            Ok(())
        })
    }

    fn append(
        &mut self,
        h: &Header,
        event: usize,
        body: impl FnOnce(&mut Append, usize) -> Result<()>,
    ) -> Result<()> {
        #[cfg(not(test))]
        crate::output::check_progress()?;
        let pages = self.tail.pages(h, event)?;
        let f = self.unchanged()?;
        let mut prefix = [0; 24];
        prefix[..8].copy_from_slice(MAGIC);
        put(&mut prefix, 8, event);
        put(&mut prefix, 16, pages);
        let mut out = Append {
            file: f,
            pos: self.tail.end,
            sum: Sha256::new()?,
        };
        out.sum.update(&self.tail.digest)?;
        out.write(&prefix)?;
        out.write(&h.encode())?;
        body(&mut out, pages)?;
        let digest = out.sum.finish()?;
        require(
            f.write_at(&digest, out.pos).map_err(io)? == 32,
            "short seal",
        )?;
        f.sync_all().map_err(io)?;
        let end = f.metadata().map_err(io)?.len();
        let stamp = Stamp::read(f)?;
        let f = self.file.as_ref().ok_or("mirror not open")?;
        self.tail.read(f, end)?;
        require(
            self.tail.end == end && self.tail.digest == digest && stamp == Stamp::read(f)?,
            "readback mismatch",
        )?;
        self.stamp = Some(stamp);
        same_file(&self.path, f)?;
        println!(
            "journal_mirror event={event} seq={} phase={} progress={} pages={pages} bytes={end}",
            h.seq, h.phase, h.progress
        );
        Ok(())
    }

    pub fn status(&self, active: Option<&Header>) -> Result<()> {
        let f = open(&self.path, false, true)?;
        let tail = Tail::scan(&f)?;
        let h = tail.last.as_ref().ok_or("missing seed")?;
        same_file(&self.path, &f)?;
        let state = match active {
            None => "no_active_header",
            Some(current) => {
                tail.accepts(current)?;
                if current == h && tail.event == PAIR {
                    "matched"
                } else {
                    "behind"
                }
            }
        };
        reportln!(
            "journal_mirror integrity=ok comparison={state} op={} seq={} phase={} progress={} cleanup={} cleaned={} plan={} bytes={} {}",
            binding::hex(&h.op),
            h.seq,
            h.phase,
            h.progress,
            h.cleanup,
            tail.event == CLEAN,
            has_plan(h),
            tail.end,
            h.publication()
        )
    }
}

// Copy one logical plan, selecting a whole verified index and a healthy
// peer per payload page. Neither unused capacity nor scratch is exported.
fn copy_plan(image: &FileBlocks, h: &Header, out: &mut Append) -> Result<()> {
    let proof = image.preflight(h, Check::Index)?;
    meter::phase("mirror_plan")?;
    let (streams, selected) = proof.mirror_index(h, image)?;
    let read = |side, offset, page: &mut Block| {
        image.read_block(h.physical(streams.addr(side, offset)?) as u64, page)
    };
    let mut page = [0; BS];
    let index_start = out.pos;
    let mut hash = Sha256::new()?;
    for i in 0..h.root_len {
        read(selected, i, &mut page)?;
        hash.update(&page)?;
        out.write(&page)?;
    }
    require(hash.finish()? == h.root, "index changed")?;

    payloads(out.file, index_start, h, |offset, expected| {
        if read(0, offset, &mut page).is_err() || try_sha256(&page)? != expected {
            read(1, offset, &mut page)?;
            require(try_sha256(&page)? == expected, "payload checksum")?;
        }
        out.write(&page)
    })
}

// Read only one row-page at a time, for both export and independent reopen.
fn payloads(
    f: &File,
    index_start: u64,
    h: &Header,
    mut visit: impl FnMut(usize, Hash) -> Result<()>,
) -> Result<()> {
    let [redo, undo, _] = h.staged()?.counts();
    let mut offset = h.root_len;
    for (side, count) in [redo, undo].into_iter().enumerate() {
        let end = offset + count;
        let mut index = [0; BS];
        for j in 0..redo.div_ceil(46) {
            f.read_exact_at(&mut index, index_start + ((j + 1) * BS) as u64)
                .map_err(io)?;
            for row in index.chunks_exact(88).take(redo - j * 46) {
                let (new, old) = reader::payload_hashes(row);
                let Some(expected) = (if side == 0 { Some(new) } else { old }) else {
                    continue;
                };
                require(offset < end, "too many payloads")?;
                visit(offset, expected)?;
                offset += 1;
            }
        }
        require(offset == end, "missing payload")?;
    }
    Ok(())
}
