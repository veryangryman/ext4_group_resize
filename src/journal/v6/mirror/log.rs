// SPDX-License-Identifier: GPL-2.0-only
//! One append-only logical copy. No physical repair addresses in the framing.
use super::*;
use crate::ffi::Sha256;
use std::{
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

const MAGIC: &[u8; 8] = b"E4GRMIR6";
pub(super) const SEED: u64 = 1;
pub(super) const PLAN: u64 = 2;
pub(super) const PAIR: u64 = 3;
pub(super) const FINISH: u64 = 4;
const PREFIX: u64 = 48 + BLOCK;

fn private(m: &fs::Metadata) -> Result<()> {
    require(
        m.is_file() && m.nlink() == 1 && m.mode() & 0o077 == 0,
        "expected private mirror",
    )
}

pub(super) struct Log {
    pub file: File,
    path: PathBuf,
    end: u64,
    digest: Hash,
    stamp: [i64; 4],
}

fn stamp(m: &fs::Metadata) -> [i64; 4] {
    [m.ctime(), m.ctime_nsec(), m.mtime(), m.mtime_nsec()]
}

pub(super) struct Frame {
    pub kind: u64,
    pub h: Header,
    pub start: u64,
}

fn length(kind: u64, h: &Header) -> Result<u64> {
    let n = match kind {
        SEED => {
            require(
                h.phase == Phase::Init
                    && h.fixed[0][1].max(h.fixed[2][1]) <= fixed::PAGE_LIMIT as u64,
                "bad seed",
            )?;
            h.fixed[0][1] + h.fixed[2][1]
        }
        PLAN => {
            require(h.phase == Phase::Prepared, "invalid mirror plan")?;
            h.streams[1..].iter().map(|s| s.sealed).sum()
        }
        PAIR | FINISH => 0,
        _ => return Err("unknown mirror record".into()),
    };
    Ok(n * BLOCK)
}

impl Log {
    pub fn open(path: &Path, create: bool, readonly: bool) -> Result<Self> {
        if !create {
            private(&fs::symlink_metadata(path).map_err(io)?)?;
        }
        let file = File::options()
            .read(true)
            .write(!readonly)
            .create_new(create)
            .mode(0o600)
            .custom_flags(0o400000 | 0o4000) // O_NOFOLLOW | O_NONBLOCK
            .open(path)
            .map_err(io)?;
        if readonly {
            file.try_lock_shared()
        } else {
            file.try_lock()
        }
        .map_err(|e| e.to_string())?;
        let log = Self {
            stamp: stamp(&file.metadata().map_err(io)?),
            file,
            path: path.into(),
            end: 0,
            digest: ZERO,
        };
        log.size()?;
        Ok(log)
    }

    fn size(&self) -> Result<u64> {
        let meta = self.file.metadata().map_err(io)?;
        let named = fs::symlink_metadata(&self.path).map_err(io)?;
        private(&meta)?;
        require(self.stamp == stamp(&meta), "mirror modified")?;
        require(
            named.is_file() && named.dev() == meta.dev() && named.ino() == meta.ino(),
            "mirror replaced",
        )?;
        Ok(meta.len())
    }

    pub fn check(&self) -> Result<()> {
        require(self.size()? == self.end, "mirror size changed")?;
        if self.end > 0 {
            let mut last = ZERO;
            self.file
                .read_exact_at(&mut last, self.end - 32)
                .map_err(io)?;
            require(last == self.digest, "mirror tail changed")?;
        }
        Ok(())
    }

    pub fn next(&mut self) -> Result<Option<Frame>> {
        let size = self.size()?;
        if self.end == size {
            return Ok(None);
        }
        let mut prefix = [0u8; PREFIX as usize];
        self.file.read_exact_at(&mut prefix, self.end).map_err(io)?;
        require(
            prefix[..8] == *MAGIC && prefix[16..48] == self.digest,
            "broken mirror chain",
        )?;
        let kind = u64::from_le_bytes(prefix[8..16].try_into().unwrap());
        let h = Header::decode((&prefix[48..]).try_into().unwrap())?;
        let start = self.end + PREFIX;
        let end = start
            .checked_add(length(kind, &h)?)
            .ok_or("mirror length")?;
        require(end <= size.saturating_sub(32), "truncated mirror")?;
        let mut hash = Sha256::new()?;
        hash.update(&prefix)?;
        let mut at = start;
        let mut buf = vec![0; (end - start).min(64 * BLOCK) as usize];
        while at < end {
            let n = (end - at).min(buf.len() as u64) as usize;
            self.file.read_exact_at(&mut buf[..n], at).map_err(io)?;
            hash.update(&buf[..n])?;
            at += n as u64;
        }
        let mut digest = ZERO;
        self.file.read_exact_at(&mut digest, end).map_err(io)?;
        require(hash.finish()? == digest, "mirror checksum")?;
        self.end = end + 32;
        self.digest = digest;
        Ok(Some(Frame { kind, h, start }))
    }

    pub fn append(
        &mut self,
        kind: u64,
        h: &Header,
        emit: impl FnOnce(&mut dyn FnMut(&[Page]) -> Result<()>) -> Result<()>,
    ) -> Result<u64> {
        self.check()?;
        let mut prefix = [0; PREFIX as usize];
        prefix[..8].copy_from_slice(MAGIC);
        prefix[8..16].copy_from_slice(&kind.to_le_bytes());
        prefix[16..48].copy_from_slice(&self.digest);
        prefix[48..].copy_from_slice(&h.encode()?);
        let start = self.end.checked_add(PREFIX).ok_or("mirror length")?;
        let end = start.checked_add(length(kind, h)?).ok_or("mirror length")?;
        let mut hash = Sha256::new()?;
        hash.update(&prefix)?;
        self.file.write_all_at(&prefix, self.end).map_err(io)?;
        let mut at = start;
        emit(&mut |pages| {
            let bytes = pages.as_flattened();
            require(bytes.len() as u64 <= end - at, "mirror overflow")?;
            self.file.write_all_at(bytes, at).map_err(io)?;
            hash.update(bytes)?;
            at += bytes.len() as u64;
            Ok(())
        })?;
        require(at == end, "short mirror object")?;
        let digest = hash.finish()?;
        self.file.write_all_at(&digest, end).map_err(io)?;
        self.file.sync_all().map_err(io)?;
        self.stamp = stamp(&self.file.metadata().map_err(io)?);
        if kind == SEED {
            let parent = self
                .path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            File::open(parent).and_then(|f| f.sync_all()).map_err(io)?;
        }
        let frame = self.next()?.ok_or("missing mirror readback")?;
        require(
            frame.kind == kind && frame.h == *h && self.digest == digest,
            "mirror readback",
        )?;
        self.check()?;
        Ok(start)
    }
}
