// SPDX-License-Identifier: GPL-2.0-only
//! Read failures are recoverable only while admitting a command. A failed
//! read never grants write access. Collect candidates, then authenticate
//! the complete view before the executor can publish any redirection.
use super::{slots::Image, *};
use std::{
    collections::BTreeMap,
    io,
    os::unix::fs::FileExt,
    sync::{Arc, Mutex},
};

type Injection = Arc<dyn Fn(u64, usize) -> io::Result<()> + Send + Sync>;

#[cfg(test)]
pub(super) fn fail(image: &mut Image, addresses: &[u64]) {
    let addresses = addresses.to_vec();
    image.reads.inject = Some(Arc::new(move |x, n| {
        if addresses.iter().any(|b| (x..x + n as u64).contains(b)) {
            return Err(io::Error::from_raw_os_error(5));
        }
        Ok(())
    }));
}

#[derive(Default)]
pub(super) struct Reads {
    pub inject: Option<Injection>,
    probe: Mutex<Option<Batch>>,
}

pub(super) struct Candidate {
    pub original: u64,
    pub failed: u64,
    pub peer: u64,
    pub object: usize,
    pub copy: usize,
    pub logical: u64,
    pub bytes: Box<Page>,
}

#[derive(Default)]
pub(super) struct Batch {
    pub transient: u64,
    pub pages: BTreeMap<u64, Candidate>,
}

impl Reads {
    pub fn start(&mut self) {
        self.probe = Mutex::new(Some(Batch::default()));
    }
    pub fn finish(&self) -> Result<Batch> {
        self.probe
            .lock()
            .map_err(|_| "body probe lock")?
            .take()
            .ok_or_else(|| "no body probe".into())
    }
    pub fn before(&self, addr: u64, count: usize) -> io::Result<()> {
        if let Some(f) = &self.inject {
            f(addr, count)?;
        }
        Ok(())
    }
}

impl Image {
    // A short completion, timeout or other error cannot authorize a move.
    // false means Linux EIO only, never a partially successful read.
    fn exact(&self, addr: u64, pages: &mut [Page]) -> Result<bool> {
        let read = self
            .reads
            .before(addr, pages.len())
            .and_then(|()| self.file.read_at(pages.as_flattened_mut(), addr * BLOCK));
        match read {
            Ok(n) if n == pages.len() * 4096 => Ok(true),
            Ok(_) => Err(format!("short journal read at {addr}")),
            Err(e) if e.raw_os_error() == Some(5) => Ok(false),
            Err(e) => Err(format!("journal read at {addr}: {e}")),
        }
    }

    pub(super) fn exact_page(&self, addr: u64) -> Result<Page> {
        let mut page = [0; 4096];
        if !self.exact(addr, std::slice::from_mut(&mut page))? {
            return Err(format!("journal EIO at {addr}"));
        }
        Ok(page)
    }

    // Objects 0..3 are whole MAP, PARAMS, PAIRS and ROWS. Never piece
    // one of them together from two incomplete copies. REDO and UNDO
    // (4 and 5) are authenticated independently for each address.
    pub(super) fn read_body(
        &self,
        h: &Header,
        addr: u64,
        pages: &mut [Page],
        object: usize,
        copy: usize,
        peer: impl Fn(u64) -> Result<(u64, u64)>,
    ) -> Result<()> {
        if self.exact(addr, pages)? {
            return Ok(());
        }
        let mut guard = self.reads.probe.lock().map_err(|_| "body probe lock")?;
        let batch = guard
            .as_mut()
            .ok_or_else(|| format!("journal EIO at {addr}, reopen for recovery"))?;
        let mut persistent = false;
        for (i, out) in pages.iter_mut().enumerate() {
            let failed = addr + i as u64;
            if let Some(item) = batch.pages.get(&failed) {
                *out = *item.bytes;
                persistent = true;
                continue;
            }
            let mut a = [0; 4096];
            let mut b = [0; 4096];
            let first = self.exact(failed, std::slice::from_mut(&mut a))?;
            let second = self.exact(failed, std::slice::from_mut(&mut b))?;
            require(first == second, "inconsistent EIO retries")?;
            if first {
                require(a == b, "unstable journal read")?;
                *out = b;
                continue;
            }
            persistent = true;
            let [base, capacity] = h.fixed[4];
            require(
                h.replacements.len() + batch.pages.len() < capacity as usize,
                "journal spare capacity exhausted",
            )?;
            let original = if (base..base + capacity).contains(&failed) {
                *h.replacements
                    .get((failed - base) as usize)
                    .ok_or("unpublished spare")?
            } else {
                failed
            };
            require(h.physical(original) == failed, "retired journal address")?;
            require(
                object >= 4
                    || !batch
                        .pages
                        .values()
                        .any(|p| p.object == object && p.copy != copy),
                "both whole copies have EIO",
            )?;
            let (logical, other) = peer(i as u64)?;
            require(
                other != failed && !batch.pages.contains_key(&other),
                "no readable peer",
            )?;
            *out = self.exact_page(other)?;
            batch.pages.insert(
                failed,
                Candidate {
                    logical,
                    original,
                    failed,
                    peer: other,
                    object,
                    copy,
                    bytes: Box::new(*out),
                },
            );
        }
        if !persistent {
            batch.transient += 1;
        }
        Ok(())
    }
}
