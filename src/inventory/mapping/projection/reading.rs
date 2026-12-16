// SPDX-License-Identifier: GPL-2.0-only
//! Count successful positional reads at the analyzer boundary. Only
//! comparisons against existing inode tables use multi-block requests.
use super::{Block, Result, Source};
use std::{cell::Cell, os::unix::fs::FileExt};

#[derive(Default)]
pub(super) struct Reads {
    total: Cell<u64>,
    pub inode: Cell<u64>,
    pub primary: Cell<u64>,
    pub backup: Cell<u64>,
    pub imap: Cell<u64>,
    pub superblocks: Cell<u64>,
    pub links: Cell<u64>,
    compare: Cell<u64>,
    batches: Cell<u64>,
}

impl Source<'_> {
    pub fn reads(&self) -> u64 {
        self.io.total.get()
    }

    pub(super) fn read(&self, block: u64, buf: &mut Block, counter: &Cell<u64>) -> Result<()> {
        self.read_blocks(block, std::slice::from_mut(buf))?;
        counter.set(counter.get() + 1);
        Ok(())
    }

    fn read_blocks(&self, block: u64, buf: &mut [Block]) -> Result<()> {
        let n = buf.len() as u64;
        if n == 0 || block >= self.blocks || n > self.blocks - block {
            return Err(format!("virtual read outside filesystem at {block}"));
        }
        self.file
            .read_exact_at(buf.as_flattened_mut(), 4096 * block)
            .map_err(|e| format!("virtual read block {block}: {e}"))?;
        self.io.total.set(self.reads() + n);
        Ok(())
    }

    pub(super) fn report_io(&self, key: &str) -> crate::Result<()> {
        if !self.stats {
            return Ok(());
        }
        let io = &self.io;
        let inode = io.inode.take();
        let primary = io.primary.take();
        let backup = io.backup.take();
        let imap = io.imap.take();
        let supers = io.superblocks.take();
        let links = io.links.take();
        let compare = io.compare.take();
        let batches = io.batches.take();
        let singles = inode + primary + backup + imap + supers + links;
        crate::output::stats(format_args!(
            "projection_io {key} read_blocks={} read_requests={} inode_blocks={inode} compare_blocks={compare} compare_requests={batches} inode_bitmap_blocks={imap} primary_gdt_blocks={primary} backup_gdt_blocks={backup} super_blocks={supers} link_blocks={links}",
            singles + compare,
            singles + batches
        ))
    }
}

const WINDOW: usize = 32;

// The current output block is ready. Stop before another populated output
// block can change Reader's one-block source cache. Never cross either
// table boundary or fetch the already cached source block a second time.
pub(super) struct Comparison {
    buf: Vec<Block>,
    start: u64,
    len: usize,
}
impl Comparison {
    pub fn new() -> Self {
        Self {
            buf: vec![[0; 4096]; WINDOW],
            start: 0,
            len: 0,
        }
    }

    fn window(
        &mut self,
        block: u64,
        end: u64,
        cached: u64,
        fill: impl FnOnce(&mut [Block]) -> Result<()>,
    ) -> Result<&Block> {
        if block < self.start || block - self.start >= self.len as u64 {
            let end = if cached >= block {
                end.min(cached)
            } else {
                end
            };
            if end <= block {
                return Err("invalid table comparison range".into());
            }
            let n = (end - block).min(WINDOW as u64) as usize;
            self.len = 0;
            fill(&mut self.buf[..n])?;
            self.start = block;
            self.len = n;
        }
        Ok(&self.buf[(block - self.start) as usize])
    }

    pub fn read(
        &mut self,
        source: &Source<'_>,
        block: u64,
        end: u64,
        cached: u64,
    ) -> Result<&Block> {
        self.window(block, end, cached, |buf| {
            source.read_blocks(block, buf)?;
            let io = &source.io;
            io.compare.set(io.compare.get() + buf.len() as u64);
            io.batches.set(io.batches.get() + 1);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_stop_before_cached_blocks_and_boundaries() {
        let mut window = Comparison::new();
        let base = 1u64 << 36;
        let mut calls = Vec::new();
        for i in (0..103).filter(|&i| i != 40 && !(50..55).contains(&i)) {
            let end = if i < 50 {
                50
            } else if i < 63 {
                63
            } else {
                103
            };
            let data = window
                .window(base + i, base + end, base + 40, |buf| {
                    calls.push((i, buf.len()));
                    for (j, b) in buf.iter_mut().enumerate() {
                        b.fill((i + j as u64) as u8);
                    }
                    Ok(())
                })
                .unwrap();
            assert_eq!(*data, [i as u8; 4096]);
        }
        assert_eq!(
            calls,
            [(0, 32), (32, 8), (41, 9), (55, 8), (63, 32), (95, 8)]
        );
    }

    #[test]
    fn failed_fill_cannot_expose_partial_bytes_or_an_old_window() {
        let mut window = Comparison::new();
        window.window(50, 60, 0, |_| Ok(())).unwrap();
        assert!(
            window
                .window(20, 30, 0, |buf| {
                    buf[0].fill(42);
                    Err("short read".into())
                })
                .is_err()
        );
        assert!(window.window(50, 60, 0, |_| Err("retry".into())).is_err());
        assert!(window.window(100, 102, 100, |_| panic!()).is_err());
    }
}
