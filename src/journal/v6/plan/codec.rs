// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::ffi::Sha256;
use std::os::unix::fs::FileExt;

fn hash(parts: &[&[u8]]) -> Result<Hash> {
    let mut h = Sha256::new()?;
    for bytes in parts {
        h.update(bytes)?;
    }
    h.finish()
}

pub(super) fn checkpoint(page: &Page) -> Result<Hash> {
    hash(&[b"E4GR/v6/checkpoint\0", page])
}

pub(super) fn version(
    h: &Header,
    kind: u32,
    ordinal: u64,
    block: u64,
    page: &Page,
) -> Result<Hash> {
    hash(&[
        b"E4GR/v6/block\0",
        &kind.to_le_bytes(),
        &h.operation,
        &ordinal.to_le_bytes(),
        &block.to_le_bytes(),
        page,
    ])
}

pub(super) fn index(h: &Header, kind: u32, page: u64, first: u64) -> Page {
    let mut p = [0; 4096];
    p[..8].copy_from_slice(if kind == 3 { b"E4GRMOV6" } else { b"E4GRROW6" });
    p[8..24].copy_from_slice(&h.operation);
    p[24..28].copy_from_slice(&kind.to_le_bytes());
    p[32..40].copy_from_slice(&page.to_le_bytes());
    p[40..48].copy_from_slice(&first.to_le_bytes());
    p
}

fn slot<const SIZE: usize>(
    pages: &mut Vec<Page>,
    n: usize,
    new: impl FnOnce() -> Page,
) -> &mut [u8] {
    let pos = n % (4032 / SIZE);
    if pos == 0 {
        pages.push(new());
    }
    let page = pages.last_mut().unwrap();
    page[28..32].copy_from_slice(&(pos as u32 + 1).to_le_bytes());
    &mut page[64 + pos * SIZE..64 + (pos + 1) * SIZE]
}

impl Packet {
    pub(super) fn pair(&mut self, h: &Header, p: &Prefix, old: u32, new: u32) {
        let n = self.moves;
        let row = slot::<8>(&mut self.pages[0], n, || {
            index(h, 3, p.lengths[0] + (n / 504) as u64, p.moves + n as u64)
        });
        row[..4].copy_from_slice(&old.to_le_bytes());
        row[4..].copy_from_slice(&new.to_le_bytes());
        self.moves += 1;
    }

    pub(super) fn changes(
        image: &Image,
        h: &Header,
        p: &Prefix,
        entries: &mut Vec<Change>,
    ) -> Result<Self> {
        entries.sort_unstable_by_key(|e| e.block);
        let mut packet = Self::default();
        let [_, rows, redo, undo] = &mut packet.pages;
        redo.reserve(entries.len());
        undo.reserve(entries.iter().filter(|e| e.protected).count());
        for (n, entry) in entries.drain(..).enumerate() {
            let block = entry.block;
            let ordinal = p.lengths[2] + n as u64;
            let row = slot::<96>(rows, n, || {
                index(h, 4, p.lengths[1] + (n / 42) as u64, ordinal)
            });
            row[..8].copy_from_slice(&block.to_le_bytes());
            row[8..16].copy_from_slice(&ordinal.to_le_bytes());
            let class = if block == 0 { 2u32 } else { 1 };
            row[24..28].copy_from_slice(&class.to_le_bytes());
            row[32..64].copy_from_slice(&version(h, 5, ordinal, block, &entry.page)?);
            if entry.protected {
                let mut before = [0; 4096];
                image
                    .file
                    .read_exact_at(&mut before, block * BLOCK)
                    .map_err(|e| e.to_string())?;
                let rank = p.lengths[3] + undo.len() as u64;
                row[16..24].copy_from_slice(&rank.to_le_bytes());
                row[64..96].copy_from_slice(&version(h, 6, ordinal, block, &before)?);
                undo.push(before);
            } else {
                row[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
                row[28..32].copy_from_slice(&1u32.to_le_bytes());
            }
            redo.push(*entry.page);
        }
        Ok(packet)
    }
}

pub(super) fn link(
    h: &Header,
    stream: usize,
    index: u64,
    previous: Hash,
    page: &Page,
) -> Result<Hash> {
    hash(&[
        b"E4GR/v6/index\0",
        &(3 + stream as u32).to_le_bytes(),
        &h.operation,
        &index.to_le_bytes(),
        &previous,
        page,
    ])
}

impl Prefix {
    pub(super) fn advance(&mut self, h: &Header, packet: &Packet) -> Result<()> {
        for (i, pages) in packet.pages.iter().enumerate() {
            let start = self.lengths[i];
            let end = start
                .checked_add(pages.len() as u64)
                .ok_or("packet length overflow")?;
            require(end <= h.streams[i + 1].cap, "packet exceeds reservation")?;
            if i < 2 {
                for (j, page) in pages.iter().enumerate() {
                    self.roots[i] = link(h, i, start + j as u64, self.roots[i], page)?;
                }
            }
            self.lengths[i] = end;
        }
        self.moves += packet.moves as u64;
        self.packets += u64::from(packet.moves == 0);
        self.built += 1;
        Ok(())
    }

    // X points to a verified prefix, never to a specific pair of physical slots.
    // Epoch changes invalidate old checkpoints. A grant or rebind does not.
    fn binding(&self, h: &Header, target: Hash) -> [u8; 256] {
        let mut body = [0; 256];
        let values = [
            self.built,
            self.moves,
            self.packets,
            h.batch,
            self.lengths[0],
            self.lengths[1],
            self.lengths[2],
            self.lengths[3],
        ];
        for (dst, v) in body[..64].chunks_exact_mut(8).zip(values) {
            dst.copy_from_slice(&v.to_le_bytes());
        }
        for (dst, v) in body[64..].chunks_exact_mut(32).zip([
            h.map,
            h.params,
            h.source,
            target,
            self.roots[0],
            self.roots[1],
        ]) {
            dst.copy_from_slice(&v);
        }
        body
    }

    pub(super) fn point(&self, h: &Header, target: Hash) -> Result<(Page, Hash)> {
        let mut page = [0; 4096];
        page[..8].copy_from_slice(b"E4GRBLD6");
        page[8..24].copy_from_slice(&h.operation);
        page[24..32].copy_from_slice(&h.epoch.to_le_bytes());
        page[32..288].copy_from_slice(&self.binding(h, target));
        let digest = checkpoint(&page)?;
        Ok((page, digest))
    }

    pub(super) fn root(&self, h: &Header, target: Hash) -> Result<Hash> {
        // The generation of temporary work has no effect on a completed plan.
        hash(&[b"E4GR/v6/plan\0", &h.operation, &self.binding(h, target)])
    }
}
