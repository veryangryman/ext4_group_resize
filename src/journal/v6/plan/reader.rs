// SPDX-License-Identifier: GPL-2.0-only
//! Strict PLANNING admission and independent read-only PREPARED validation.
pub(in crate::journal::v6) mod execute;
mod index;
#[cfg(e4gr_v6)]
pub(in crate::journal::v6) use index::{MAX_INDEX_BYTES, check_budget, index_bytes};
pub(in crate::journal::v6) mod stream;

use super::*;
use index::{Index, word};
use std::os::unix::fs::FileExt;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Health {
    pub missing_slot: Option<usize>,
    pub fixed: [u8; 2],
    pub index: [u8; 2],
    // Mismatches per [REDO, UNDO][D0, D1]. Actual read errors propagate.
    pub damaged: [[u64; 2]; 2],
}

pub(super) struct Prepared {
    image: Image,
    fixed: Fixed,
    header: Header,
    index: Index,
    pub health: Health,
}

pub(super) struct Data {
    pub targets: Vec<u64>,
    pub redo: Vec<Page>,
    pub undo_targets: Vec<u64>,
    pub undo: Vec<Page>,
    pub damaged: [[u64; 2]; 2],
}

impl Data {
    fn read(store: &Store<'_>, h: &Header, index: &Index, packet: u64) -> Result<Self> {
        let (first, n, range) = Index::packet(h, packet)?;
        let rows: Vec<_> = index.rows(range).collect();
        let targets: Vec<_> = rows.iter().map(|row| word(row, 0)).collect();
        let protected: Vec<_> = rows
            .iter()
            .copied()
            .filter(|r| word(r, 16) != u64::MAX)
            .collect();
        let mut data = Self {
            targets,
            redo: vec![[0; 4096]; n as usize],
            undo_targets: protected.iter().map(|r| word(r, 0)).collect(),
            undo: vec![[0; 4096]; protected.len()],
            damaged: [[0; 2]; 2],
        };
        data.damaged[0] = versions(store, h, 3, first, &rows, &mut data.redo)?;
        if let Some(row) = protected.first() {
            data.damaged[1] = versions(store, h, 4, word(row, 16), &protected, &mut data.undo)?;
        }
        for (&block, after) in data.targets.iter().zip(&data.redo) {
            require(
                !store.image.masks_grid(block, after),
                "REDO conflicts with discovery grid",
            )?;
        }
        // During recovery compare only the packets outside the torn windows.
        match execute::expected(h, packet) {
            execute::Expected::Source => compare(
                &store.image.file,
                &data.undo_targets,
                &data.undo,
                "protected source differs from UNDO",
            )?,
            execute::Expected::Target => compare(
                &store.image.file,
                &data.targets,
                &data.redo,
                "applied target differs from REDO",
            )?,
            execute::Expected::Open => {}
        }
        Ok(data)
    }
}

fn compare(file: &std::fs::File, targets: &[u64], pages: &[Page], why: &str) -> Result<()> {
    require(targets.len() == pages.len(), "packet lengths")?;
    let mut source = vec![[0; 4096]; 64.min(pages.len())];
    let mut i = 0;
    while i < pages.len() {
        let block = targets[i];
        let mut n = 1;
        while n < source.len() && targets.get(i + n) == Some(&(block + n as u64)) {
            n += 1;
        }
        file.read_exact_at(source[..n].as_flattened_mut(), block * BLOCK)
            .map_err(|e| e.to_string())?;
        require(source[..n] == pages[i..i + n], why)?;
        i += n;
    }
    Ok(())
}

fn versions(
    store: &Store<'_>,
    h: &Header,
    stream: usize,
    start: u64,
    rows: &[&[u8]],
    out: &mut [Page],
) -> Result<[u64; 2]> {
    let mut damaged = [0; 2];
    let mut other = vec![[0; 4096]; 64.min(out.len())];
    let at = if stream == 3 { 32 } else { 64 };
    for (chunk, pages) in out.chunks_mut(64).enumerate() {
        let pos = start + (chunk * 64) as u64;
        let second = &mut other[..pages.len()];
        store.read_sealed(h, stream, 0, pos, pages)?;
        store.read_sealed(h, stream, 1, pos, second)?;
        for (i, (a, b)) in pages.iter_mut().zip(second).enumerate() {
            let row = rows[chunk * 64 + i];
            let matches = |p: &Page| -> Result<bool> {
                Ok(
                    codec::version(h, stream as u32 + 2, word(row, 8), word(row, 0), p)?
                        == row[at..at + 32],
                )
            };
            let ok = matches(a)?;
            if a == b {
                require(ok, "both copies have the same corrupt payload")?;
            } else {
                match (ok, matches(b)?) {
                    (true, false) => damaged[1] += 1,
                    (false, true) => {
                        damaged[0] += 1;
                        *a = *b;
                    }
                    _ => return Err("no unique valid payload".into()),
                }
            }
        }
    }
    Ok(damaged)
}

// During PLANNING, authenticate the index against X before following any
// addresses. After the walk, bind those same on-disk chains to the real
// manifest and check against the writer's independently accumulated plan.
pub(in crate::journal::v6) fn projected_header(
    image: &Image,
    h: &Header,
    fixed: &Fixed,
    projection: Target,
    writer: &Prefix,
) -> Result<Header> {
    let store = Store { image, fixed };
    let index = Index::sealed(&store, h, projection)?;
    require(index.masks == [3, 3], "incomplete planning index")?;
    let damaged = packets(&store, h, &index, None)?;
    require(damaged == [[0; 2]; 2], "incomplete plan redundancy")?;
    let [source, target] = stream::roots(&store, h, &index)?;
    require(
        source == h.source && target != ZERO,
        "planning manifest mismatch",
    )?;
    let mut next = h.successor(Phase::Prepared)?;
    next.target = target;
    next.plan = writer.root(h, target)?;
    require(
        index.prefix.root(&next, target)? == next.plan,
        "sealed plan root mismatch",
    )?;
    Ok(next)
}

fn packets(
    store: &Store<'_>,
    h: &Header,
    index: &Index,
    mut overlay: Option<&mut ext4::Overlay>,
) -> Result<[[u64; 2]; 2]> {
    let mut damaged = [[0u64; 2]; 2];
    for i in 0..h.packets {
        let data = Data::read(store, h, index, i)?;
        for (total, bad) in damaged
            .iter_mut()
            .flatten()
            .zip(data.damaged.into_iter().flatten())
        {
            *total += bad;
        }
        if let Some(ref mut patches) = overlay {
            patches.push(data);
        }
    }
    Ok(damaged)
}

fn scan(store: &Store<'_>, h: &Header) -> Result<(Index, [[u64; 2]; 2])> {
    let mut overlay = match store.image.audit {
        Audit::Synthetic | Audit::Ext4 => None,
        Audit::Snapshot => Some(ext4::Overlay::new(h)?),
    };
    let index = Index::active(store, h)?;
    let damaged = packets(store, h, &index, overlay.as_mut())?;
    if let Some(patches) = overlay {
        patches.verify(store, h, index.pairs())?;
    } else if store.image.audit == Audit::Ext4 {
        require(
            stream::roots(store, h, &index)? == [h.source, h.target],
            "ext4 manifest mismatch",
        )?;
    }
    Ok((index, damaged))
}

// Fixed objects have already been checked by the caller. Require full
// redundancy for the initial publication. On later opens report degradation.
pub(in crate::journal::v6) fn verify(
    image: &Image,
    h: &Header,
    fixed: &Fixed,
    strict: bool,
) -> Result<()> {
    let (index, damaged) = scan(&Store { image, fixed }, h)?;
    require(
        !strict || (index.masks == [3, 3] && damaged == [[0; 2]; 2]),
        "incomplete plan redundancy",
    )
}

// Keep authenticated index bytes in memory and reauthenticate each packet
// on the second pass. A successful scan does not certify a future read.
pub(in crate::journal::v6) fn mirror_pages(
    store: &Store<'_>,
    h: &Header,
    mut emit: impl FnMut(usize, u64, &[Page]) -> Result<()>,
) -> Result<()> {
    require(
        store.image.external.is_some() && store.image.audit == Audit::Ext4,
        "expected mirror view",
    )?;
    let (index, damaged) = scan(store, h)?;
    require(
        index.masks == [3, 3] && damaged == [[0; 2]; 2],
        "invalid mirror",
    )?;
    for (i, pages) in index.pages.iter().enumerate() {
        for (chunk, part) in pages.chunks(64).enumerate() {
            emit(i + 1, chunk as u64 * 64, part)?;
        }
    }
    let mut positions = [0, 0];
    for i in 0..h.packets {
        let data = Data::read(store, h, &index, i)?;
        require(
            data.damaged == [[0; 2]; 2],
            "mirror changed during packet read",
        )?;
        for (j, pages) in [&data.redo, &data.undo].into_iter().enumerate() {
            emit(3 + j, positions[j], pages)?;
            positions[j] += pages.len() as u64;
        }
    }
    require(positions == [h.writes, h.undo], "mirror repair lengths")
}

impl Prepared {
    pub(super) fn open(input: &std::fs::File, audit: Audit) -> Result<Self> {
        let (image, selected, loaded) = Image::recover_snapshot(input, audit)?;
        let h = selected.header;
        require(h.phase == Phase::Prepared, "expected PREPARED")?;
        let loaded = loaded.ok_or("missing fixed objects")?;
        let fixed = loaded.fixed;
        let (index, damaged) = scan(
            &Store {
                image: &image,
                fixed: &fixed,
            },
            &h,
        )?;
        let after = image.select()?;
        require(
            after.header == h && after.missing == selected.missing,
            "journal changed during verification",
        )?;
        let health = Health {
            missing_slot: selected.missing,
            fixed: loaded.copies,
            index: index.masks,
            damaged,
        };
        Ok(Self {
            image,
            fixed,
            header: h,
            index,
            health,
        })
    }

    pub fn pairs(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.index.pairs()
    }

    pub fn packet(&self, i: u64) -> Result<Data> {
        self.image.confirm(&self.header)?;
        Data::read(
            &Store {
                image: &self.image,
                fixed: &self.fixed,
            },
            &self.header,
            &self.index,
            i,
        )
    }
}
