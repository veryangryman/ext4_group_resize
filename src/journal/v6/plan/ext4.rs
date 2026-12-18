// SPDX-License-Identifier: GPL-2.0-only
//! Semantic admission for small, anonymous ext4 snapshots. The planner and
//! the reopened journal both feed the same verifier, independently.
#[cfg(test)]
mod lab;

use super::*;
use crate::{
    ffi::view::View,
    image,
    inventory::{Checked, proof::Proof},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::unix::fs::FileExt,
};

const MAX_BLOCKS: u64 = 65536;

thread_local! {
    static SNAPSHOT_NS: std::cell::Cell<u128> = const { std::cell::Cell::new(0) };
}

fn snapshot(file: &File, blocks: u64, skip: Vec<Range<u64>>) -> Result<Vec<Page>> {
    require((1..=MAX_BLOCKS).contains(&blocks), "ext4 lab image size")?;
    let mut disk = vec![[0; 4096]; blocks as usize];
    // A validated MAP is sorted by reserved(). No dependency on X or
    // the unused suffixes of the streams, even for a full data manifest.
    let mut first = 0;
    for r in skip.into_iter().chain(std::iter::once(blocks..blocks)) {
        let end = r.start.min(blocks);
        if first < end {
            file.read_exact_at(
                disk[first as usize..end as usize].as_flattened_mut(),
                first * BLOCK,
            )
            .map_err(|e| e.to_string())?;
        }
        first = r.end;
    }
    Ok(disk)
}

struct Allocation {
    used: Vec<bool>,
    ids: BTreeSet<u32>,
    pins: [u32; 2],
}

impl Allocation {
    fn read(g: &image::Header, checked: &Checked) -> Result<Self> {
        // Inventory already reconciled physical owners with the bitmaps,
        // including implicit metadata in BLOCK_UNINIT groups.
        let mut used = vec![false; g.blocks as usize];
        for range in checked.ranges() {
            let (start, end, _) = range?;
            used[start as usize..end as usize].fill(true);
        }
        let mut ids: BTreeSet<_> = (1..=10).collect();
        ids.extend(checked.visible_inodes()?);
        if g.orphan != 0 {
            ids.insert(g.orphan);
        }
        require(
            ids.len() as u64 + u64::from(g.free_inodes) == u64::from(g.groups) * u64::from(g.ipg)
                && used.iter().filter(|&&b| !b).count() as u64 == g.free_blocks,
            "incomplete allocation inventory",
        )?;
        Ok(Self {
            used,
            ids,
            pins: [g.lpf, g.orphan],
        })
    }
}

struct Views<'a> {
    disk: &'a [Page],
    writes: Vec<(usize, &'a Page)>,
    undo: BTreeSet<usize>,
    pairs: BTreeMap<u32, u32>,
}

struct Evidence {
    roots: [Hash; 2],
    occupied: Vec<bool>,
}

impl Evidence {
    fn check_space(&self, h: &Header, fixed: &Fixed) -> Result<()> {
        for r in reserved(h, fixed) {
            let end = r.end.min(h.blocks);
            if r.start < end {
                require(
                    !self.occupied[r.start as usize..end as usize].contains(&true),
                    "occupied journal or exclusion",
                )?;
            }
        }
        Ok(())
    }
}

impl Views<'_> {
    fn inspect(&self, h: &Header, params: &fixed::Params) -> Result<Evidence> {
        let read = |side: usize| {
            let patches = if side == 0 {
                Vec::new()
            } else {
                self.writes.clone()
            };
            let view = View::new(self.disk, patches)?;
            Proof::read_inspected(
                view,
                params.verify,
                params.seed,
                self.writes.iter().map(|r| r.0),
                |g, checked| {
                    require(
                        g.uuid == h.uuid
                            && g.blocks == h.blocks
                            && u64::from(g.bpg) == params.bpg
                            && u64::from(g.ipg) == h.ipg[side]
                            && g.stable == params.stable,
                        "ext4 geometry or identity mismatch",
                    )?;
                    let map = Allocation::read(g, checked)?;
                    require(
                        self.writes.iter().all(|(x, _)| {
                            map.used.get(*x) == Some(&(side == 1 || self.undo.contains(x)))
                        }),
                        "wrong ext4 undo coverage or free target",
                    )?;
                    Ok(map)
                },
            )
        };
        let (first, source, mut before) = read(0)?;
        let (last, target, mut after) = read(1)?;
        require(before.pins == after.pins, "changed inode pins")?;
        require(
            self.pairs.iter().all(|(&a, &b)| {
                a > 10
                    && b > 10
                    && a != b
                    && !params.stable
                    && before.ids.contains(&a)
                    && !before.pins.contains(&a)
                    && !before.pins.contains(&b)
            }),
            "invalid ext4 inode move",
        )?;
        let forward = |n| self.pairs.get(&n).copied().unwrap_or(n);
        require(
            before.ids.iter().all(|&n| after.ids.remove(&forward(n))) && after.ids.is_empty(),
            "ext4 inode set mismatch",
        )?;
        require(
            source.matches(&target, before.ids.into_iter(), forward)?,
            "ext4 object or reference mismatch",
        )?;
        for (a, b) in before.used.iter_mut().zip(after.used) {
            *a |= b;
        }
        Ok(Evidence {
            roots: [first, last],
            occupied: before.used,
        })
    }
}

// Retain the already authenticated packets only for the bounded snapshot
// verifier. No extra reads of the index or either payload stream.
pub(super) struct Overlay(Vec<reader::Data>);

impl Overlay {
    pub(super) fn new(h: &Header) -> Result<Self> {
        require(
            h.blocks <= MAX_BLOCKS && h.moves <= MAX_BLOCKS * 16,
            "ext4 lab budget",
        )?;
        Ok(Self(Vec::new()))
    }

    pub(super) fn push(&mut self, data: reader::Data) {
        self.0.push(data);
    }

    pub(super) fn verify(
        &self,
        store: &Store<'_>,
        h: &Header,
        pairs: impl Iterator<Item = (u32, u32)>,
    ) -> Result<()> {
        let start = std::time::Instant::now();
        let disk = snapshot(&store.image.file, h.blocks, reserved(h, store.fixed))?;
        SNAPSHOT_NS.set(SNAPSHOT_NS.get() + start.elapsed().as_nanos());
        let mut views = Views {
            disk: &disk,
            writes: Vec::new(),
            undo: BTreeSet::new(),
            pairs: pairs.collect(),
        };
        for packet in &self.0 {
            views
                .writes
                .extend(packet.targets.iter().map(|&n| n as usize).zip(&packet.redo));
            for (&n, page) in packet.undo_targets.iter().zip(&packet.undo) {
                // At PREPARED the original is still fully present. Substituting
                // UNDO here would hide an unexpected change to the base image.
                require(disk[n as usize] == *page, "snapshot differs from UNDO")?;
                views.undo.insert(n as usize);
            }
        }
        let evidence = views.inspect(h, &store.fixed.params)?;
        evidence.check_space(h, store.fixed)?;
        require(
            evidence.roots == [h.source, h.target],
            "ext4 manifest mismatch",
        )
    }
}
