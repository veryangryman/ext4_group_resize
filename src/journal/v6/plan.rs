// SPDX-License-Identifier: GPL-2.0-only
//! Direct preparation on a private lab image, with synthetic or ext4 input.
mod codec;
mod ext4;
mod feed;
#[cfg(e4gr_v6)]
pub(super) use pump::Outline;
pub(crate) mod indexes;
pub(super) mod io;
mod pump;
pub(super) mod reader;
mod sort;
#[cfg(test)]
mod tests;

use super::{fixed::Fixed, slots::Image, *};
use io::Store;
use std::{collections::HashSet, ops::Range};

struct Change {
    block: u64,
    protected: bool,
    page: Box<Page>,
}

fn reserved(h: &Header, fixed: &Fixed) -> Vec<Range<u64>> {
    let mut ranges: Vec<_> = fixed
        .runs
        .iter()
        .map(|r| r.physical..r.physical + r.len)
        .collect();
    ranges.extend(h.fixed.map(|[x, n]| x..x + n));
    ranges.extend(h.slots.map(|x| x..x + 2));
    ranges.extend(fixed.params.excluded.iter().cloned());
    ranges.sort_unstable_by_key(|r| r.start);
    ranges
}

#[derive(Default)]
struct Packet {
    // PAIRS, ROWS, REDO, UNDO. The buffer is shared by both destinations.
    pages: [Vec<Page>; 4],
    moves: usize,
}

#[derive(Default)]
pub(super) struct Prefix {
    lengths: [u64; 4],
    roots: [Hash; 2],
    moves: u64,
    packets: u64,
    built: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    Grant,
    Copy(usize),
    Synced,
    Checked,
    Sealed,
    Audit,
}

#[derive(Clone, Copy)]
pub(super) enum Target {
    Manifest(Hash),
    Indexed {
        projection: Hash,
        bookmark: [u8; 56],
    },
    // The sorted stream must remain recoverable until PREPARED.
    Sorted {
        target: Hash,
        input: Hash,
        run: Hash,
    },
    // X binds the ordered planner output until the sealed overlay is readable.
    Projection(Hash),
}

impl Target {
    fn commitment(self) -> Hash {
        match self {
            Self::Manifest(hash) | Self::Projection(hash) => hash,
            Self::Sorted { target, .. } => target,
            Self::Indexed { projection, .. } => projection,
        }
    }

    fn point(self, prefix: &Prefix, h: &Header) -> Result<(Page, Hash)> {
        let (mut page, digest) = prefix.point(h, self.commitment())?;
        if let Self::Indexed { bookmark, .. } = self {
            page[288..344].copy_from_slice(&bookmark);
            return Ok((page, codec::checkpoint(&page)?));
        }
        if let Self::Sorted { input, run, .. } = self {
            page[288..296].copy_from_slice(b"E4GRSRT6");
            page[296..328].copy_from_slice(&input);
            page[328..360].copy_from_slice(&run);
            return Ok((page, codec::checkpoint(&page)?));
        }
        Ok((page, digest))
    }
}

struct Writer<'a, F> {
    store: Store<'a>,
    h: Header,
    target: Target,
    prefix: Prefix,
    event: F,
}

impl<F: FnMut(Step, &Header) -> Result<()>> Writer<'_, F> {
    fn check_point(&self, page: &Page, digest: Hash) -> Result<()> {
        let p = &self.prefix;
        let h = &self.h;
        require(
            h.checkpoint == digest
                && p.moves == h.moves
                && p.packets == h.packets
                && p.built == h.built
                && h.streams[1..].iter().map(|s| s.sealed).eq(p.lengths),
            "projection does not reproduce sealed prefix",
        )?;
        self.store.checkpoint(h, p.built % 2, page, false)
    }

    fn packet(&mut self, packet: Packet) -> Result<()> {
        let p = &mut self.prefix;
        let start = p.lengths;
        p.advance(&self.h, &packet)?;
        let (point, digest) = self.target.point(p, &self.h)?;
        let slot = p.built % 2;
        if p.built <= self.h.built {
            // Regenerate in order on restart. No rewrite, even on mismatch.
            for copy in 0..2 {
                self.store.copy(&self.h, copy, start, &packet, false)?;
            }
            if p.built == self.h.built {
                self.check_point(&point, digest)?;
            }
            return Ok(());
        }
        let image = self.store.image;
        let mut grant = self.h.successor(Phase::Planning)?;
        for (i, &end) in p.lengths.iter().enumerate() {
            let s = &mut grant.streams[i + 1];
            let quantum = if i < 2 { 4096 } else { CHUNK };
            if end > s.high {
                s.high = (end.div_ceil(quantum) * quantum).min(s.cap);
            }
        }
        let grow = grant.streams != self.h.streams;
        let base = if grow { &grant } else { &self.h };
        // Check the proposed seal before granting or touching any body page.
        let mut next = base.successor(Phase::Planning)?;
        next.checkpoint = digest;
        next.built = p.built;
        next.packets = p.packets;
        next.moves = p.moves;
        next.writes = p.lengths[2];
        next.undo = p.lengths[3];
        for (stream, n) in next.streams[1..].iter_mut().zip(p.lengths) {
            stream.sealed = n;
        }
        next.follows(base)?;
        // During this exclusive session the map, passport and translations
        // are immutable. Only grants and seals take the cached path.
        if grow {
            image.publish_slots(&grant)?;
            self.h = grant;
            (self.event)(Step::Grant, &self.h)?;
        }
        image.confirm(&self.h)?;
        for copy in 0..2 {
            self.store.copy(&self.h, copy, start, &packet, true)?;
            (self.event)(Step::Copy(copy), &self.h)?;
        }
        self.store.checkpoint(&self.h, slot, &point, true)?;
        image.file.sync_data().map_err(|e| e.to_string())?;
        (self.event)(Step::Synced, &self.h)?;
        for copy in 0..2 {
            self.store.copy(&self.h, copy, start, &packet, false)?;
        }
        self.store.checkpoint(&self.h, slot, &point, false)?;
        (self.event)(Step::Checked, &self.h)?;
        image.publish_slots(&next)?;
        self.h = next;
        (self.event)(Step::Sealed, &self.h)
    }

    fn pairs(&mut self, input: impl Iterator<Item = Result<(u32, u32)>>) -> Result<()> {
        let params = &self.store.fixed.params;
        let groups = self.h.blocks.div_ceil(params.bpg);
        let [old_max, new_max] = self.h.ipg.map(|p| groups * p);
        let mut previous = 10;
        let mut destinations = HashSet::new();
        let mut packet = Packet::default();
        for row in input {
            let (a, b) = row?;
            require(
                !params.stable
                    && a > previous
                    && u64::from(a) <= old_max
                    && b > 10
                    && u64::from(b) <= new_max
                    && a != b
                    && destinations.insert(b),
                "invalid inode move",
            )?;
            previous = a;
            packet.pair(&self.h, &self.prefix, a, b);
            if packet.moves == 4096 * 504 {
                self.packet(std::mem::take(&mut packet))?;
            }
        }
        if packet.moves != 0 {
            self.packet(packet)?;
        }
        Ok(())
    }

    fn changes(&mut self, input: impl Iterator<Item = Result<Change>>) -> Result<()> {
        let reserved = reserved(&self.h, self.store.fixed);
        let mut seen = HashSet::new();
        let mut pending = Vec::with_capacity(self.h.batch as usize);
        // Until block zero appears, hold one ordinary change back. If zero
        // never appears, the held change becomes the one-page final packet.
        let mut last: Option<Change> = None;
        for item in input {
            let change = item?;
            let x = change.block;
            let i = reserved.partition_point(|r| r.end <= x);
            require(
                x < self.h.blocks
                    && reserved.get(i).is_none_or(|r| x < r.start)
                    && (x != 0 || change.protected)
                    && seen.insert(x),
                "invalid or repeated target",
            )?;
            require(
                !self.store.image.masks_grid(x, &change.page),
                "target would mask journal discovery",
            )?;
            let ready = if last.as_ref().is_some_and(|c| c.block == 0) {
                Some(change)
            } else {
                last.replace(change)
            };
            if let Some(ready) = ready {
                pending.push(ready);
            }
            if pending.len() == self.h.batch as usize {
                self.flush(&mut pending)?;
            }
        }
        if !pending.is_empty() {
            self.flush(&mut pending)?;
        }
        if let Some(last) = last {
            pending.push(last);
            self.flush(&mut pending)?;
        }
        Ok(())
    }

    fn flush(&mut self, changes: &mut Vec<Change>) -> Result<()> {
        let packet = Packet::changes(self.store.image, &self.h, &self.prefix, changes)?;
        self.packet(packet)
    }

    fn finish(mut self) -> Result<Header> {
        let image = self.store.image;
        require(
            self.h.built == self.prefix.built,
            "projection ended before checkpoint",
        )?;
        if self.h.writes == 0 {
            require(
                self.h.moves == 0 && self.store.fixed.params.full,
                "invalid empty plan",
            )?;
            let cancel = self.h.successor(Phase::Cancelled)?;
            image.publish(&cancel)?;
            return Ok(cancel);
        }
        (self.event)(Step::Audit, &self.h)?;
        let (page, digest) = self.target.point(&self.prefix, &self.h)?;
        self.check_point(&page, digest)?;
        let target = match self.target {
            Target::Manifest(root) | Target::Sorted { target: root, .. } => root,
            Target::Projection(_) | Target::Indexed { .. } => {
                return image.publish_projection(&self.h, self.target, &self.prefix);
            }
        };
        let mut prepared = self.h.successor(Phase::Prepared)?;
        prepared.target = target;
        prepared.plan = self.prefix.root(&self.h, prepared.target)?;
        image.publish(&prepared)?;
        Ok(prepared)
    }
}

// The caller must regenerate the same ordered projection on resume.
// No state accumulated in a failed invocation is reused.
fn prepare(
    image: &Image,
    expected: &Header,
    target: Hash,
    pairs: impl Iterator<Item = Result<(u32, u32)>>,
    changes: impl Iterator<Item = Result<Change>>,
    event: impl FnMut(Step, &Header) -> Result<()>,
) -> Result<Header> {
    build(
        image,
        expected,
        Target::Manifest(target),
        pairs,
        changes,
        event,
    )
}

fn build(
    image: &Image,
    expected: &Header,
    target: Target,
    pairs: impl Iterator<Item = Result<(u32, u32)>>,
    changes: impl Iterator<Item = Result<Change>>,
    event: impl FnMut(Step, &Header) -> Result<()>,
) -> Result<Header> {
    let (session, selected, objects) = image.recover_fixed()?;
    let h = selected.header;
    require(
        h == *expected
            && h.phase == Phase::Planning
            && selected.missing.is_none()
            && target.commitment() != ZERO
            && (matches!(target, Target::Manifest(_)) || image.audit == Audit::Ext4)
            && (h.built != 0 || h.checkpoint == ZERO || matches!(target, Target::Indexed { .. })),
        "unexpected preparation state",
    )?;
    let loaded = objects.ok_or("missing planning dependencies")?;
    require(loaded.copies == [3, 3], "need both fixed copies to build")?;
    let store = Store {
        image: &session,
        fixed: &loaded.fixed,
    };
    indexes::verify_handoff(&store, &h, target)?;
    let mut writer = Writer {
        store,
        h,
        target,
        prefix: Prefix::default(),
        event,
    };
    writer.pairs(pairs)?;
    writer.changes(changes)?;
    writer.finish()
}
