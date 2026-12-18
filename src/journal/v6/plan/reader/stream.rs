// SPDX-License-Identifier: GPL-2.0-only
//! File-backed ext4 admission. Only the current packet survives payload
//! authentication. All subsequent journal reads are checked against ROWS.
use super::*;
use crate::{
    ffi::view::stream as channel,
    image,
    inventory::{
        bounded::{Allocated, Observe},
        manifest::BlockDigest,
        proof,
    },
    sample::Projection,
};
use std::fs::File;

// Rows are sorted physically, pairs by old inode. Both adapters borrow their
// input. The journal adapter sorts pointers into the authenticated index.
trait Changes {
    fn len(&self) -> usize;
    fn entry(&self, i: usize) -> (u64, bool);
    fn redo(&self, i: usize, buf: &mut Page) -> Result<()>;
    fn undo(&self, _i: usize, _buf: &mut Page) -> Result<bool> {
        Ok(false)
    }
    fn moves(&self) -> usize;
    fn pair(&self, i: usize) -> (u32, u32);

    fn lower_bound(&self, addr: u64) -> usize {
        let mut lo = 0;
        let mut hi = self.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.entry(mid).0 < addr {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        lo
    }

    fn forward(&self, n: u32) -> u32 {
        let mut lo = 0;
        let mut hi = self.moves();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (a, b) = self.pair(mid);
            match a.cmp(&n) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return b,
            }
        }
        n
    }
}

impl Changes for Projection {
    fn len(&self) -> usize {
        self.writes.len()
    }
    fn entry(&self, i: usize) -> (u64, bool) {
        (self.writes[i].0 as u64, self.writes[i].1)
    }
    fn redo(&self, i: usize, buf: &mut Page) -> Result<()> {
        *buf = *self.writes[i].2;
        Ok(())
    }
    fn moves(&self) -> usize {
        self.pairs.len()
    }
    fn pair(&self, i: usize) -> (u32, u32) {
        self.pairs[i]
    }
}

struct Journal<'a> {
    store: &'a Store<'a>,
    h: &'a Header,
    index: &'a Index,
    rows: Vec<&'a [u8; 96]>,
}

impl Changes for Journal<'_> {
    fn len(&self) -> usize {
        self.rows.len()
    }
    fn entry(&self, i: usize) -> (u64, bool) {
        let r = self.rows[i];
        (word(r, 0), word(r, 16) != u64::MAX)
    }
    fn moves(&self) -> usize {
        self.h.moves as usize
    }
    fn pair(&self, i: usize) -> (u32, u32) {
        self.index.pair(i)
    }
    fn undo(&self, i: usize, buf: &mut Page) -> Result<bool> {
        let row = self.rows[i];
        let rank = word(row, 16);
        if rank == u64::MAX
            || !matches!(
                self.h.phase,
                Phase::Applying | Phase::Verified | Phase::Rollback
            )
        {
            return Ok(false);
        }
        for copy in 0..2 {
            self.store
                .read_sealed(self.h, 4, copy, rank, std::slice::from_mut(buf))?;
            if codec::version(self.h, 6, word(row, 8), word(row, 0), buf)? == row[64..96] {
                return Ok(true);
            }
        }
        Err("invalid UNDO during ext4 walk".into())
    }
    fn redo(&self, i: usize, buf: &mut Page) -> Result<()> {
        let row = self.rows[i];
        let ordinal = word(row, 8);
        // A readable but invalid page permits fallback. As in versions(),
        // propagate I/O errors, never downgrade them to digest mismatches.
        for copy in 0..2 {
            self.store
                .read_sealed(self.h, 3, copy, ordinal, std::slice::from_mut(buf))?;
            if codec::version(self.h, 5, ordinal, word(row, 0), buf)? == row[32..64] {
                return Ok(());
            }
        }
        Err("invalid REDO during ext4 walk".into())
    }
}

fn numbers(bits: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bits.iter().enumerate().flat_map(|(i, &byte)| {
        let mut mask = byte;
        std::iter::from_fn(move || {
            if mask == 0 {
                return None;
            }
            let n = i * 8 + mask.trailing_zeros() as usize + 1;
            mask &= mask - 1;
            Some(n as u32)
        })
    })
}

fn present(bits: &[u8], n: u32) -> bool {
    n.checked_sub(1).is_some_and(|i| {
        bits.get(i as usize / 8)
            .is_some_and(|v| v & (1 << (i % 8)) != 0)
    })
}

fn bijection(
    plan: &impl Changes,
    geo: &image::Header,
    source: &[u8],
    target: &mut [u8],
) -> Result<()> {
    let mut last = 10;
    let movable = |n| n > 10 && !geo.stable && n != geo.orphan && n != geo.lpf;
    for i in 0..plan.moves() {
        let (a, b) = plan.pair(i);
        require(
            a > last && a != b && movable(a) && movable(b) && present(source, a),
            "invalid ext4 inode move",
        )?;
        last = a;
    }
    // Consume the destination once for every allocated source, including
    // retained numbers. This covers cycles, collisions and both capacity tails.
    for n in numbers(source) {
        let to = plan.forward(n);
        require(present(target, to), "ext4 inode set mismatch")?;
        let bit = (to - 1) as usize;
        target[bit / 8] &= !(1 << (bit % 8));
    }
    require(target.iter().all(|&v| v == 0), "ext4 inode set mismatch")
}

struct Volume<'a, P> {
    file: &'a File,
    plan: &'a P,
    blocks: u64,
    skip: Vec<Range<u64>>,
}

impl<P: Changes> Volume<'_, P> {
    fn intersects(&self, span: Range<u64>) -> bool {
        if span.is_empty() {
            return false;
        }
        let i = self.skip.partition_point(|r| r.end <= span.start);
        self.skip.get(i).is_some_and(|r| r.start < span.end)
    }

    fn read(&self, side: usize, addr: u64, buf: &mut Page) -> Result<Option<BlockDigest>> {
        require(
            addr < self.blocks && !self.intersects(addr..addr + 1),
            "ext4 read outside projection",
        )?;
        if side == 0 {
            let i = self.plan.lower_bound(addr);
            if i < self.plan.len() && self.plan.entry(i).0 == addr && self.plan.undo(i, buf)? {
                return Ok(None);
            }
        } else {
            let i = self.plan.lower_bound(addr);
            if i < self.plan.len() && self.plan.entry(i).0 == addr {
                self.plan.redo(i, buf)?;
                // v6 hashes include the address and ordinal. They cannot be
                // reused as the raw block digest in the ext4 manifest.
                return Ok(None);
            }
        }
        self.file
            .read_exact_at(buf, addr * BLOCK)
            .map_err(|e| e.to_string())?;
        Ok(None)
    }

    // The census emits each allocated span once in physical order. Any
    // pending destination before the next span is in a free gap.
    fn visit(&self, side: usize, cursor: &mut usize, span: Allocated) -> Result<()> {
        require(
            !self.intersects(span.blocks.clone()),
            "occupied journal or exclusion",
        )?;
        while *cursor < self.plan.len() {
            let (n, undo) = self.plan.entry(*cursor);
            if n >= span.blocks.end {
                break;
            }
            let used = n >= span.blocks.start;
            require(
                used == (side == 1 || undo),
                "wrong ext4 undo coverage or free target",
            )?;
            require(!used || !span.file_data, "external data overlap")?;
            if used && span.immutable {
                let mut before = [0; 4096];
                let mut after = [0; 4096];
                self.read(0, n, &mut before)?;
                self.read(1, n, &mut after)?;
                require(undo && before == after, "changed xattr or symlink block")?;
            }
            *cursor += 1;
        }
        Ok(())
    }

    fn inspect(&self, h: &Header, fixed: &Fixed, mut budget: usize) -> Result<[Hash; 2]> {
        let params = &fixed.params;
        let source = |n, buf: &mut Page| self.read(0, n, buf);
        let target = |n, buf: &mut Page| self.read(1, n, buf);
        let readers: [&channel::Read<'_>; 2] = [&source, &target];
        let header = |side: usize| {
            let mut page = [0; 4096];
            readers[side](0, &mut page)?;
            let g = image::Header::snapshot(&page, h.blocks * BLOCK)?;
            require(
                g.uuid == h.uuid
                    && g.blocks == h.blocks
                    && u64::from(g.bpg) == params.bpg
                    && u64::from(g.ipg) == h.ipg[side]
                    && g.stable == params.stable,
                "ext4 geometry or identity mismatch",
            )?;
            Ok::<_, String>(g)
        };
        let geo = [header(0)?, header(1)?];
        require(
            geo[0].orphan == geo[1].orphan && geo[0].lpf == geo[1].lpf,
            "changed inode pins",
        )?;
        let mut bits = [Vec::new(), Vec::new()];
        for (dst, g) in bits.iter_mut().zip(&geo) {
            let len = g
                .groups
                .checked_mul(g.ipg)
                .ok_or("inode capacity overflow")?
                .div_ceil(8) as usize;
            require(len <= budget, "inode bitmap budget")?;
            dst.try_reserve_exact(len)
                .map_err(|_| "inode bitmap allocation")?;
            budget = budget
                .checked_sub(dst.capacity())
                .ok_or("inode bitmap budget")?;
            dst.resize(len, 0);
        }
        let mut roots = [ZERO; 2];
        for side in 0..2 {
            let mut cursor = 0;
            roots[side] = channel::root(
                &geo[side],
                budget,
                Observe {
                    inodes: Some(&mut bits[side]),
                    phases: None,
                    allocated: &mut |span| self.visit(side, &mut cursor, span),
                },
                params.verify,
                params.seed,
                readers[side],
            )?;
            self.visit(
                side,
                &mut cursor,
                Allocated {
                    blocks: h.blocks..h.blocks,
                    file_data: false,
                    immutable: false,
                },
            )?;
            require(cursor == self.plan.len(), "incomplete ext4 target coverage")?;
        }
        let [before, mut after] = bits;
        bijection(self.plan, &geo[0], &before, &mut after)?;
        drop(after);
        proof::objects::compare(&geo, readers, numbers(&before), |n| self.plan.forward(n))?;
        Ok(roots)
    }
}

// Before INIT the planner has only addresses and fingerprints. Prove J
// free in the source, and disjoint from every planned destination.
pub(in crate::journal::v6) fn source(
    file: &File,
    h: &Header,
    fixed: &Fixed,
    targets: impl Iterator<Item = u64>,
) -> Result<Hash> {
    physical(file, h, Some(fixed), false, targets)
}

pub(in crate::journal::v6) fn physical(
    file: &File,
    h: &Header,
    fixed: Option<&Fixed>,
    target: bool,
    targets: impl Iterator<Item = u64>,
) -> Result<Hash> {
    let skip = match fixed {
        Some(f) => reserved(h, f),
        None => {
            let mut ranges = h.slots.map(|x| x..x + 2).to_vec();
            ranges.extend(h.fixed.map(|[x, n]| x..x + n));
            ranges.sort_unstable_by_key(|r| r.start);
            ranges
        }
    };
    let empty = Projection::default();
    let view = Volume {
        file,
        plan: &empty,
        blocks: h.blocks,
        skip,
    };
    let geo = image::Header::read(file, h.bytes)?;
    require(
        geo.uuid == h.uuid
            && geo.blocks == h.blocks
            && u64::from(geo.ipg) == h.ipg[target as usize]
            && fixed.is_none_or(|f| {
                u64::from(geo.bpg) == f.params.bpg && geo.stable == f.params.stable
            }),
        "source geometry mismatch",
    )?;
    for n in targets {
        require(
            n < h.blocks && !view.intersects(n..n + 1),
            "destination overlaps reservation",
        )?;
    }
    channel::root(
        &geo,
        proof::index_limit()?,
        Observe {
            inodes: None,
            phases: None,
            allocated: &mut |span| {
                require(
                    !view.intersects(span.blocks),
                    "occupied journal or exclusion",
                )
            },
        },
        fixed.map_or(h.verify, |f| f.params.verify),
        fixed.map_or(h.seed, |f| f.params.seed),
        |n, buf: &mut Page| view.read(0, n, buf),
    )
}

pub(in crate::journal::v6::plan) fn projected(
    file: &File,
    h: &Header,
    fixed: &Fixed,
    plan: &Projection,
) -> Result<[Hash; 2]> {
    let view = Volume {
        file,
        plan,
        blocks: h.blocks,
        skip: reserved(h, fixed),
    };
    let mut last = None;
    for (n, _, _) in &plan.writes {
        let n = *n as u64;
        require(
            n < h.blocks && last.is_none_or(|x| n > x) && !view.intersects(n..n + 1),
            "invalid projected target",
        )?;
        last = Some(n);
    }
    view.inspect(h, fixed, proof::index_limit()?)
}

// Lab instrumentation only. Never run a callback between admission and
// the slot writes, or carry evidence of a successful walk across sessions.
thread_local! {
    pub(in crate::journal::v6::plan) static WALKS: std::cell::Cell<(usize, u128)> =
        const { std::cell::Cell::new((0, 0)) };
}

pub(super) fn roots(store: &Store<'_>, h: &Header, index: &Index) -> Result<[Hash; 2]> {
    let started = std::time::Instant::now();
    let bytes = index.bytes();
    let budget = proof::index_limit()?
        .checked_sub(bytes)
        .ok_or("ext4 index budget")?;
    let len = usize::try_from(h.writes).map_err(|_| "ext4 target count")?;
    let mut rows: Vec<&[u8; 96]> = Vec::new();
    require(len <= budget / size_of::<&[u8; 96]>(), "ext4 row budget")?;
    rows.try_reserve_exact(len)
        .map_err(|_| "ext4 row allocation")?;
    let budget = budget
        .checked_sub(rows.capacity() * size_of::<&[u8; 96]>())
        .ok_or("ext4 row budget")?;
    rows.extend(
        index
            .rows(0..h.streams[2].sealed as usize)
            .map(|r| <&[u8; 96]>::try_from(r).unwrap()),
    );
    require(rows.len() == len, "ext4 row count")?;
    rows.sort_unstable_by_key(|r| word(*r, 0));
    let plan = Journal {
        store,
        h,
        index,
        rows,
    };
    let view = Volume {
        file: &store.image.file,
        plan: &plan,
        blocks: h.blocks,
        skip: reserved(h, store.fixed),
    };
    let result = view.inspect(h, store.fixed, budget);
    let (n, ns) = WALKS.get();
    WALKS.set((n + 1, ns + started.elapsed().as_nanos()));
    result
}

#[test]
fn physical_walk_checks_immutable_pages_and_trailing_free_gap() -> Result<()> {
    let file = Image::blank(12 * BLOCK)?;
    let plan = Projection {
        writes: vec![
            (2, true, Box::new([0; 4096])),
            (6, false, Box::new([0; 4096])),
        ],
        pairs: Vec::new(),
    };
    // The last reserved interval crosses the end of the filesystem.
    let view = Volume {
        file: &file,
        blocks: 8,
        plan: &plan,
        skip: vec![3..4, 7..10],
    };
    let span = |blocks, file_data, immutable| Allocated {
        blocks,
        file_data,
        immutable,
    };
    let mut cursor = 0;
    view.visit(0, &mut cursor, span(2..3, false, true))?;
    assert_eq!(cursor, 1);
    let mut target = cursor;
    view.visit(0, &mut cursor, span(8..8, false, false))?;
    assert_eq!(cursor, 2);
    assert!(
        view.visit(1, &mut target, span(8..8, false, false))
            .is_err()
    );
    assert!(view.visit(0, &mut 0, span(2..3, true, false)).is_err());
    assert!(view.visit(0, &mut 0, span(2..4, false, false)).is_err());
    file.write_all_at(&[1], 2 * BLOCK).unwrap();
    assert_eq!(
        view.visit(0, &mut 0, span(2..3, false, true)).unwrap_err(),
        "changed xattr or symlink block"
    );
    Ok(())
}
