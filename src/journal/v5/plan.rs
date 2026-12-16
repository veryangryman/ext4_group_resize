// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::{ffi::view::View, inventory::proof::Proof};

pub(super) struct Change {
    pub addr: usize,
    pub batch: usize,
    pub new: Box<Block>,
    pub old: Option<Box<Block>>,
}
pub(super) struct Plan {
    pub changes: Vec<Change>,
    pub pairs: Vec<(u32, u32)>,
}
pub(super) fn prefix(index: &mut [u8], h: &Header, [n, u, pairs]: [usize; 3], batches: usize) {
    let (i, d) = super::super::plan_size(n as u64, u as u64, pairs as u64);
    index[..8].copy_from_slice(b"E4GRPLN1");
    index[8..24].copy_from_slice(&h.op);
    for (off, v) in [
        (24, n),
        (32, u),
        (40, batches),
        (48, pairs),
        (56, i as usize),
        (64, d as usize),
    ] {
        put(index, off, v);
    }
    for (off, hash) in [
        (72, h.params),
        (104, h.manifests[0]),
        (136, h.manifests[1]),
        (168, h.map_hash),
    ] {
        index[off..off + 32].copy_from_slice(&hash);
    }
}
impl Plan {
    pub fn batches(&self) -> usize {
        self.changes.last().map_or(0, |r| r.batch + 1)
    }

    pub fn encode(&self, h: &Header) -> (Vec<u8>, Vec<u8>) {
        let n = self.changes.len();
        let u = self.changes.iter().filter(|r| r.old.is_some()).count();
        let pairs = self.pairs.len();
        let (i, _) = super::super::plan_size(n as u64, u as u64, pairs as u64);
        let mut index = vec![0; i as usize * BS];
        prefix(&mut index[..BS], h, [n, u, pairs], self.batches());
        let mut data = Vec::with_capacity((n + u) * BS);
        for (j, r) in self.changes.iter().enumerate() {
            let at = BS * (1 + j / 46) + 88 * (j % 46);
            let row = &mut index[at..at + 88];
            put(row, 0, r.addr);
            put(row, 8, r.batch);
            row[24..56].copy_from_slice(&sha256(r.new.as_ref()));
            data.extend_from_slice(r.new.as_ref());
            if let Some(old) = &r.old {
                put32(row, 16, 1);
                row[56..].copy_from_slice(&sha256(old.as_ref()));
            }
        }
        for old in self.changes.iter().filter_map(|r| r.old.as_ref()) {
            data.extend_from_slice(old.as_ref());
        }
        for (j, &(a, b)) in self.pairs.iter().enumerate() {
            let at = BS * (1 + n.div_ceil(46)) + 8 * j;
            put32(&mut index, at, a);
            put32(&mut index, at + 4, b);
        }
        (index, data)
    }

    // Both views are independently inventoried from their actual bytes.
    pub fn roots(&self, disk: &[Block], h: &Header, map: &Map) -> Result<[Hash; 2]> {
        roots(
            disk,
            h,
            map,
            self.changes
                .iter()
                .map(|r| (r.addr, r.new.as_ref(), r.old.as_deref())),
            Pairs::new(self.pairs.len(), |i| self.pairs[i]),
        )
    }
}

// A plan is already sorted by original inode. Read that order in place,
// including across fragmented pair pages. Absent numbers are retained.
pub(super) struct Pairs<F> {
    len: usize,
    get: F,
}
impl<F: Fn(usize) -> (u32, u32)> Pairs<F> {
    pub fn new(len: usize, get: F) -> Self {
        Self { len, get }
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        (0..self.len).map(&self.get)
    }
    pub(super) fn forward(&self, n: u32) -> u32 {
        let (mut lo, mut hi) = (0, self.len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (a, b) = (self.get)(mid);
            match a.cmp(&n) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return b,
            }
        }
        n
    }
    fn validate(&self, capacity: usize) -> Result<()> {
        let mut seen = Bits::new(capacity + 1);
        let mut prev = 10;
        for (a, b) in self.iter() {
            require(
                a > prev && b >= 11 && a != b && !seen.contains(b as usize),
                "invalid inode pair",
            )?;
            require(b as usize <= capacity, "inode set mismatch")?;
            seen.insert(b as usize);
            prev = a;
        }
        Ok(())
    }
}

// The fixture's manifest verifier can borrow payloads straight from the
// journal. It still builds its own filesystem views and inode sets.
pub(super) fn roots<'a>(
    disk: &'a [Block],
    h: &Header,
    map: &Map,
    changes: impl Iterator<Item = (usize, &'a Block, Option<&'a Block>)> + Clone,
    pairs: Pairs<impl Fn(usize) -> (u32, u32)>,
) -> Result<[Hash; 2]> {
    views(
        disk,
        h,
        map,
        changes.clone().map(|(addr, _, old)| (addr, old.is_some())),
        pairs,
        |side, view| {
            for (addr, new, old) in changes.clone() {
                if side == 1 {
                    view.push((addr, new))
                } else if let Some(old) = old {
                    view.push((addr, old))
                }
            }
            Ok(())
        },
    )
}

// Only explicit pins above the ten reserved numbers are immutable.
// In particular, inode 11 is ordinary unless the superblock pins it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Pins {
    pub lpf: u32,
    pub orphan: u32,
    pub stable: bool,
}

impl Pins {
    pub fn check(self, other: Self, h: &Header, pairs: usize) -> Result<()> {
        require(self == other, "changed inode pins")?;
        if self.stable {
            require(
                h.recipe.as_ref().is_none_or(|r| !r.full),
                "stable_inodes forbids full reorganization",
            )?;
            require(pairs == 0, "pinned inode pair")?;
        }
        Ok(())
    }

    pub fn movable(self, n: u32) -> bool {
        !self.stable && n >= 11 && n != self.lpf && n != self.orphan
    }
}

pub(super) fn views<'a>(
    disk: &'a [Block],
    h: &Header,
    map: &Map,
    changes: impl Iterator<Item = (usize, bool)> + Clone,
    pairs: Pairs<impl Fn(usize) -> (u32, u32)>,
    mut overlay: impl FnMut(usize, &mut Vec<(usize, &'a Block)>) -> Result<()>,
) -> Result<[Hash; 2]> {
    let mut source_bpg = None;
    let mut source_pins = None;
    let mut read = |side| {
        let mut patches = Vec::new();
        overlay(side, &mut patches)?;
        let view = View::new(disk, patches)?;
        let sb = &view.block(0)?[1024..2048];
        let bpg = word(sb, 32);
        require(
            *source_bpg.get_or_insert(bpg) == bpg,
            "changed blocks per group",
        )?;
        let pins = Pins {
            lpf: word(sb, 0x268),
            orphan: word(sb, 0x280),
            stable: word(sb, 92) & 0x800 != 0,
        };
        pins.check(*source_pins.get_or_insert(pins), h, pairs.len)?;
        let ids = check_maps(&view, h, map, side, Some(changes.clone()))?;
        if side == 1 {
            pairs.validate(word(sb, 0) as usize)?;
            require(
                pairs
                    .iter()
                    .all(|(a, b)| pins.movable(a) && pins.movable(b)),
                "pinned inode pair",
            )?;
        }
        let protected = std::iter::once(h.control).chain(changes.clone().map(|(addr, _)| addr));
        let (root, proof) = Proof::read(view, h.verify, h.op, protected)?;
        Ok::<_, String>((root, ids, proof))
    };
    let (first, source_ids, source) = read(0)?;
    let (last, mut target_ids, target) = read(1)?;
    require(
        pairs.iter().all(|(a, _)| source_ids.contains(a as usize)),
        "inode set mismatch",
    )?;
    // Check the bijection before following any mapped inode, including
    // cycles and collisions with retained numbers.
    for n in source_ids.numbers() {
        require(
            target_ids.take(pairs.forward(n) as usize),
            "inode set mismatch",
        )?;
    }
    require(target_ids.numbers().next().is_none(), "inode set mismatch")?;
    require(
        source.matches(&target, source_ids.numbers(), |n| pairs.forward(n))?,
        "object or reference mismatch",
    )?;
    Ok([first, last])
}

// One bit per possible number, including the unused inode zero.
struct Bits(Vec<u64>);
impl Bits {
    fn new(n: usize) -> Self {
        Self(vec![0; n.div_ceil(64)])
    }
    fn insert(&mut self, n: usize) {
        self.0[n / 64] |= 1u64 << (n % 64);
    }
    fn contains(&self, n: usize) -> bool {
        self.0
            .get(n / 64)
            .is_some_and(|w| w & (1u64 << (n % 64)) != 0)
    }
    fn take(&mut self, n: usize) -> bool {
        if !self.contains(n) {
            return false;
        }
        self.0[n / 64] &= !(1u64 << (n % 64));
        true
    }
    fn numbers(&self) -> impl Iterator<Item = u32> + '_ {
        (0..self.0.len() * 64)
            .filter(|&n| self.contains(n))
            .map(|n| n as u32)
    }
}

// No substitution of redo or undo when checking a completed direction.
// Terminal recovery can use this even when both indexes have been erased.
pub(super) fn check_actual(disk: &[Block], h: &Header, map: &Map, side: usize) -> Result<()> {
    if h.phase == CANCELLED {
        return planning::check_source(disk, h, map);
    }
    let view = View::new(disk, Vec::new())?;
    check_maps(&view, h, map, side, None::<std::iter::Empty<_>>)?;
    let root = view.actual_root(h.control, h.verify, h.op)?;
    require(root == h.manifests[side], "actual manifest mismatch")
}

pub(super) fn source_root(disk: &[Block], h: &Header, map: &Map) -> Result<Hash> {
    let view = View::new(disk, Vec::new())?;
    check_maps(&view, h, map, 0, None::<std::iter::Empty<_>>)?;
    view.actual_root(h.control, h.verify, h.op)
}

pub(super) fn check_geometry(geo: &crate::image::Header, h: &Header, side: usize) -> Result<()> {
    let bpg = geo.bpg as usize;
    let groups = geo.groups;
    require(
        geo.blocks == h.blocks as u64
            && geo.ipg == h.ipg[side]
            && geo.uuid == h.uuid
            && (h.blocks != 7936
                || (bpg != 1024) == h.recipe.as_ref().is_some_and(|r| r.generic_geometry)),
        "journal geometry mismatch",
    )?;
    if let Some(recipe) = &h.recipe {
        recipe.check_capacity(h.ipg, groups)?;
    }

    Ok(())
}

fn check_maps(
    view: &View<'_>,
    h: &Header,
    map: &Map,
    side: usize,
    changes: Option<impl Iterator<Item = (usize, bool)>>,
) -> Result<Bits> {
    let compare = changes.is_some();
    let mut reader = view.open()?;
    let geo = reader.header();
    let p = geo.ipg as usize;
    let groups = geo.groups;
    let bpg = geo.bpg as usize;
    check_geometry(geo, h, side)?;

    // A BLOCK_UNINIT group can still contain metadata owned by another
    // group in the flex. Its stale bitmap cannot identify those blocks.
    let mut metadata = Bits::new(h.blocks);
    let mut descriptors = Vec::with_capacity(groups as usize);
    for g in 0..groups {
        let d = reader.group(g)?;
        for (start, len) in [
            (u64::from(g) * bpg as u64, d.prefix as usize),
            (d.block_map, 1),
            (d.inode_map, 1),
            (d.table, p / 16),
        ] {
            require(
                start < h.blocks as u64 && len <= h.blocks - start as usize,
                "metadata bounds",
            )?;
            for addr in start as usize..start as usize + len {
                metadata.insert(addr);
            }
        }
        descriptors.push(d);
    }
    let mut occupied = Bits::new(if compare { h.blocks } else { 0 });
    let mut control = false;
    let mut ids = Bits::new(if compare { groups as usize * p + 1 } else { 0 });
    for (g, d) in descriptors.into_iter().enumerate() {
        let flags = d.flags;
        let block_map = view.block(d.block_map as usize)?;
        let inode_map = view.block(d.inode_map as usize)?;
        let base = g * bpg;
        let count = bpg.min(h.blocks - base);
        let mut free = count;
        for j in 0..count {
            let used = if flags & 2 == 0 {
                block_map[j / 8] & (1 << (j % 8)) != 0
            } else {
                metadata.contains(base + j)
            };
            if used {
                let addr = base + j;
                require(
                    addr == h.control || !map.reserved.contains(&addr),
                    "occupied journal block",
                )?;
                require(
                    h.recipe.as_ref().is_none_or(|r| !r.excludes(addr)),
                    "occupied exclusion",
                )?;
                control |= addr == h.control;
                if compare {
                    occupied.insert(addr);
                }
                free -= 1;
            }
        }
        let mut unused = p;
        if flags & 1 == 0 {
            for j in 0..p {
                if inode_map[j / 8] & (1 << (j % 8)) != 0 {
                    if compare {
                        ids.insert(g * p + j + 1);
                    }
                    unused -= 1;
                }
            }
        }
        require(
            d.free_blocks as usize == free && d.free_inodes as usize == unused,
            "fixture counters",
        )?;
    }
    require(
        control
            && changes.is_none_or(|mut targets| {
                targets.all(|(addr, undo)| occupied.contains(addr) == (side == 1 || undo))
            }),
        "undo coverage",
    )?;
    Ok(ids)
}

#[test]
fn forward_lookup_across_three_pages_uses_logarithmic_probes() {
    use std::cell::Cell;
    let probes = Cell::new(0usize);
    let pairs = Pairs::new(1025, |i| {
        probes.set(probes.get() + 1);
        (11 + 2 * i as u32, 3000 - i as u32)
    });
    pairs.validate(4096).unwrap();
    for n in 1..=4096 {
        probes.set(0);
        let expected = if (11..=2059).contains(&n) && n % 2 == 1 {
            3000 - (n - 11) / 2
        } else {
            n
        };
        assert_eq!(pairs.forward(n), expected);
        assert!(probes.get() <= 11);
    }
    let duplicate = Pairs::new(1025, |i| {
        (
            i as u32 + 11,
            if i == 1024 { 2000 } else { 2000 + i as u32 },
        )
    });
    assert!(duplicate.validate(4096).is_err());
}
