// SPDX-License-Identifier: GPL-2.0-only
//! Sparse inverse assignment index in physical table order. An absent
//! subtree denotes free slots. Only touched paths occupy temporary space.
use super::{Layout, Result};
use crate::inventory::external::{Paged, Record, Workspace};

#[derive(Clone, Copy)]
struct Node {
    // Internal: one-based node offsets. Leaf: one-based source row indices.
    child: [u32; 16],
    free: u16,
    movable: u16,
    touched: bool,
}
impl Default for Node {
    fn default() -> Self {
        Self {
            child: [0; 16],
            free: u16::MAX,
            movable: 0,
            touched: false,
        }
    }
}
impl Record for Node {
    const TAG: [u8; 4] = *b"SLOT";
    const SIZE: usize = 69;
    fn encode(self, b: &mut [u8]) {
        for (out, value) in b[..64].chunks_exact_mut(4).zip(self.child) {
            out.copy_from_slice(&value.to_le_bytes());
        }
        b[64..66].copy_from_slice(&self.free.to_le_bytes());
        b[66..68].copy_from_slice(&self.movable.to_le_bytes());
        b[68] = u8::from(self.touched);
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let mut child = [0; 16];
        for (value, src) in child.iter_mut().zip(b[..64].chunks_exact(4)) {
            *value = u32::from_le_bytes(src.try_into().unwrap());
        }
        Ok(Self {
            child,
            free: u16::from_le_bytes(b[64..66].try_into().unwrap()),
            movable: u16::from_le_bytes(b[66..68].try_into().unwrap()),
            touched: b[68] != 0,
        })
    }
}

pub(super) struct Slots<'a> {
    layout: Layout<'a>,
    groups: Vec<u32>,
    nodes: Paged<Node>,
    limit: u64,
    shift: u32,
}

impl<'a> Slots<'a> {
    pub fn new(w: &Workspace, layout: Layout<'a>) -> Result<Self> {
        let limit = layout.tables.len() as u64 * u64::from(layout.p);
        if limit == 0 || limit > u64::from(u32::MAX) {
            return Err("invalid assignment slot count".into());
        }
        let mut groups: Vec<_> = (0..layout.tables.len() as u32).collect();
        groups.sort_unstable_by_key(|&g| layout.tables[g as usize]);
        let mut nodes = w.pages(12)?;
        nodes.push(Node::default())?;
        Ok(Self {
            layout,
            groups,
            nodes,
            limit,
            shift: (limit - 1).ilog2() / 4 * 4,
        })
    }
    pub fn tables(&self) -> impl Iterator<Item = u64> + '_ {
        self.groups.iter().map(|&g| self.layout.tables[g as usize])
    }
    fn rank(&self, block: u64) -> u64 {
        let p = u64::from(self.layout.p);
        let g = self
            .groups
            .partition_point(|&g| self.layout.tables[g as usize] + p / 16 <= block);
        self.groups.get(g).map_or(self.limit, |&logical| {
            let base = self.layout.tables[logical as usize];
            g as u64 * p + 16 * block.saturating_sub(base)
        })
    }
    fn ordinal(&self, ino: u32) -> u64 {
        let slot = self.layout.slot(ino);
        self.rank(slot / 16) + slot % 16
    }
    fn number(&self, rank: u64) -> u32 {
        let p = u64::from(self.layout.p);
        self.groups[(rank / p) as usize] * self.layout.p + (rank % p) as u32 + 1
    }
    fn node(&self, id: u32) -> Result<Node> {
        if id == 0 {
            Ok(Node::default())
        } else {
            self.nodes.get(id as usize - 1)
        }
    }
    fn leaf(&self, rank: u64) -> Result<Node> {
        let mut n = self.node(1)?;
        for shift in (1..=self.shift / 4).rev() {
            n = self.node(n.child[((rank >> (shift * 4)) & 15) as usize])?;
        }
        Ok(n)
    }
    pub fn owner(&self, ino: u32) -> Result<Option<usize>> {
        let pos = self.ordinal(ino);
        Ok(self.leaf(pos)?.child[(pos % 16) as usize]
            .checked_sub(1)
            .map(|v| v as usize))
    }
    pub fn seal(&mut self) -> Result<()> {
        self.nodes.seal()
    }
    pub fn set(
        &mut self,
        ino: u32,
        index: Option<usize>,
        movable: bool,
        touched: bool,
    ) -> Result<()> {
        let pos = self.ordinal(ino);
        let mut id = 1;
        let mut path = [(0u32, 0usize); 7];
        for shift in (1..=self.shift / 4).rev() {
            let k = ((pos >> (shift * 4)) & 15) as usize;
            path[shift as usize - 1] = (id, k);
            let next = self.node(id)?.child[k];
            id = if next == 0 {
                self.nodes.push(Node::default())?;
                u32::try_from(self.nodes.len()).map_err(|_| "slot tree overflow")?
            } else {
                next
            };
        }
        let mut n = self.node(id)?;
        let k = (pos % 16) as usize;
        n.child[k] = match index {
            Some(i) => u32::try_from(i + 1).map_err(|_| "source row overflow")?,
            None => 0,
        };
        n.free = (n.free & !(1 << k)) | (u16::from(index.is_none()) << k);
        n.movable = (n.movable & !(1 << k)) | (u16::from(index.is_some() && movable) << k);
        n.touched |= touched;
        self.nodes.put(id as usize - 1, n)?;
        for &(parent, k) in &path[..(self.shift / 4) as usize] {
            let mut up = self.node(parent)?;
            let free = (up.free & !(1 << k)) | (u16::from(n.free != 0) << k);
            let movable = (up.movable & !(1 << k)) | (u16::from(n.movable != 0) << k);
            if up.child[k] == id && (free, movable) == (up.free, up.movable) {
                break;
            }
            up.child[k] = id;
            up.free = free;
            up.movable = movable;
            self.nodes.put(parent as usize - 1, up)?;
            n = up;
            id = parent;
        }
        Ok(())
    }

    // Inclusive successor or predecessor within the given subtree.
    fn seek(
        &self,
        id: u32,
        shift: u32,
        pos: u64,
        left: bool,
        movable: bool,
    ) -> Result<Option<u64>> {
        if id == 0 {
            return Ok((!movable).then_some(pos));
        }
        let n = self.node(id)?;
        let k = ((pos >> shift) & 15) as u32;
        let mask = if movable { n.movable } else { n.free };
        let mut bits = mask
            & if left {
                u16::MAX >> (15 - k)
            } else {
                u16::MAX << k
            };
        while bits != 0 {
            let j = if left {
                15 - bits.leading_zeros()
            } else {
                bits.trailing_zeros()
            };
            let start = (pos >> (shift + 4) << (shift + 4)) | (u64::from(j) << shift);
            if shift == 0 {
                return Ok(Some(start));
            }
            let x = if j == k {
                pos
            } else if left {
                start + (1u64 << shift) - 1
            } else {
                start
            };
            if let Some(hit) = self.seek(n.child[j as usize], shift - 4, x, left, movable)? {
                return Ok(Some(hit));
            }
            bits &= !(1 << j);
        }
        Ok(None)
    }
    fn adjacent(&self, pos: u64, left: bool, movable: bool) -> Result<Option<u64>> {
        if (left && pos == 0) || (!left && pos >= self.limit) {
            return Ok(None);
        }
        let start = if left { pos - 1 } else { pos };
        Ok(self
            .seek(1, self.shift, start, left, movable)?
            .filter(|&x| x < self.limit))
    }
    pub fn candidates(&self, median: u64) -> Result<Vec<(u32, bool)>> {
        let pos = self.rank(median);
        let mut v = Vec::with_capacity(2);
        for left in [true, false] {
            if let Some(hit) = self.adjacent(pos, left, false)? {
                let n = self.leaf(hit)?;
                let first = hit / 16 * 16 + u64::from(n.free.trailing_zeros());
                v.push((self.number(first), n.touched));
            }
        }
        Ok(v)
    }
    // A leaf gives both the source row and its current destination. Return
    // them in physical order, including after earlier swaps in this pass.
    pub fn partners(&self, median: u64) -> Result<Vec<(usize, u32)>> {
        let at = self.rank(median);
        let end = self.rank(median + 1);
        let mut v = Vec::with_capacity(48);
        for hit in [
            self.adjacent(at, true, true)?,
            (end > at).then_some(at),
            self.adjacent(end, false, true)?,
        ]
        .into_iter()
        .flatten()
        {
            let n = self.leaf(hit)?;
            for k in 0..16 {
                if n.movable & (1 << k) != 0 {
                    let ino = self.number(hit / 16 * 16 + k as u64);
                    v.push((n.child[k] as usize - 1, ino));
                }
            }
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compare_slots_with_exhaustive_search() {
        let w = Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        for p in [16, 32, 96] {
            let layout = Layout {
                p,
                tables: &[100, 35, 7, 41, 160],
            };
            let mut s = Slots::new(&w, layout).unwrap();
            let limit = 5 * p;
            let block = |i: u32| layout.slot(i) / 16;
            let mut used = vec![false; limit as usize + 1];
            for step in 0..limit * 2 {
                let i = 1 + step * 17 % limit;
                let busy = step < limit;
                used[i as usize] = busy;
                s.set(i, busy.then_some(i as usize), i > 10, false).unwrap();
                if step % 19 != 0 && step != limit - 1 {
                    continue;
                }
                s.seal().unwrap();
                for m in [
                    0, 6, 7, 8, 11, 12, 35, 40, 41, 42, 99, 100, 101, 110, 161, 167, 300,
                ] {
                    let free = |i: &u32| !used[*i as usize];
                    let left = (1..=limit).filter(free).map(block).filter(|&b| b < m).max();
                    let right = (1..=limit)
                        .filter(free)
                        .map(block)
                        .filter(|&b| b >= m)
                        .min();
                    let expect: Vec<_> = [left, right]
                        .into_iter()
                        .flatten()
                        .map(|b| {
                            (
                                (1..=limit).filter(free).find(|&j| block(j) == b).unwrap(),
                                false,
                            )
                        })
                        .collect();
                    assert_eq!(s.candidates(m).unwrap(), expect);
                    let mut movable: Vec<_> = (11..=limit).filter(|&j| used[j as usize]).collect();
                    movable.sort_by_key(|&j| layout.slot(j));
                    let prev = movable.iter().map(|&j| block(j)).filter(|&b| b < m).max();
                    let next = movable.iter().map(|&j| block(j)).filter(|&b| b > m).min();
                    let partners: Vec<_> = movable
                        .into_iter()
                        .filter(|&j| [prev, Some(m), next].contains(&Some(block(j))))
                        .map(|j| (j as usize, j))
                        .collect();
                    assert_eq!(s.partners(m).unwrap(), partners);
                }
            }
        }
    }

    #[test]
    fn partners_follow_swaps_across_reordered_tables() {
        let w = Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        let mut slots = Slots::new(
            &w,
            Layout {
                p: 16,
                tables: &[300, 100, 200],
            },
        )
        .unwrap();
        for i in 1..=48 {
            slots.set(i, Some(i as usize - 1), true, false).unwrap();
        }
        slots.set(16, Some(16), true, false).unwrap();
        slots.set(17, Some(15), true, false).unwrap();
        slots.seal().unwrap();
        let partners = slots.partners(200).unwrap();
        assert_eq!(partners.len(), 48);
        assert_eq!(partners[0], (15, 17));
        assert_eq!(partners[47], (16, 16));
        for (row, number) in partners {
            assert_eq!(slots.owner(number).unwrap(), Some(row));
        }
    }

    #[test]
    fn sparse_high_numbers_use_only_the_touched_path() {
        let w = Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        let tables: Vec<_> = (0..131071u64).map(|g| (1 << 36) + 2048 * g).collect();
        let layout = Layout {
            p: 32768,
            tables: &tables,
        };
        let mut s = Slots::new(&w, layout).unwrap();
        let last = 131071 * 32768u32;
        s.set(last, Some(1234), true, true).unwrap();
        s.seal().unwrap();
        assert_eq!(s.owner(last).unwrap(), Some(1234));
        assert_eq!(s.nodes.len(), 8);
        assert_eq!(s.candidates(1 << 40).unwrap(), [(last - 15, true)]);
        assert_eq!(s.partners(0).unwrap(), [(1234, last)]);
    }
}
