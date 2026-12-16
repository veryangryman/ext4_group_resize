// SPDX-License-Identifier: GPL-2.0-only
//! Pairwise verification of two already inventoried journal projections.
use super::*;
use crate::ffi::view::stream::{self, Read};

struct Table {
    index: Option<u32>,
    page: [u8; 4096],
}

impl Table {
    fn new() -> Self {
        Self {
            index: None,
            page: [0; 4096],
        }
    }

    fn inode(
        &mut self,
        n: u32,
        h: &Header,
        trees: &mut Trees<'_>,
        read: &Read<'_>,
    ) -> Result<[u8; 256]> {
        let idx = n.checked_sub(1).ok_or("zero inode")?;
        let g = idx / h.ipg;
        if g >= h.groups {
            return Err("inode group outside projection".into());
        }
        let local = idx % h.ipg;
        // Each group contains a whole number of inode table blocks.
        // A cache hit also avoids rechecking the descriptor for every slot.
        if self.index != Some(idx / 16) {
            let start = trees.group(g)?.table;
            let addr = start
                .checked_add(u64::from(local / 16))
                .ok_or("inode table overflow")?;
            if start == 0 || addr >= h.blocks {
                return Err("inode table outside projection".into());
            }
            read(addr, &mut self.page)?;
            self.index = Some(idx / 16);
        }
        let offset = (local % 16) as usize * 256;
        Ok(normalized(&self.page[offset..offset + 256]))
    }
}

#[derive(Default)]
pub(crate) struct Counts {
    pub objects: u64,
    pub references: u64,
}

pub(crate) fn compare(
    versions: &[Header; 2],
    [source, target]: [&Read<'_>; 2],
    numbers: impl Iterator<Item = u32>,
    forward: impl Fn(u32) -> u32,
) -> Result<Counts> {
    let [a, b] = versions;
    stream::with_trees(a, source, |mut left| {
        stream::with_trees(b, target, |mut right| {
            let mut before = Table::new();
            let mut after = Table::new();
            let mut counts = Counts::default();
            for old in numbers {
                let new = forward(old);
                let raw = before.inode(old, a, &mut left, source)?;
                if raw != after.inode(new, b, &mut right, target)? {
                    return Err(format!(
                        "object or reference mismatch: inode {old} -> {new} record"
                    ));
                }
                if !same_tree(&mut left, &mut right, (old, new), &raw, |n| {
                    counts.references += 1;
                    forward(n)
                })? {
                    return Err(format!(
                        "object or reference mismatch: inode {old} -> {new} tree or directory"
                    ));
                }
                counts.objects += 1;
            }
            Ok(counts)
        })
    })
}
