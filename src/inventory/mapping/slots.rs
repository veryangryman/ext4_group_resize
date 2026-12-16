// SPDX-License-Identifier: GPL-2.0-only
use super::{Layout, Result};
use std::collections::BTreeMap;

// Physical slot -> (exclusive physical end, first inode number). One
// interval never crosses a logical table boundary, even for adjacent tables.
#[derive(Default)]
pub(super) struct Free(BTreeMap<u64, (u64, u32)>);

impl Free {
    pub fn new(layout: Layout<'_>, used: &[u32]) -> Self {
        let mut pool = Self::default();
        let mut numbers = used.iter().copied().map(u64::from).peekable();
        for (g, &start) in layout.tables.iter().enumerate() {
            let base = g as u64 * u64::from(layout.p) + 1;
            let end = base + u64::from(layout.p);
            let mut first = base;
            let mut add = |a: u64, b: u64| {
                if a < b {
                    pool.0
                        .insert(16 * start + a - base, (16 * start + b - base, a as u32));
                }
            };
            while let Some(ino) = numbers.next_if(|i| *i < end) {
                add(first, ino);
                first = ino + 1;
            }
            add(first, end);
        }
        pool
    }

    pub fn insert(&mut self, slot: u64, ino: u32) {
        self.0.insert(slot, (slot + 1, ino));
    }

    pub fn take(&mut self, slot: u64, ino: u32) -> Result<()> {
        let Some((&a, &(b, first))) = self.0.range(..=slot).next_back() else {
            return Err("no free inode".into());
        };
        if slot >= b || u64::from(first) + slot - a != u64::from(ino) {
            return Err("invalid free inode index".into());
        }
        self.0.remove(&a);
        if a < slot {
            self.0.insert(a, (slot, first));
        }
        if slot + 1 < b {
            self.0.insert(slot + 1, (b, ino + 1));
        }
        Ok(())
    }

    // S is convex before quantization. Compare the nearest free blocks
    // bracketing the median, using the lowest free number in each block.
    pub fn candidates(&self, median: u64) -> impl Iterator<Item = u32> + '_ {
        let x = median * 16;
        let left = self
            .0
            .range(..x)
            .next_back()
            .map(|(_, &(end, _))| (end.min(x) - 1) / 16);
        let right = if self
            .0
            .range(..=x)
            .next_back()
            .is_some_and(|(_, &(end, _))| end > x)
        {
            Some(median)
        } else {
            self.0.range(x..).next().map(|(start, _)| start / 16)
        };
        [left, right].into_iter().flatten().map(|block| {
            let slot = block * 16;
            if let Some((&a, &(b, ino))) = self.0.range(..=slot).next_back()
                && slot < b
            {
                return ino + (slot - a) as u32;
            }
            self.0.range(slot..).next().unwrap().1.1
        })
    }
}

// Occupied positions close to an object's preferred block. Consider every
// movable occupant within a selected block, including all 16 offsets.
pub(super) fn partners(
    occupied: &BTreeMap<u64, usize>,
    median: u64,
) -> impl Iterator<Item = usize> + '_ {
    let x = median * 16;
    let left = occupied.range(..x).next_back().map(|(slot, _)| slot / 16);
    let right = occupied.range(x + 16..).next().map(|(slot, _)| slot / 16);
    [left, Some(median), right]
        .into_iter()
        .flatten()
        .flat_map(|b| occupied.range(b * 16..b * 16 + 16).map(|(_, &i)| i))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn holes_and_reordered_tables() {
        let layout = Layout {
            p: 32,
            tables: &[80, 20, 60],
        };
        let used = [1, 2, 18, 33, 35, 65, 66, 74, 104];
        let mut free = Free::new(layout, &used);
        let mut remaining: Vec<_> = (1..=96).filter(|i| !used.contains(i)).collect();
        for x in (0..100).cycle().step_by(17).take(88) {
            let key = |i: &u32| ((layout.slot(*i) / 16).abs_diff(x), *i);
            let next = free.candidates(x).min_by_key(key);
            assert_eq!(next, remaining.iter().copied().min_by_key(key));
            let Some(i) = next else {
                break;
            };
            free.take(layout.slot(i), i).unwrap();
            assert!(free.take(layout.slot(i), i).is_err());
            remaining.retain(|&j| j != i);
        }
        assert!(remaining.is_empty());
    }
}
