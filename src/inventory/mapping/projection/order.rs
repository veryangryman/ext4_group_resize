// SPDX-License-Identifier: GPL-2.0-only
//! Both backends give the table builder the same target-ordered stream.
//! Group boundaries are offsets, not copies of up to 32768 pairs.
use super::Result;
use crate::inventory::external::{Index, Paged, Record, Sortable, Workspace};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::inventory::mapping) struct Pair {
    pub new: u32,
    pub old: u32,
}
impl Record for Pair {
    const TAG: [u8; 4] = *b"PAIR";
    const SIZE: usize = 8;
    fn encode(self, b: &mut [u8]) {
        b[..4].copy_from_slice(&self.new.to_le_bytes());
        b[4..].copy_from_slice(&self.old.to_le_bytes());
    }
    fn decode(b: &[u8]) -> Result<Self> {
        Ok(Self {
            new: u32::from_le_bytes(b[..4].try_into().unwrap()),
            old: u32::from_le_bytes(b[4..].try_into().unwrap()),
        })
    }
}
impl Sortable for Pair {
    type Key = Self;
    fn key(&self) -> Self {
        *self
    }
}

// An unchanged assignment already follows increasing target numbers.
// Borrow it for the duration of this projection, even if the IPG changes.
enum Pairs<'a> {
    Sorted(Index<Pair>),
    Preserved(&'a Paged<u32>),
    Numbers(&'a [u32]),
}
impl Pairs<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Sorted(rows) => rows.len(),
            Self::Preserved(rows) => rows.len(),
            Self::Numbers(rows) => rows.len(),
        }
    }
    fn get(&self, i: usize) -> Result<Pair> {
        let old = match self {
            Self::Sorted(rows) => return rows.get(i),
            Self::Preserved(rows) => rows.get(i)?,
            Self::Numbers(rows) => rows[i],
        };
        Ok(Pair { old, new: old })
    }
}
pub(in crate::inventory::mapping) struct Order<'a> {
    rows: Pairs<'a>,
    cursor: usize,
    pub moves: u64,
}

pub(super) struct Entries<'a> {
    rows: &'a Pairs<'a>,
    first: usize,
    len: usize,
    pub high: u32,
    pub changed: bool,
}
impl Entries<'_> {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn get(&self, offset: usize) -> Result<Option<Pair>> {
        if offset >= self.len {
            Ok(None)
        } else {
            self.rows.get(self.first + offset).map(Some)
        }
    }
}

impl<'a> Order<'a> {
    pub fn preserved(dest: &'a Paged<u32>) -> Self {
        Self {
            rows: Pairs::Preserved(dest),
            cursor: 0,
            moves: 0,
        }
    }
    pub fn memory(numbers: &'a [u32], dest: &[u32], moves: u64) -> Result<Self> {
        if numbers.len() != dest.len() {
            return Err("incomplete virtual assignments".into());
        }
        if moves == 0 {
            if numbers != dest {
                return Err("unexpected changes in identity mapping".into());
            }
            return Ok(Self {
                rows: Pairs::Numbers(numbers),
                cursor: 0,
                moves,
            });
        }
        let mut rows: Vec<_> = numbers
            .iter()
            .zip(dest)
            .map(|(&old, &new)| Pair { old, new })
            .collect();
        rows.sort_unstable();
        Ok(Self {
            rows: Pairs::Sorted(Index::Ram(rows)),
            cursor: 0,
            moves,
        })
    }

    pub fn external(
        w: &Workspace,
        pairs: impl Iterator<Item = Result<Pair>>,
        moves: u64,
    ) -> Result<Self> {
        let mut buf = Vec::new();
        let mut sort = w.sort(&mut buf)?;
        for pair in pairs {
            sort.push(&mut buf, pair?)?;
        }
        Ok(Self {
            rows: Pairs::Sorted(Index::Disk(sort.complete(&mut buf)?)),
            cursor: 0,
            moves,
        })
    }

    pub(super) fn group(&mut self, base: u32, limit: u32) -> Result<Entries<'_>> {
        let first = self.cursor;
        let mut last = base;
        let mut changed = false;
        while self.cursor < self.rows.len() {
            let Pair { old, new } = self.rows.get(self.cursor)?;
            if new > limit {
                break;
            }
            if new <= last || old == 0 {
                return Err(format!("invalid virtual assignment {old} -> {new}"));
            }
            changed |= old != new;
            last = new;
            self.cursor += 1;
        }
        Ok(Entries {
            rows: &self.rows,
            first,
            len: self.cursor - first,
            high: last - base,
            changed,
        })
    }
    pub fn complete(&self, used: u64) -> bool {
        self.cursor == self.rows.len() && self.cursor as u64 == used
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn spill_and_group_edges() {
        let w = Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        let mut order = Order::external(
            &w,
            (1..=32769).rev().map(|new| {
                Ok(Pair {
                    new,
                    old: 32770 - new,
                })
            }),
            32768,
        )
        .unwrap();
        assert_eq!(
            order
                .group(0, 32768)
                .unwrap()
                .get(32767)
                .unwrap()
                .unwrap()
                .old,
            2
        );
        assert!(!order.complete(32769));
        let end = order.group(32768, 65536).unwrap();
        assert_eq!((end.len(), end.high, end.changed), (1, 1, true));
        assert!(order.complete(32769));
        assert_eq!(order.group(65536, 98304).unwrap().high, 0);
        let mut duplicate = Order::external(
            &w,
            [1, 2].into_iter().map(|old| Ok(Pair { new: 11, old })),
            2,
        )
        .unwrap();
        assert!(duplicate.group(0, 16).is_err());
    }
}
