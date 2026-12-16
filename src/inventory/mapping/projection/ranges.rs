// SPDX-License-Identifier: GPL-2.0-only
//! Collect W in construction order. Sort only after table assignments
//! and directory edits have released their sort buffers.
use super::{Kind, Result, Rows};
use crate::inventory::external::{Index, Record, Sortable, Workspace};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Run {
    pub start: u64,
    pub end: u64,
    pub kind: Kind,
    pub undo: bool,
}
impl Run {
    fn join(&mut self, next: Self) -> bool {
        if self.end == next.start && self.kind == next.kind && self.undo == next.undo {
            self.end = next.end;
            true
        } else {
            false
        }
    }
}

impl Record for Run {
    const TAG: [u8; 4] = *b"WRUN";
    const SIZE: usize = 18;
    fn encode(self, b: &mut [u8]) {
        b[..8].copy_from_slice(&self.start.to_le_bytes());
        b[8..16].copy_from_slice(&self.end.to_le_bytes());
        b[16] = self.kind as u8;
        b[17] = u8::from(self.undo);
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let kind = [
            Kind::Super,
            Kind::Gdt,
            Kind::BlockBitmap,
            Kind::InodeBitmap,
            Kind::Table,
            Kind::Directory,
            Kind::ExtentNode,
        ]
        .into_iter()
        .find(|&k| k as u8 == b[16])
        .ok_or("invalid write range kind")?;
        if b[17] > 1 {
            return Err("invalid write range flags".into());
        }
        Ok(Self {
            start: u64::from_le_bytes(b[..8].try_into().unwrap()),
            end: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            kind,
            undo: b[17] != 0,
        })
    }
}
impl Sortable for Run {
    type Key = u64;
    fn key(&self) -> u64 {
        self.start
    }
}

#[derive(Default)]
pub(super) struct Ranges {
    rows: Index<Run>,
    pending: Option<Run>,
}

impl Ranges {
    pub fn new(w: Option<&Workspace>) -> Result<Self> {
        Ok(Self {
            rows: Index::temporary(w, 1)?,
            pending: None,
        })
    }

    pub fn add(&mut self, block: u64, kind: Kind, undo: bool) -> Result<()> {
        let next = Run {
            start: block,
            end: block.checked_add(1).ok_or("write address overflow")?,
            kind,
            undo,
        };
        if let Some(last) = &mut self.pending
            && last.join(next)
        {
            return Ok(());
        }
        if let Some(last) = self.pending.replace(next) {
            self.rows.append(last)?;
        }
        Ok(())
    }

    fn sorted(mut self, w: Option<&Workspace>) -> Result<Index<Run>> {
        if let Some(last) = self.pending {
            self.rows.append(last)?;
        }
        self.rows.seal()?;
        match self.rows {
            Index::Ram(mut v) => {
                v.sort_unstable_by_key(Run::key);
                Ok(Index::Ram(v))
            }
            Index::Disk(input) if input.len() < 2 => Ok(Index::Disk(input)),
            Index::Disk(input) => {
                let mut buf = Vec::new();
                let mut sort = w.ok_or("missing write range workspace")?.sort(&mut buf)?;
                for i in 0..input.len() {
                    sort.push(&mut buf, input.get(i)?)?;
                }
                // During merging only the two alternating files remain.
                drop(input);
                Ok(Index::Disk(sort.complete(&mut buf)?))
            }
        }
    }

    pub fn verify(
        self,
        w: Option<&Workspace>,
        spans: Rows<'_>,
        blocks: u64,
        total: u64,
        new: u64,
        change: bool,
    ) -> Result<Verified> {
        let rows = self.sorted(w)?;
        let mut verified = Verified { rows, len: 0 };
        let mut owned = spans.iter();
        let mut owner = owned.next().transpose()?;
        let (mut count, mut fresh) = (0, 0);
        let mut pending: Option<Run> = None;
        let mut dirty = false;
        for i in 0..verified.rows.len() {
            let r = verified.rows.get(i)?;
            if r.start >= r.end || r.end > blocks || pending.is_some_and(|p| p.end > r.start) {
                return Err(format!("overlapping or invalid write range at {}", r.start));
            }
            count += r.end - r.start;
            let mut pos = r.start;
            while pos < r.end {
                while owner.is_some_and(|s| s.end() <= pos) {
                    owner = owned.next().transpose()?;
                }
                if !r.undo {
                    if r.kind != Kind::Table || owner.is_some_and(|s| s.start < r.end) {
                        return Err(format!("unprotected write at {pos}"));
                    }
                    fresh += r.end - pos;
                    break;
                }
                let s = owner
                    .filter(|s| s.start <= pos && s.kind == r.kind)
                    .ok_or_else(|| format!("write owner mismatch at {pos}"))?;
                pos = s.end();
            }
            if let Some(last) = &mut pending
                && last.join(r)
            {
                dirty = true;
                continue;
            }
            if let Some(last) = pending.replace(r) {
                verified.emit(last, dirty)?;
            }
        }
        if let Some(last) = pending {
            verified.emit(last, dirty)?;
        }
        if count != total || fresh != new || (!change && count != 0) {
            return Err("write set disagrees with virtual block counts".into());
        }
        if dirty {
            verified.rows.seal()?;
        }
        Ok(verified)
    }
}

// Compact in place. Once two rows have joined, the output cursor always
// trails the input cursor. The unused suffix is never exposed to readers.
pub(super) struct Verified {
    rows: Index<Run>,
    len: usize,
}
impl Verified {
    fn emit(&mut self, run: Run, dirty: bool) -> Result<()> {
        if dirty {
            self.rows.put(self.len, run)?;
        }
        self.len += 1;
        Ok(())
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn iter(&self) -> impl Iterator<Item = Result<Run>> + Clone + '_ {
        (0..self.len).map(|i| self.rows.get(i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Span;

    fn workspace() -> Workspace {
        Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        )
    }

    #[test]
    fn write_set_checks_each_source_owner_and_gap() {
        let spans = [
            Span::new(0, 1, Kind::Super, 0),
            Span::new(3, 2, Kind::Table, 0),
            Span::new(5, 1, Kind::Table, 1),
            Span::new(6, 1, Kind::File, 12),
        ];
        let work = workspace();
        for w in [None, Some(&work)] {
            let owners = Rows::new(&spans, None);
            let ranges = || {
                let mut r = Ranges::new(w).unwrap();
                for b in [4, 0, 3, 5, 1, 2] {
                    r.add(
                        b,
                        if b == 0 { Kind::Super } else { Kind::Table },
                        !matches!(b, 1 | 2),
                    )
                    .unwrap();
                }
                r
            };
            let ok = ranges().verify(w, owners, 7, 6, 2, true).unwrap();
            assert_eq!(ok.len(), 3);
            let actual: Vec<_> = ok
                .iter()
                .map(|r| {
                    let r = r.unwrap();
                    (r.start, r.end, r.kind, r.undo)
                })
                .collect();
            assert_eq!(
                actual,
                [
                    (0, 1, Kind::Super, true),
                    (1, 3, Kind::Table, false),
                    (3, 6, Kind::Table, true)
                ]
            );
            assert!(ranges().verify(w, owners, 7, 6, 1, true).is_err());
            assert!(ranges().verify(w, owners, 7, 6, 2, false).is_err());
            let mut duplicate = ranges();
            duplicate.add(0, Kind::Super, true).unwrap();
            assert!(duplicate.verify(w, owners, 7, 7, 2, true).is_err());
            for (start, end, undo) in [
                (2, 4, false),
                (4, 7, true),
                (1, 3, true),
                (6, 7, false),
                (7, 8, false),
                (1, 1, false),
            ] {
                let mut bad = Ranges::new(w).unwrap();
                bad.rows
                    .append(Run {
                        start,
                        end,
                        kind: Kind::Table,
                        undo,
                    })
                    .unwrap();
                assert!(
                    bad.verify(
                        w,
                        owners,
                        7,
                        end - start,
                        if undo { 0 } else { end - start },
                        true
                    )
                    .is_err()
                );
            }
            let mut bad = Ranges::new(w).unwrap();
            bad.add(1, Kind::Gdt, false).unwrap();
            assert!(bad.verify(w, owners, 7, 1, 1, true).is_err());
            let empty = Ranges::new(w)
                .unwrap()
                .verify(w, owners, 7, 0, 0, false)
                .unwrap();
            assert_eq!(empty.len(), 0);
        }
    }

    #[test]
    fn compaction_across_pages_and_merge_passes() {
        let work = workspace();
        let base = 1u64 << 36;
        let n = 50000;
        let mut ranges = Ranges::new(Some(&work)).unwrap();
        // 100000 disjoint input rows. The last merge joins adjacent
        // pairs across pages, leaving 50000 gaps of one block each.
        for offset in [1, 0] {
            for i in (0..n).rev() {
                ranges
                    .add(base + 3 * i + offset, Kind::Table, false)
                    .unwrap();
            }
        }
        let verified = ranges
            .verify(
                Some(&work),
                Rows::new(&[], None),
                base + 3 * n,
                2 * n,
                2 * n,
                true,
            )
            .unwrap();
        assert_eq!(verified.len() as u64, n);

        for (i, row) in verified.iter().enumerate() {
            let start = base + 3 * i as u64;
            assert_eq!(
                row.unwrap(),
                Run {
                    start,
                    end: start + 2,
                    kind: Kind::Table,
                    undo: false
                }
            );
        }
    }

    #[test]
    fn invalid_range_flags_and_kinds() {
        let mut b = [0; Run::SIZE];
        b[16] = Kind::File as u8;
        assert!(Run::decode(&b).is_err());
        b[16] = Kind::Directory as u8;
        b[17] = 2;
        assert!(Run::decode(&b).is_err());
    }
}
