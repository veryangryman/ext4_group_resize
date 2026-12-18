// SPDX-License-Identifier: GPL-2.0-only
//! Directory edits shared by the virtual directory and extent builder.
use super::Result;
use crate::inventory::{
    Reference,
    external::{Paged, Record, Sortable},
    mapping::disk::Plan,
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const EDIT_RECORD: usize = Edit::SIZE;

pub(in crate::inventory::mapping) struct Memory<'a> {
    pub refs: &'a [Reference],
    pub assignments: &'a BTreeMap<u32, u32>,
    pub edited: &'a BTreeSet<u64>,
}

pub(in crate::inventory::mapping) struct Expected {
    pub entries: u64,
    pub entry_blocks: u64,
    pub directories: u64,
    pub extents: u64,
}

// The RAM backend probes the original target index. External mode instead
// joins references to destinations once, then consumes edits in disk order.
pub(super) trait Changes {
    fn owner(&self, old: u32) -> Result<u32>;
    fn affected(&self, start: u64, end: u64) -> Result<bool>;
    fn replace(&mut self, found: Reference) -> Result<Option<u32>>;
    fn finish(&self) -> Result<()> {
        Ok(())
    }
}

impl Changes for Memory<'_> {
    fn owner(&self, old: u32) -> Result<u32> {
        Ok(self.assignments.get(&old).copied().unwrap_or(old))
    }
    fn affected(&self, start: u64, end: u64) -> Result<bool> {
        Ok(self.edited.range(start..end).next().is_some())
    }
    fn replace(&mut self, found: Reference) -> Result<Option<u32>> {
        let Some(&new) = self.assignments.get(&found.target) else {
            return Ok(None);
        };
        let i = self
            .refs
            .binary_search_by_key(&found.key(), Reference::key)
            .map_err(|_| format!("missing reference at offset {}", found.offset))?;
        if self.refs[i].dir != found.dir
            || self.refs[i].kind != found.kind
            || self.refs[i].file_type != found.file_type
        {
            return Err(format!("reference mismatch at offset {}", found.offset));
        }
        Ok(Some(new))
    }
}

#[derive(Clone, Copy)]
struct Edit {
    reference: Reference,
    new: u32,
}

impl Record for Edit {
    const TAG: [u8; 4] = *b"EDIT";
    const SIZE: usize = Reference::SIZE + 4;
    fn encode(self, b: &mut [u8]) {
        self.reference.encode(&mut b[..Reference::SIZE]);
        b[Reference::SIZE..].copy_from_slice(&self.new.to_le_bytes());
    }
    fn decode(b: &[u8]) -> Result<Self> {
        Ok(Self {
            reference: Reference::decode(&b[..Reference::SIZE])?,
            new: u32::from_le_bytes(b[Reference::SIZE..].try_into().unwrap()),
        })
    }
}
impl Sortable for Edit {
    type Key = (u64, u16);
    fn key(&self) -> Self::Key {
        (self.reference.block, self.reference.offset)
    }
}

struct Cursor {
    rows: Paged<Edit>,
    pos: usize,
    next: Option<Edit>,
}
impl Cursor {
    fn new(rows: Paged<Edit>, count: u64) -> Result<Self> {
        if rows.len() as u64 != count || count == 0 {
            return Err("invalid external edit count".into());
        }
        let next = Some(rows.get(0)?);
        Ok(Self { rows, pos: 0, next })
    }
    fn affected(&self, start: u64, end: u64) -> Result<bool> {
        let Some(edit) = self.next else {
            return Ok(false);
        };
        if edit.reference.block < start {
            return Err("external reference outside directory block".into());
        }
        Ok(edit.reference.block < end)
    }
    fn replace(&mut self, found: Reference) -> Result<Option<u32>> {
        let Some(edit) = self.next else {
            return Ok(None);
        };
        let key = (found.block, found.offset);
        if edit.key() > key {
            return Ok(None);
        }
        let r = edit.reference;
        if edit.key() != key
            || r.dir != found.dir
            || r.kind != found.kind
            || r.file_type != found.file_type
            || r.target != found.target
            || r.target == 0
            || edit.new == 0
            || edit.new == r.target
        {
            return Err(format!(
                "external reference mismatch at offset {}",
                found.offset
            ));
        }
        self.pos += 1;
        self.next = if self.pos < self.rows.len() {
            let next = self.rows.get(self.pos)?;
            if next.key() <= key {
                return Err("duplicate or unordered external reference".into());
            }
            Some(next)
        } else {
            None
        };
        Ok(Some(edit.new))
    }
}

pub(super) struct External<'a> {
    plan: &'a Plan<'a>,
    dest: &'a Paged<u32>,
    cursor: Option<Cursor>,
}
impl<'a> External<'a> {
    pub(super) fn new(plan: &'a Plan<'a>, dest: &'a Paged<u32>, count: u64) -> Result<Self> {
        let cursor = if count == 0 {
            None
        } else {
            let mut buf = Vec::new();
            let mut sort = plan.w.sort(&mut buf)?;
            plan.visit_references(Some(dest), |reference, new| {
                if reference.target != new {
                    sort.push(&mut buf, Edit { reference, new })?;
                }
                Ok(())
            })?;
            Some(Cursor::new(sort.complete(&mut buf)?, count)?)
        };
        Ok(Self { plan, dest, cursor })
    }
}
impl Changes for External<'_> {
    fn owner(&self, old: u32) -> Result<u32> {
        self.plan.target(self.dest, old)
    }
    fn affected(&self, start: u64, end: u64) -> Result<bool> {
        match &self.cursor {
            Some(cursor) => cursor.affected(start, end),
            None => Ok(false),
        }
    }
    fn replace(&mut self, found: Reference) -> Result<Option<u32>> {
        match &mut self.cursor {
            Some(cursor) => cursor.replace(found),
            None => Ok(None),
        }
    }
    fn finish(&self) -> Result<()> {
        if self.cursor.as_ref().is_some_and(|c| c.next.is_some()) {
            return Err("unconsumed external references".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{Entry, external::Workspace};

    fn edit(block: u64, offset: u16) -> Edit {
        Edit {
            reference: Reference {
                dir: 12,
                block,
                offset,
                target: 13,
                kind: Entry::Name,
                file_type: 1,
            },
            new: 17,
        }
    }

    fn workspace() -> Workspace {
        Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        )
    }

    #[test]
    fn unordered_input_across_runs_and_pages() {
        let w = workspace();
        let mut buf = Vec::new();
        let mut sort = w.sort(&mut buf).unwrap();
        let n = 25000u64;
        let item = |i| edit((1u64 << 35) + i / 2, if i % 2 == 0 { 12 } else { 24 });
        for i in (0..n).rev() {
            sort.push(&mut buf, item(i)).unwrap();
        }
        let mut cursor = Cursor::new(sort.complete(&mut buf).unwrap(), n).unwrap();
        for i in 0..n {
            let r = item(i).reference;
            assert!(cursor.affected(r.block, r.block + 1).unwrap());
            assert!(!cursor.affected(r.block - 1, r.block).unwrap());
            assert_eq!(
                cursor
                    .replace(Reference {
                        offset: r.offset - 4,
                        ..r
                    })
                    .unwrap(),
                None
            );
            assert_eq!(cursor.replace(r).unwrap(), Some(17));
        }
        assert!(cursor.next.is_none());
        assert_eq!(cursor.pos as u64, n);
    }

    #[test]
    fn reject_skipped_duplicate_and_mismatched_edits() {
        let w = workspace();
        let cursor = |items: &[Edit], n| {
            let mut rows = w.pages(1).unwrap();
            for &e in items {
                rows.push(e).unwrap();
            }
            rows.seal().unwrap();
            Cursor::new(rows, n)
        };
        let e = edit(70, 12);
        let r = e.reference;
        assert!(cursor(&[e], 2).is_err());
        assert!(cursor(&[e], 1).unwrap().affected(71, 72).is_err());
        for next in [e, edit(70, 0), edit(69, 12)] {
            assert!(cursor(&[e, next], 2).unwrap().replace(r).is_err());
        }
        for found in [
            Reference { dir: 14, ..r },
            Reference { file_type: 2, ..r },
            Reference { target: 14, ..r },
            Reference {
                kind: Entry::Dot,
                ..r
            },
            Reference { offset: 24, ..r },
            Reference { block: 71, ..r },
        ] {
            assert!(cursor(&[e], 1).unwrap().replace(found).is_err());
        }
        for new in [0, r.target] {
            assert!(cursor(&[Edit { new, ..e }], 1).unwrap().replace(r).is_err());
        }
    }
}
