// SPDX-License-Identifier: GPL-2.0-only
//! Inventory each immutable version separately, then compare records,
//! extent trees and directory references. Snapshot and file-backed readers
//! share the comparison rules, but locate the inode table independently.
use super::*;
use crate::ffi::view::{Trees, View};
pub(crate) mod objects;

pub(crate) fn index_limit() -> Result<usize> {
    use crate::memory::Memory;
    // The snapshot driver supplies the same runtime override as the CLI.
    #[cfg(not(test))]
    let (memory, cap) = (Memory::automatic()?, None);
    #[cfg(test)]
    let memory = match std::env::var("E4GR_TEST_MEMORY_GIB") {
        Ok(value) => Memory::gib(&value)?,
        Err(std::env::VarError::NotPresent) => Memory::automatic()?,
        Err(_) => return Err("invalid memory override".into()),
    };
    #[cfg(test)]
    let cap = std::env::var("E4GR_TEST_MANIFEST_BYTES")
        .ok()
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| "invalid test inventory budget")
        })
        .transpose()?;
    Ok(memory.indexes(cap))
}

pub(crate) struct Proof<'a> {
    view: View<'a>,
    ipg: u32,
    tables: Vec<usize>,
    orphan: u32,
}

#[cfg(any(test, e4gr_v6))]
impl Checked {
    pub(crate) fn visible_inodes(&self) -> Result<impl Iterator<Item = u32> + '_> {
        self.map.links.numbers()
    }
}

impl<'a> Proof<'a> {
    pub fn read(
        view: View<'a>,
        verify: manifest::Verify,
        seed: [u8; 16],
        protected: impl Iterator<Item = usize>,
    ) -> Result<([u8; 32], Self)> {
        let (root, proof, ()) = Self::read_inspected(view, verify, seed, protected, |_, _| Ok(()))?;
        Ok((root, proof))
    }

    // Let a verifier extract allocation evidence from the same inventory
    // as the manifest, before it is released.
    pub(crate) fn read_inspected<T>(
        view: View<'a>,
        verify: manifest::Verify,
        seed: [u8; 16],
        mut protected: impl Iterator<Item = usize>,
        inspect: impl FnOnce(&Header, &Checked) -> Result<T>,
    ) -> Result<([u8; 32], Self, T)> {
        let limit = index_limit()?;
        let (h, mut checked) = view.scan(limit)?;
        let evidence = inspect(&h, &checked)?;
        let spans = &checked.map.spans;
        if protected.any(|addr| {
            let n = addr as u64;
            let i = spans.partition_point(|s| s.start <= n);
            i != 0
                && n < spans[i - 1].end()
                && matches!(spans[i - 1].kind, Kind::File | Kind::Unwritten)
        }) {
            return Err("external data overlap".into());
        }
        let report = checked.manifest(verify, seed, |start, buf| {
            for (i, row) in buf.chunks_exact_mut(4096).enumerate() {
                row.copy_from_slice(view.block(start as usize + i)?);
            }
            Ok(())
        })?;
        report.coverage()?;
        let spans = &checked.map.spans;
        let mut tables = vec![0; h.groups as usize];
        for s in spans {
            if s.kind == Kind::Table {
                tables[s.owner as usize] = s.start as usize;
            }
        }
        if checked.map.budget.used > limit || checked.references.capacity() != 0 {
            return Err("unbounded manifest inventory".into());
        }
        println!(
            "manifest_inventory bytes={} limit={limit} spans={} saved_refs={}",
            checked.map.budget.used,
            spans.len(),
            checked.references.capacity()
        );
        Ok((
            report.root,
            Self {
                view,
                ipg: h.ipg,
                orphan: h.orphan,
                tables,
            },
            evidence,
        ))
    }

    fn inode(&self, n: u32) -> Result<[u8; 256]> {
        let index = n.checked_sub(1).ok_or("zero inode")?;
        let local = (index % self.ipg) as usize;
        let table = *self
            .tables
            .get((index / self.ipg) as usize)
            .ok_or("inode group")?;
        if table == 0 {
            return Err("missing inode table".into());
        }
        let offset = 256 * (local % 16);
        Ok(normalized(
            &self.view.block(table + local / 16)?[offset..offset + 256],
        ))
    }

    pub fn matches(
        &self,
        target: &Self,
        numbers: impl Iterator<Item = u32>,
        forward: impl Fn(u32) -> u32,
    ) -> Result<bool> {
        let mut left = self.view.open()?;
        let mut right = target.view.open()?;
        for old in numbers {
            let new = forward(old);
            let raw = self.inode(old)?;
            // Includes the inode's xattr block pointer and extent tree root.
            if raw != target.inode(new)? || (old == self.orphan) != (new == target.orphan) {
                return Ok(false);
            }
            if !same_tree(
                &mut left.trees(),
                &mut right.trees(),
                (old, new),
                &raw,
                &forward,
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

// The inode number contributes to the independently verified checksum.
fn normalized(record: &[u8]) -> [u8; 256] {
    let mut raw: [u8; 256] = record.try_into().unwrap();
    raw[124..126].fill(0);
    if u16::from_le_bytes([raw[128], raw[129]]) >= 4 {
        raw[130..132].fill(0);
    }
    raw
}

// Both inventories already walked the extents. For an ordinary file
// whose root is a leaf, the entire tree is in the 60 bytes of i_block
// compared by the caller. Directories still need their entries checked.
fn file_leaf(mode: u16, raw: &[u8; 256]) -> bool {
    mode & 0xf000 == 0x8000
        && u16::from_le_bytes([raw[40], raw[41]]) == 0xf30a
        && u16::from_le_bytes([raw[42], raw[43]]) <= 4
        && u16::from_le_bytes([raw[44], raw[45]]) == 4
        && u16::from_le_bytes([raw[46], raw[47]]) == 0
}

fn same_tree(
    left: &mut Trees<'_>,
    right: &mut Trees<'_>,
    (old, new): (u32, u32),
    raw: &[u8; 256],
    mut forward: impl FnMut(u32) -> u32,
) -> Result<bool> {
    // Reserved slots other than root and journal are not walked as
    // ordinary objects by Inventory. The resize DIND is checked there.
    if old < 11 && old != 2 && old != 8 {
        return Ok(true);
    }
    let mode = u16::from_le_bytes(raw[..2].try_into().unwrap());
    let flags = u32::from_le_bytes(raw[32..36].try_into().unwrap());
    if flags & 0x80000 == 0 || (old >= 11 && file_leaf(mode, raw)) {
        return Ok(true);
    }
    left.same_tree(
        right,
        old,
        new,
        mode & 0xf000 == 0x4000,
        |physical, logical, a, b| same_entries((old, new), physical, logical, a, b, &mut forward),
    )
}

// Only live entries matter, at their original byte offsets. A bit per
// aligned offset also catches insertions into deleted slots and removals.
fn same_entries(
    (old, new): (u32, u32),
    physical: u64,
    logical: u64,
    a: &[u8; 4096],
    b: &[u8; 4096],
    mut forward: impl FnMut(u32) -> u32,
) -> Result<bool> {
    let mut live = [0u64; 16];
    links::Links::block(old, physical, logical, a, |r| {
        let i = r.offset as usize / 4;
        live[i / 64] |= 1u64 << (i % 64);
        Ok(())
    })?;
    let mut equal = true;
    links::Links::block(new, physical, logical, b, |r| {
        let off = r.offset as usize;
        let i = off / 4;
        let mask = 1u64 << (i % 64);
        if live[i / 64] & mask == 0 {
            equal = false;
            return Ok(());
        }
        live[i / 64] &= !mask;
        // libext2fs supplies host-endian directory headers on both sides.
        let ino = u32::from_ne_bytes(a[off..off + 4].try_into().unwrap());
        equal &= forward(ino) == r.target
            && a[off + 6..off + 8 + a[off + 6] as usize]
                == b[off + 6..off + 8 + b[off + 6] as usize];
        Ok(())
    })?;
    Ok(equal && live == [0; 16])
}

#[test]
fn only_regular_file_leaves_are_complete_in_the_record() {
    let mut raw = [0; 256];
    raw[40..48].copy_from_slice(&[0x0a, 0xf3, 4, 0, 4, 0, 0, 0]);
    assert!(file_leaf(0x81a4, &raw));
    assert!(!file_leaf(0x41ed, &raw));
    assert!(!file_leaf(0xa1ff, &raw));
    for i in 40..48 {
        let mut bad = raw;
        bad[i] ^= 1;
        assert!(!file_leaf(0x81a4, &bad));
    }
    for i in 48..100 {
        let mut changed = raw;
        changed[i] ^= 1;
        assert_ne!(normalized(&raw), normalized(&changed));
    }
}

#[test]
fn normalization_masks_only_present_checksum_fields() {
    for extra in [0u16, 4, 32] {
        let mut record = [0u8; 256];
        record[128..130].copy_from_slice(&extra.to_le_bytes());
        for i in 0..record.len() {
            let mut changed = record;
            changed[i] ^= 1;
            let checksum = (124..126).contains(&i) || extra >= 4 && (130..132).contains(&i);
            assert_eq!(
                normalized(&record) == normalized(&changed),
                checksum,
                "extra={extra}, byte={i}"
            );
        }
    }
}

#[test]
fn directory_comparison_checks_both_sets_of_live_offsets() {
    let mut a = [0; 4096];
    for i in (0..4096).step_by(16) {
        a[i..i + 4].copy_from_slice(&12u32.to_ne_bytes());
        a[i + 4..i + 6].copy_from_slice(&16u16.to_ne_bytes());
        a[i + 6] = 3;
        a[i + 7] = 1;
        a[i + 8..i + 11].copy_from_slice(format!("{:03}", i / 16).as_bytes());
    }
    let mut b = a;
    for i in (0..4096).step_by(16) {
        b[i..i + 4].copy_from_slice(&31u32.to_ne_bytes());
    }
    let same = |x: &[u8; 4096], y: &[u8; 4096]| {
        same_entries((27, 44), 900, 1, x, y, |n| if n == 12 { 31 } else { n }).unwrap()
    };
    assert!(same(&a, &b));
    for off in [0, 240, 256, 4080] {
        let mut bad = a;
        bad[off..off + 4].fill(0);
        assert!(!same(&bad, &b));
        let mut missing = b;
        missing[off..off + 4].fill(0);
        assert!(!same(&a, &missing));
        assert!(same(&bad, &missing));
        for field in [7, 8] {
            let mut wrong = b;
            wrong[off + field] ^= 1;
            assert!(!same(&a, &wrong));
        }
    }
}

#[test]
fn fixture_index_ceiling_covers_fragmentation_and_shared_xattrs() {
    // Stress vector capacities only. This is deliberately a stronger
    // combination than a valid 31 MiB image can hold simultaneously.
    const INDEX_BYTES: usize = 512 * 1024;
    let mut owners = Inventory::new(7936, Some(INDEX_BYTES));
    for i in 0..4096 {
        owners
            .links
            .register(i + 11, 0x4000, 2, &mut owners.budget)
            .unwrap();
        let mut x = Span::new(7928 + u64::from(i / 512), 1, Kind::Xattr, i + 11);
        x.count = 512;
        owners.add(x).unwrap();
    }
    for block in 1..7928 {
        owners
            .add(Span::new(block, 1, Kind::Directory, 11))
            .unwrap();
    }
    assert!(owners.budget.used <= INDEX_BYTES);
    assert_eq!(owners.spans.len(), 12023);
    owners.spans.sort_unstable_by_key(Span::key);
    let totals = account(&owners.spans, 7936).unwrap();
    assert_eq!((totals.used, totals.shared), (7935, 8));
    println!(
        "fixture index stress bytes={} ceiling={INDEX_BYTES}",
        owners.budget.used
    );
}
