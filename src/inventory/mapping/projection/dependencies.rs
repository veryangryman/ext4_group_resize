// SPDX-License-Identifier: GPL-2.0-only
//! Rebuild changed references and inode-dependent checksums in physical order.
use super::edits::{Changes, Expected};
use super::{Block, Kind, Planner, Reader, Result, Source, crc32c, le, word};
use crate::inventory::{Entry, Reference};
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Directory,
    Root(usize),
    Node(usize),
    Extent { tail: usize, leaf: bool },
}

impl Format {
    fn directory(data: &Block, indexed: bool, logical: u64) -> Result<Self> {
        let root = indexed && logical == 0;
        let node = indexed && logical != 0 && word(data, 4) == 4096;
        if !root && !node {
            if data[4084..4092] != [0, 0, 0, 0, 12, 0, 0, 0xde] {
                return Err("invalid directory checksum tail".into());
            }
            return Ok(Self::Directory);
        }
        let offset = if root {
            if word(data, 4) != 12
                || word(data, 16) != 4084
                || le(data, 24) != 0
                || data[29] != 8
                || data[31] != 0
            {
                return Err("invalid HTree root header".into());
            }
            32
        } else {
            if le(data, 0) != 0 || word(data, 6) != 0 {
                return Err("invalid HTree interior header".into());
            }
            8
        };
        let limit = usize::from(word(data, offset));
        let count = usize::from(word(data, offset + 2));
        if count == 0 || count > limit || offset + 8 * limit != 4088 || le(data, 4088) != 0 {
            return Err("invalid HTree count, limit or tail".into());
        }
        let end = offset + 8 * count;
        Ok(if root {
            Self::Root(end)
        } else {
            Self::Node(end)
        })
    }

    fn extent(data: &Block) -> Result<Self> {
        let count = word(data, 2);
        let capacity = word(data, 4);
        let tail = 12 + 12 * usize::from(capacity);
        if word(data, 0) != 0xf30a || capacity == 0 || count > capacity || tail + 4 > data.len() {
            return Err("invalid external extent header".into());
        }
        Ok(Self::Extent {
            tail,
            leaf: word(data, 6) == 0,
        })
    }

    fn label(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Root(_) => "dx_root",
            Self::Node(_) => "dx_node",
            Self::Extent { leaf: true, .. } => "extent_leaf",
            Self::Extent { leaf: false, .. } => "extent_index",
        }
    }

    fn tail(self) -> usize {
        match self {
            Self::Extent { tail, .. } => tail,
            _ => 4092,
        }
    }

    fn checksum(self, data: &Block, seed: u32) -> u32 {
        match self {
            Self::Directory => crc32c(seed, &data[..4084]),
            Self::Root(end) | Self::Node(end) => {
                // Only used dx entries participate. Include dt_reserved and
                // the four zero bytes in place of dt_checksum.
                let used = crc32c(seed, &data[..end]);
                crc32c(crc32c(used, &data[4088..4092]), &[0; 4])
            }
            Self::Extent { tail, .. } => crc32c(seed, &data[..tail]),
        }
    }
}

struct Owner {
    old: u32,
    new: u32,
    indexed: bool,
    old_seed: u32,
    new_seed: u32,
}

impl Owner {
    fn load(reader: &mut Reader<'_>, old: u32, new: u32) -> Result<Self> {
        let mut inode = [0; 256];
        reader.copy(old, old, &mut inode)?;
        // Both views use the original generation, even for an exchange.
        let seed = |ino: u32| {
            crc32c(
                crc32c(reader.source.seed, &ino.to_le_bytes()),
                &inode[100..104],
            )
        };
        Ok(Self {
            old,
            new,
            indexed: le(&inode, 32) & 0x1000 != 0,
            old_seed: seed(old),
            new_seed: seed(new),
        })
    }
}

// Decode physical dirents again and match the original target and offset
// against the validated index before replacing each reference exactly once.
fn substitute(data: &mut Block, owner: u32, block: u64, changes: &mut impl Changes) -> Result<u64> {
    let mut offset = 0;
    let mut edits = 0;
    while offset < data.len() {
        let record = &mut data[offset..];
        if record.len() < 8 {
            return Err("short directory entry".into());
        }
        let old = le(record, 0);
        let len = usize::from(word(record, 4));
        let n = usize::from(record[6]);
        if len < 8 || !len.is_multiple_of(4) || len > record.len() || n > len - 8 {
            return Err("invalid directory entry length".into());
        }
        let kind = match &record[8..8 + n] {
            b"." => Entry::Dot,
            b".." => Entry::Parent,
            _ => Entry::Name,
        };
        if let Some(new) = changes.replace(Reference {
            dir: owner,
            block,
            offset: offset as u16,
            target: old,
            file_type: record[7],
            kind,
        })? {
            record[..4].copy_from_slice(&new.to_le_bytes());
            edits += 1;
        }
        offset += len;
    }
    Ok(edits)
}

#[derive(Default)]
struct Counts {
    entries: u64,
    entry_blocks: u64,
    directories: u64,
    roots: u64,
    nodes: u64,
    extent_leaves: u64,
    extent_indexes: u64,
}

impl Counts {
    fn add(&mut self, format: Format, entries: u64) {
        self.entries += entries;
        self.entry_blocks += u64::from(entries != 0);
        match format {
            Format::Extent { leaf: true, .. } => self.extent_leaves += 1,
            Format::Extent { leaf: false, .. } => self.extent_indexes += 1,
            Format::Directory => self.directories += 1,
            Format::Root(_) => self.roots += 1,
            Format::Node(_) => self.nodes += 1,
        }
    }
}

impl Source<'_> {
    pub(super) fn build_links(
        &self,
        plan: &Planner<'_>,
        mut changes: impl Changes,
        expected: Expected,
        key: &str,
        verbose: bool,
        totals: &mut super::Totals,
    ) -> Result<()> {
        let start = self.reads();
        let mut reader = Reader {
            source: self,
            layout: plan.original(),
            block: u64::MAX,
            buf: [0; 4096],
        };
        let mut stdout = io::BufWriter::new(crate::output::stdout()?);
        let mut counts = Counts::default();
        let mut last: Option<Owner> = None;
        let mut data = [0; 4096];
        // The table projection verified this count against the assignment.
        // An identity mapping cannot affect inode-dependent checksums.
        if totals.rekeyed != 0 {
            for row in plan.map.map.rows().iter() {
                let s = row?;
                if !matches!(s.kind, Kind::Directory | Kind::ExtentNode) {
                    continue;
                }
                let new = changes.owner(s.owner)?;
                if new == s.owner
                    && (s.kind == Kind::ExtentNode || !changes.affected(s.start, s.end())?)
                {
                    continue;
                }
                if last.as_ref().is_none_or(|o| o.old != s.owner) {
                    last = Some(Owner::load(&mut reader, s.owner, new)?);
                }
                let owner = last.as_ref().unwrap();
                for block in s.start..s.end() {
                    let edit = s.kind == Kind::Directory && changes.affected(block, block + 1)?;
                    if !edit && owner.old == owner.new {
                        continue;
                    }
                    self.read(block, &mut data, &self.io.links)?;
                    let format = match s.kind {
                        Kind::Directory => Format::directory(
                            &data,
                            owner.indexed,
                            u64::from(s.logical) + (block - s.start),
                        ),
                        _ => Format::extent(&data),
                    }
                    .map_err(|e| format!("inode {}, block {block}: {e}", s.owner))?;
                    let tail = format.tail();
                    let before = le(&data, tail);
                    if format.checksum(&data, owner.old_seed) != before {
                        return Err(format!(
                            "inode {}, block {block}: invalid source {} checksum",
                            owner.old,
                            format.label()
                        ));
                    }
                    let edits = if s.kind == Kind::Directory {
                        substitute(&mut data, s.owner, block, &mut changes)
                            .map_err(|e| format!("directory {}, block {block}: {e}", s.owner))?
                    } else {
                        0
                    };
                    if (edits != 0) != edit {
                        return Err(format!("unexpected directory change at block {block}"));
                    }
                    let checksum = format.checksum(&data, owner.new_seed);
                    data[tail..tail + 4].copy_from_slice(&checksum.to_le_bytes());
                    let after = le(&data, tail);
                    if edits == 0 && before == after {
                        return Err(format!(
                            "unchanged owner-dependent checksum at block {block}"
                        ));
                    }
                    counts.add(format, edits);
                    totals.writes.record(block, s.kind, true, &data)?;
                    if verbose {
                        // Independent digest over every byte except the checksum
                        // field, including slack that the filesystem CRC omits.
                        let payload = crc32c(crc32c(!0, &data[..tail]), &data[tail + 4..]);
                        writeln!(stdout,"virtual_link {key} block={block} kind={} owner={} new_owner={} edits={edits} checksum_offset={tail} old_csum={before:08x} new_csum={after:08x} payload_crc32c={payload:08x}",
                        format.label(),owner.old,owner.new).map_err(crate::output::error)?;
                    }
                }
            }
        }
        changes.finish()?;
        let dirs = counts.directories + counts.roots + counts.nodes;
        let extents = counts.extent_leaves + counts.extent_indexes;
        if counts.entries != expected.entries
            || counts.entry_blocks != expected.entry_blocks
            || dirs != expected.directories
            || extents != expected.extents
        {
            return Err("virtual links disagree with the reference or ownership index".into());
        }
        let extra = dirs + extents;
        totals.link_blocks = extra;
        let subset = totals.subset() + extra;
        writeln!(stdout,"virtual_links=verified {key} edits={} entry_blocks={} checksum_only_dir_blocks={} directory_blocks={dirs} dirent_blocks={} dx_roots={} dx_nodes={} extent_leaves={} extent_indexes={} link_blocks={extra} combined_blocks={subset} combined_undo_blocks={} read_blocks={}",
            counts.entries,counts.entry_blocks,dirs-counts.entry_blocks,counts.directories,counts.roots,counts.nodes,
            counts.extent_leaves,counts.extent_indexes,subset-totals.initialized,self.reads()-start).map_err(crate::output::error)?;
        stdout.flush().map_err(crate::output::error)
    }
}

#[cfg(test)]
mod tests {
    use super::super::edits::Memory;
    use super::super::put;
    use super::*;
    use crate::image::crc;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn exchange_updates_each_reference_once() {
        let mut block = [0; 4096];
        let mut refs = Vec::new();
        for (off, old, name, len) in [
            (0, 13u32, b'a', 12),
            (12, 17, b'b', 12),
            (24, 13, b'c', 4060),
        ] {
            block[off..off + 4].copy_from_slice(&old.to_le_bytes());
            put(&mut block, off + 4, len);
            block[off + 6] = 1;
            block[off + 7] = 1;
            block[off + 8] = name;
            refs.push(Reference {
                dir: 2,
                block: 70,
                offset: off as u16,
                target: old,
                kind: Entry::Name,
                file_type: 1,
            });
        }
        block[4088..4092].copy_from_slice(&[12, 0, 0, 0xde]);
        refs.sort_unstable_by_key(|r| (r.target, r.offset));
        let mapping = BTreeMap::from([(13, 17), (17, 13)]);
        let edited = BTreeSet::from([70]);
        let mut changes = Memory {
            refs: &refs,
            assignments: &mapping,
            edited: &edited,
        };
        let original = block;
        assert_eq!(substitute(&mut block, 2, 70, &mut changes).unwrap(), 3);
        assert_eq!(
            [le(&block, 0), le(&block, 12), le(&block, 24)],
            [17, 13, 17]
        );
        let mut expected = original;
        expected[0] = 17;
        expected[12] = 13;
        expected[24] = 17;
        assert_eq!(block, expected);
        assert!(substitute(&mut block, 2, 70, &mut changes).is_err());
        assert!(substitute(&mut { original }, 3, 70, &mut changes).is_err());
        assert!(
            substitute(
                &mut { original },
                2,
                70,
                &mut Memory {
                    refs: &refs[..2],
                    ..changes
                }
            )
            .is_err()
        );
    }

    #[test]
    fn directory_and_dx_checksum_boundaries() {
        let mut leaf = [0; 4096];
        assert!(Format::directory(&leaf, false, 0).is_err());
        leaf[4088..4092].copy_from_slice(&[12, 0, 0, 0xde]);
        let format = Format::directory(&leaf, true, 1).unwrap();
        assert_eq!(format.checksum(&leaf, 55), crc(55, &leaf[..4084]));
        let mut node = [0; 4096];
        put(&mut node, 4, 4096);
        put(&mut node, 8, 510);
        put(&mut node, 10, 1);
        let format = Format::directory(&node, true, 1).unwrap();
        assert_eq!(format, Format::Node(16));
        let before = format.checksum(&node, 55);
        assert_eq!(before, crc(crc(55, &node[..16]), &[0; 8]));
        node[16] = 1;
        node[4095] = 2;
        assert_eq!(before, format.checksum(&node, 55));
        node[15] = 1;
        assert_ne!(before, format.checksum(&node, 55));
        for (offset, value) in [(8, 509), (10, 0), (10, 511), (4088, 1)] {
            let mut bad = node;
            put(&mut bad, offset, value);
            assert!(Format::directory(&bad, true, 1).is_err());
        }
        assert!(Format::directory(&node, true, 0).is_err());
        assert!(Format::directory(&node, false, 1).is_err());
    }

    #[test]
    fn extent_checksum_uses_capacity() {
        let mut node = [0; 4096];
        put(&mut node, 0, 0xf30a);
        put(&mut node, 2, 1);
        put(&mut node, 4, 40);
        let format = Format::extent(&node).unwrap();
        assert_eq!(format.tail(), 492);
        let sum = format.checksum(&node, 71);
        assert_eq!(sum, crc(71, &node[..492]));
        node[492] = 1;
        assert_eq!(sum, format.checksum(&node, 71));
        node[491] = 1;
        assert_ne!(sum, format.checksum(&node, 71));
        for (offset, value) in [(0, 0), (2, 41), (4, 0), (4, 341)] {
            let mut bad = node;
            put(&mut bad, offset, value);
            assert!(Format::extent(&bad).is_err());
        }
    }
}
