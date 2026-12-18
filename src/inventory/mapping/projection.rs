// SPDX-License-Identifier: GPL-2.0-only
//! Stream target metadata from immutable source blocks. No block writer.
mod dependencies;
mod edits;
mod order;
mod ranges;
mod reading;
mod replicas;
use super::{Header, Kind, Layout, Planner, Result};
use crate::inventory::external::{Index, Paged, Record, Rows};
use crate::{
    ffi::{Fs, crc32c},
    geometry::count,
    image::le,
    inventory::mark,
};
pub(crate) use edits::EDIT_RECORD;
use edits::External;
pub(super) use edits::{Expected, Memory};
use order::Entries;
pub(super) use order::{Order, Pair};
use reading::{Comparison, Reads};
use replicas::Writes;
use std::{
    fs::File,
    io::{self, Write},
};

type Block = [u8; 4096];
pub(crate) const PAIR_RECORD: usize = Pair::SIZE;
pub(crate) const RANGE_RECORD: usize = ranges::Run::SIZE;
const INODE_UNINIT: u16 = 1;
const BLOCK_UNINIT: u16 = 2;
const INODE_ZEROED: u16 = 4;

pub struct Reports {
    pub stats: bool,
    pub groups: bool,
    pub links: Option<bool>,
    pub writes: Option<bool>,
}

#[derive(Clone, Copy)]
struct Address<const K: u8>(u64);
impl<const K: u8> Record for Address<K> {
    const TAG: [u8; 4] = [b'A', b'D', b'R', K];
    const SIZE: usize = 8;
    fn encode(self, b: &mut [u8]) {
        b.copy_from_slice(&self.0.to_le_bytes());
    }
    fn decode(b: &[u8]) -> Result<Self> {
        Ok(Self(u64::from_le_bytes(b.try_into().unwrap())))
    }
}

struct OldTables {
    starts: Index<Address<b'T'>>,
    last: Index<Address<b'L'>>,
}
impl OldTables {
    const WIDTH: usize = Address::<b'T'>::PER_PAGE;
    fn push(&mut self, addr: u64) -> Result<()> {
        self.starts.append(Address(addr))?;
        if self.starts.len().is_multiple_of(Self::WIDTH) {
            self.last.append(Address(addr))?;
        }
        Ok(())
    }

    // One upper-level key per complete page. An incomplete final page
    // always follows the last key. The lower search touches at most one page.
    fn first_overlap(&self, start: u64, len: u64) -> Result<usize> {
        let page = self.last.partition(|a| a.0 + len <= start)?;
        let mut lo = page * Self::WIDTH;
        let mut hi = self.starts.len().min(lo + Self::WIDTH);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.starts.get(mid)?.0 + len <= start {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }
}

pub struct Source<'a> {
    file: &'a File,
    blocks: u64,
    gdt: Index<Address<b'G'>>,
    old_tables: OldTables,
    seed: u32,
    verbose: bool,
    links: Option<bool>,
    writes: Option<bool>,
    control: Option<u64>,
    pub(crate) journal: Option<crate::journal::Request>,
    stats: bool,
    io: Reads,
}

impl<'a> Source<'a> {
    pub fn new(
        file: &'a File,
        h: &Header,
        fs: &Fs,
        map: &super::Checked,
        reports: Reports,
        journal: Option<crate::journal::Request>,
    ) -> Result<Self> {
        if h.creator_os != 0 {
            return Err("virtual tables require Linux inode format".into());
        }
        let w = map.map.workspace.as_ref();
        let mut control = None;
        let mut old_tables = OldTables {
            starts: Index::temporary(w, 4)?,
            last: Index::temporary(w, 6)?,
        };
        let mut gdt = Index::temporary(w, 2)?;
        let mut primary = fs.primary_gdt(h.groups).peekable();
        // Physical ownership is already sorted. Reuse that ordering once
        // for every density, layout and policy before releasing libext2fs.
        for row in map.map.rows().iter() {
            let s = row?;
            if s.kind == Kind::Journal && s.logical == 0 {
                control = Some(s.start);
            }
            if s.kind == Kind::Table {
                old_tables.push(s.start)?;
            }
            while let Some(&block) = primary.peek() {
                if block >= s.end() {
                    break;
                }
                if block < s.start || s.kind != Kind::Gdt {
                    return Err(format!("unverified primary GDT at block {block}"));
                }
                gdt.append(Address(block))?;
                primary.next();
            }
        }
        if primary.next().is_some()
            || gdt.len() != h.groups.div_ceil(64) as usize
            || old_tables.starts.len() != h.groups as usize
        {
            return Err("incomplete projection address index".into());
        }
        old_tables.starts.seal()?;
        old_tables.last.seal()?;
        gdt.seal()?;
        Ok(Self {
            file,
            blocks: h.blocks,
            gdt,
            old_tables,
            seed: h.csum_seed,
            verbose: reports.groups,
            links: reports.links,
            writes: reports.writes,
            journal,
            control,
            stats: reports.stats,
            io: Reads::default(),
        })
    }
}

fn word(buf: &[u8], pos: usize) -> u16 {
    u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap())
}
fn put(buf: &mut [u8], pos: usize, value: u16) {
    buf[pos..pos + 2].copy_from_slice(&value.to_le_bytes());
}
fn set_pair(buf: &mut [u8], lo: usize, hi: usize, value: u32) {
    put(buf, lo, value as u16);
    put(buf, hi, (value >> 16) as u16);
}

// Offsets below follow the 64-byte ext4_group_desc on disk.
struct Descriptor([u8; 64]);
impl Descriptor {
    fn address(&self, off: usize) -> u64 {
        u64::from(le(&self.0, off)) | (u64::from(le(&self.0, off + 32)) << 32)
    }
    fn flags(&self) -> u16 {
        word(&self.0, 18)
    }
    fn checksum(&mut self, seed: u32, group: u32) -> u16 {
        let old = word(&self.0, 30);
        put(&mut self.0, 30, 0);
        let crc = crc32c(crc32c(seed, &group.to_le_bytes()), &self.0) as u16;
        put(&mut self.0, 30, old);
        crc
    }
    fn set_table(&mut self, address: u64) {
        self.0[8..12].copy_from_slice(&(address as u32).to_le_bytes());
        self.0[40..44].copy_from_slice(&((address >> 32) as u32).to_le_bytes());
    }
}

fn inode_checksum(seed: u32, number: u32, inode: &mut [u8], high: bool) -> u32 {
    let c = crc32c(crc32c(seed, &number.to_le_bytes()), &inode[100..104]);
    put(inode, 124, 0);
    if high {
        put(inode, 130, 0);
    }
    crc32c(c, inode)
}

fn rekey(seed: u32, old: u32, new: u32, inode: &mut [u8]) -> Result<()> {
    let extra = word(inode, 128);
    if extra > 128 || !extra.is_multiple_of(4) {
        return Err(format!("invalid extra_isize for inode {old}"));
    }
    let high = extra >= 4;
    let stored = word(inode, 124);
    let stored_hi = word(inode, 130);
    let before = inode_checksum(seed, old, inode, high);
    if stored != before as u16 || (high && stored_hi != (before >> 16) as u16) {
        return Err(format!("source inode checksum mismatch at {old}"));
    }
    let after = inode_checksum(seed, new, inode, high);
    put(inode, 124, after as u16);
    if high {
        put(inode, 130, (after >> 16) as u16);
    }
    Ok(())
}

#[derive(Default)]
struct Totals {
    free_inodes: u64,
    directories: u64,
    free_blocks: u64,
    rekeyed: u64,
    rebuilt: u64,
    rewritten: u64,
    initialized: u64,
    inode_maps: u64,
    block_maps: u64,
    descriptors: u64,
    gdt_blocks: u64,
    link_blocks: u64,
    writes: Writes,
}
impl Totals {
    fn subset(&self) -> u64 {
        self.rewritten + self.initialized + self.inode_maps + self.block_maps + self.gdt_blocks
    }
}

// Reconstruct physical ownership from the original spans excluding all old
// tables. Overlay the two table sets separately, splitting at group edges.
struct Physical<'a, I: Iterator<Item = u64>> {
    spans: Rows<'a>,
    cursor: usize,
    tables: std::iter::Peekable<I>,
    t: u64,
}

impl<'a, I: Iterator<Item = u64>> Physical<'a, I> {
    fn new(spans: Rows<'a>, tables: I, t: u64) -> Self {
        Self {
            spans,
            cursor: 0,
            tables: tables.peekable(),
            t,
        }
    }

    fn group(&mut self, base: u64, end: u64) -> Result<(Block, u64, bool, bool)> {
        let mut fixed = [0; 4096];
        let mut old = [0; 4096];
        let mut new = [0; 4096];
        mark(&mut fixed, (end - base) as usize, 32768);
        while self.cursor < self.spans.len() {
            let s = self.spans.get(self.cursor)?;
            if s.start >= end {
                break;
            }
            if s.end() > base {
                let bits = if s.kind == Kind::Table {
                    &mut old
                } else {
                    &mut fixed
                };
                mark(
                    bits,
                    s.start.saturating_sub(base) as usize,
                    (s.end().min(end) - base) as usize,
                );
            }
            // Keep a crossing range for the next physical group.
            if s.end() > end {
                break;
            }
            self.cursor += 1;
        }
        let mut length = 0;
        while let Some(&x) = self.tables.peek() {
            if x >= end {
                break;
            }
            if x + self.t > base {
                let a = x.max(base);
                let b = (x + self.t).min(end);
                mark(&mut new, (a - base) as usize, (b - base) as usize);
                length += b - a;
            }
            if x + self.t > end {
                break;
            }
            self.tables.next();
        }
        let free = 32768 - count(&fixed);
        for (byte, &mask) in fixed.iter_mut().zip(&new) {
            *byte |= mask;
        }
        let remaining = 32768 - count(&fixed);
        if remaining + length != free {
            return Err(format!("virtual table overlap near block {base}"));
        }
        Ok((fixed, remaining, old != new, length != 0))
    }
}

// Reuse a single source block during sequential runs of up to 16 records.
struct Reader<'a> {
    source: &'a Source<'a>,
    layout: Layout<'a>,
    block: u64,
    buf: Block,
}

impl Reader<'_> {
    fn copy(&mut self, old: u32, new: u32, record: &mut [u8]) -> Result<bool> {
        let slot = self.layout.slot(old);
        if self.block != slot / 16 {
            self.block = slot / 16;
            self.source
                .read(self.block, &mut self.buf, &self.source.io.inode)?;
        }
        let offset = (slot % 16) as usize * 256;
        record.copy_from_slice(&self.buf[offset..offset + 256]);
        if old != new {
            rekey(self.source.seed, old, new, record)?;
        }
        Ok(word(record, 0) & 0xf000 == 0x4000)
    }
}

struct Logical {
    bits: Block,
    dirs: u32,
    free: u32,
    unused: u32,
    table_crc: u32,
}

impl Reader<'_> {
    fn table(
        &mut self,
        group: u32,
        target: Layout<'_>,
        entries: &Entries<'_>,
        comparison: &mut Comparison,
        totals: &mut Totals,
    ) -> Result<Logical> {
        let base = group * target.p;
        let start = target.tables[group as usize];
        let mut bits = [0; 4096];
        mark(&mut bits, target.p as usize, 32768);
        let mut dirs = 0;
        let mut index = 0;
        let mut table_crc = !0;
        let old_len = u64::from(self.layout.p / 16);
        let old_tables = &self.source.old_tables.starts;
        let mut old_pos = self.source.old_tables.first_overlap(start, old_len)?;
        for b in 0..target.p / 16 {
            let mut out = [0; 4096];
            let end = base + (b + 1) * 16;
            let mut until = target.p / 16;
            while let Some(Pair { new, old }) = entries.get(index)? {
                if new > end {
                    until = (new - 1 - base) / 16;
                    break;
                }
                if new <= end - 16 {
                    return Err(format!("invalid assignment order for {new}"));
                }
                let bit = (new - base - 1) as usize;
                if bits[bit / 8] & (1 << (bit % 8)) != 0 {
                    return Err(format!("duplicate virtual inode {new}"));
                }
                bits[bit / 8] |= 1 << (bit % 8);
                let offset = (bit % 16) * 256;
                dirs += u32::from(self.copy(old, new, &mut out[offset..offset + 256])?);
                totals.rekeyed += u64::from(old != new);
                index += 1;
            }
            if self.source.verbose {
                table_crc = crc32c(table_crc, &out);
            }
            let block = start + u64::from(b);
            while old_pos < old_tables.len() && old_tables.get(old_pos)?.0 + old_len <= block {
                old_pos += 1;
            }
            if old_pos < old_tables.len() && old_tables.get(old_pos)?.0 <= block {
                let before = if self.block == block {
                    &self.buf
                } else {
                    let old_end = old_tables.get(old_pos)?.0 + old_len;
                    comparison.read(
                        self.source,
                        block,
                        old_end.min(start + u64::from(until)),
                        self.block,
                    )?
                };
                if before != &out {
                    totals.rewritten += 1;
                    totals.writes.record(block, Kind::Table, true, &out)?;
                }
            } else {
                // Newly allocated blocks are always initialized. Do not read free data.
                totals.initialized += 1;
                totals.writes.record(block, Kind::Table, false, &out)?;
            }
        }
        if index != entries.len()
            || count(&bits[..target.p as usize / 8]) != entries.len() as u64
            || bits[target.p as usize / 8..].iter().any(|&v| v != 0xff)
        {
            return Err(format!("virtual inode bitmap mismatch in group {group}"));
        }
        let high = entries.high;
        Ok(Logical {
            bits,
            dirs,
            free: target.p - index as u32,
            unused: target.p - high,
            table_crc,
        })
    }
}

impl Source<'_> {
    pub(super) fn build(
        &self,
        p: &Planner<'_>,
        layout: Layout<'_>,
        dest: &[u32],
        key: &str,
        changes: Memory<'_>,
        expected: Expected,
    ) -> Result<crate::journal::Fit> {
        let order = Order::memory(&p.numbers, dest, changes.assignments.len() as u64)?;
        let mut tables = layout.tables.to_vec();
        tables.sort_unstable();
        let mut totals = self.build_tables(p, layout, order, tables.iter().copied(), key)?;
        #[cfg(any(test, feature = "converter"))]
        {
            if totals.writes.sample.streaming == Some(true) {
                for (&a, &b) in changes.assignments {
                    totals.writes.sample.pair(a, b)?;
                }
            } else if totals.writes.sample.capture_rows() {
                totals
                    .writes
                    .sample
                    .assignments
                    .clone_from(changes.assignments);
            }
        }
        if let Some(verbose) = self.links {
            self.build_links(p, changes, expected, key, verbose, &mut totals)?;
        }
        let fit = if self.writes.is_some() {
            self.finish_writes(p, layout, key, totals, tables.into_iter())?
        } else {
            crate::journal::Fit::Other
        };
        self.report_io(key)?;
        Ok(fit)
    }

    pub(super) fn build_external(
        &self,
        p: &Planner<'_>,
        layout: Layout<'_>,
        key: &str,
        order: Order<'_>,
        state: (&Paged<u32>, &super::radix::Slots<'_>),
        expected: Expected,
    ) -> Result<crate::journal::Fit> {
        let (dest, slots) = state;
        crate::output::plan_phase("plan_tables")?;
        let mut totals = self.build_tables(p, layout, order, slots.tables(), key)?;
        // The sorted table assignments are released before sorting edits.
        if let Some(verbose) = self.links {
            crate::output::plan_phase("plan_links")?;
            let disk = p.disk.as_ref().ok_or("missing disk assignment index")?;
            #[cfg(any(test, feature = "converter"))]
            if crate::sample::capturing(key) {
                disk.capture_moves(dest, &mut totals.writes.sample)?;
            }
            let changes = External::new(disk, dest, expected.entries)?;
            self.build_links(p, changes, expected, key, verbose, &mut totals)?;
        }
        crate::output::plan_phase("plan_writes")?;
        let fit = if self.writes.is_some() {
            self.finish_writes(p, layout, key, totals, slots.tables())?
        } else {
            crate::journal::Fit::Other
        };
        self.report_io(key)?;
        Ok(fit)
    }

    fn build_tables(
        &self,
        p: &Planner<'_>,
        layout: Layout<'_>,
        mut order: Order<'_>,
        tables: impl Iterator<Item = u64>,
        key: &str,
    ) -> Result<Totals> {
        let h = p.h;
        let change = layout.p != h.ipg || order.moves != 0 || layout.tables != p.original;
        let mut totals = Totals {
            writes: Writes::new(self, p, change)?,
            ..Totals::default()
        };
        #[cfg(any(test, feature = "converter"))]
        if crate::journal::merge::streaming() {
            totals.writes.sample.streaming = Some(crate::sample::capturing(key));
        }
        #[cfg(any(test, e4gr_v6))]
        {
            totals.writes.sample.feed = crate::sample::feed::selected(key);
        }
        let mut reader = Reader {
            source: self,
            layout: p.original(),
            block: u64::MAX,
            buf: [0; 4096],
        };
        let mut comparison = Comparison::new();
        let mut descriptors = [0; 4096];
        let mut original_gdt = [0; 4096];
        let mut dirty_gdt = false;
        let mut before = [0; 4096];
        let mut stdout = io::BufWriter::new(crate::output::stdout()?);
        let reads = self.reads();
        let t = u64::from(layout.p / 16);
        let mut physical = Physical::new(p.map.map.rows(), tables, t);
        for g in 0..h.groups {
            let gdt = self.gdt.get(g as usize / 64)?.0;
            if g % 64 == 0 {
                self.read(gdt, &mut descriptors, &self.io.primary)?;
                if self.writes.is_some() {
                    original_gdt = descriptors;
                }
                dirty_gdt = false;
            }
            let offset = (g % 64) as usize * 64;
            let source = &descriptors[offset..offset + 64];
            let mut d = Descriptor(source.try_into().unwrap());
            if d.checksum(self.seed, g) != word(source, 30)
                || d.address(8) != p.original[g as usize]
            {
                return Err(format!("group {g}: primary descriptor mismatch"));
            }

            let limit = (g + 1) * layout.p;
            let entries = order.group(limit - layout.p, limit)?;
            // scan::scan checked every original free count against its inode
            // bitmap. A group can lose entries without receiving a moved one.
            let previous = h
                .ipg
                .checked_sub(u32::from(word(source, 14)))
                .ok_or("invalid original free count")?;
            let rebuild = layout.p != h.ipg
                || previous as usize != entries.len()
                || entries.changed
                || layout.tables[g as usize] != d.address(8);
            let mut flags = d.flags();
            let digests = if rebuild {
                let logical = reader.table(g, layout, &entries, &mut comparison, &mut totals)?;
                let imap = d.address(4);
                let changed = if flags & INODE_UNINIT != 0 {
                    true
                } else {
                    self.read(imap, &mut before, &self.io.imap)?;
                    before != logical.bits
                };
                if changed {
                    totals.inode_maps += 1;
                    totals
                        .writes
                        .record(imap, Kind::InodeBitmap, true, &logical.bits)?;
                }
                totals.rebuilt += 1;
                flags = (flags & !INODE_UNINIT) | INODE_ZEROED;
                d.set_table(layout.tables[g as usize]);
                set_pair(&mut d.0, 14, 46, logical.free);
                set_pair(&mut d.0, 16, 48, logical.dirs);
                set_pair(&mut d.0, 28, 50, logical.unused);
                set_pair(
                    &mut d.0,
                    26,
                    58,
                    crc32c(self.seed, &logical.bits[..layout.p as usize / 8]),
                );
                self.verbose
                    .then(|| (logical.table_crc, crc32c(!0, &logical.bits)))
            } else {
                None
            };

            let base = u64::from(g) * u64::from(h.bpg);
            let end = (base + u64::from(h.bpg)).min(h.blocks);
            let (blocks, free, changed, has_new) = physical.group(base, end)?;
            // A new logical owner may need an explicit bitmap even when
            // adjacent tables still cover exactly the same physical set.
            let materialize =
                changed || (flags & BLOCK_UNINIT != 0 && layout.p != h.ipg && has_new);
            if materialize {
                flags &= !BLOCK_UNINIT;
                set_pair(&mut d.0, 12, 44, free as u32);
                set_pair(
                    &mut d.0,
                    24,
                    56,
                    crc32c(self.seed, &blocks[..h.bpg as usize / 8]),
                );
                totals.block_maps += 1;
                totals
                    .writes
                    .record(d.address(0), Kind::BlockBitmap, true, &blocks)?;
            }
            put(&mut d.0, 18, flags);
            let crc = d.checksum(self.seed, g);
            put(&mut d.0, 30, crc);
            if d.0 != source {
                totals.descriptors += 1;
                if !dirty_gdt {
                    totals.gdt_blocks += 1;
                    dirty_gdt = true;
                }
                descriptors[offset..offset + 64].copy_from_slice(&d.0);
            }
            if self.writes.is_some() && (g % 64 == 63 || g + 1 == h.groups) {
                totals
                    .writes
                    .gdt(self, g, (&original_gdt, &descriptors), key, &mut stdout)?;
            }
            let free_inodes = word(&d.0, 14);
            let dirs = word(&d.0, 16);
            let unused = word(&d.0, 28);
            if u64::from(word(&d.0, 12)) != free
                || u32::from(free_inodes) + entries.len() as u32 != layout.p
                || unused > free_inodes
                || entries.high > layout.p - u32::from(unused)
            {
                return Err(format!("invalid virtual counters in group {g}"));
            }
            totals.free_inodes += u64::from(free_inodes);
            totals.free_blocks += free;
            totals.directories += u64::from(dirs);
            if self.verbose {
                let digest =
                    |x: Option<u32>| x.map_or_else(|| "preserved".into(), |v| format!("{v:08x}"));
                writeln!(stdout,"virtual_group {key} group={g} gdt={gdt} table={} table_crc32c={} inode_bitmap={} block_bitmap={} free_inodes={free_inodes} directories={dirs} unused={unused} free_blocks={free} flags={flags} inode_csum={:04x}{:04x} block_csum={:04x}{:04x} desc_csum={crc:04x} desc_crc32c={:08x} imap_crc32c={} bmap_crc32c={}",
                    d.address(8),digest(digests.map(|x|x.0)),d.address(4),d.address(0),
                    word(&d.0,58),word(&d.0,26),word(&d.0,56),word(&d.0,24),crc32c(!0,&d.0),
                    digest(digests.map(|x|x.1)), digest(materialize.then(||crc32c(!0,&blocks)))).map_err(crate::output::error)?;
            }
        }
        let groups = u64::from(h.groups);
        let capacity = groups * u64::from(layout.p);
        let used = groups * u64::from(h.ipg) - u64::from(h.free_inodes);
        if !order.complete(used)
            || physical.cursor != physical.spans.len()
            || physical.tables.next().is_some()
            || totals.free_inodes + used != capacity
            || totals.directories != p.map.map.dirs
            || totals.free_blocks + groups * t != h.free_blocks + groups * u64::from(h.ipg / 16)
            || totals.rekeyed != order.moves
        {
            return Err("virtual totals disagree with inventory or mapping".into());
        }
        let subset = totals.subset();
        writeln!(stdout,"virtual_tables=verified {key} rebuilt_groups={} free_inodes={} directories={} free_blocks={} rekeyed={} rewritten_table_blocks={} new_table_blocks={} inode_bitmap_writes={} block_bitmap_writes={} changed_descriptors={} primary_gdt_writes={} subset_blocks={subset} subset_undo_blocks={} read_blocks={}",
            totals.rebuilt,totals.free_inodes,totals.directories,totals.free_blocks,totals.rekeyed,
            totals.rewritten,totals.initialized,totals.inode_maps,totals.block_maps,totals.descriptors,totals.gdt_blocks,
            subset-totals.initialized,self.reads()-reads).map_err(crate::output::error)?;
        stdout.flush().map_err(crate::output::error)?;
        Ok(totals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::crc;
    use crate::inventory::Span;

    #[test]
    fn inode_generation_and_checksum_width() {
        for extra in [0, 4, 32, 128] {
            let mut raw = [0x5a; 256];
            put(&mut raw, 128, extra);
            put(&mut raw, 124, 0);
            if extra != 0 {
                put(&mut raw, 130, 0);
            }
            let plain = raw;
            let expected =
                |i: u32| crc(crc(crc(0x1234, &i.to_le_bytes()), &plain[100..104]), &plain);
            let make = |i| {
                let mut record = plain;
                let c = expected(i);
                put(&mut record, 124, c as u16);
                if extra != 0 {
                    put(&mut record, 130, (c >> 16) as u16);
                }
                record
            };
            let mut record = make(8193);
            rekey(0x1234, 8193, 30, &mut record).unwrap();
            assert_eq!(record, make(30));
            for corrupt in [100, 124, 130, 255] {
                let mut bad = make(8193);
                bad[corrupt] ^= 1;
                assert!(rekey(0x1234, 8193, 30, &mut bad).is_err());
            }
        }
    }

    #[test]
    fn physical_boundaries_and_same_free_count() {
        let spans = [
            Span::new(4, 4, Kind::Table, 1),
            Span::new(10, 1, Kind::File, 22),
        ];
        let mut stream = Physical::new(Rows::new(&spans, None), [6].into_iter(), 4);
        let (left, _, changed, has_new) = stream.group(0, 8).unwrap();
        assert!(has_new);
        assert_eq!(left[0], 0xc0);
        assert!(changed);
        let (right, free, _, has_new) = stream.group(8, 14).unwrap();
        assert!(has_new);
        let physical = |spans: &[Span], tables: &[u64], t, base, end| {
            Physical::new(Rows::new(spans, None), tables.iter().copied(), t).group(base, end)
        };
        assert_eq!(right[0], 0xc7);
        assert_eq!(free, 3);
        assert!(right[1..].iter().all(|&b| b == 255));
        assert_eq!(physical(&spans, &[0], 4, 0, 8).unwrap().1, 4);
        assert!(physical(&spans, &[0], 4, 0, 8).unwrap().2);
        assert!(!physical(&spans, &[4], 4, 0, 8).unwrap().2);
        assert!(physical(&spans, &[8], 4, 8, 14).is_err());
        assert!(physical(&spans, &[2, 3], 4, 0, 8).is_err());
    }

    #[test]
    fn old_table_overlap_at_page_edges() {
        let w = crate::inventory::external::Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        for n in [509, 510, 511, 1020, 1021] {
            let mut index = OldTables {
                starts: Index::temporary(Some(&w), 1).unwrap(),
                last: Index::temporary(Some(&w), 1).unwrap(),
            };
            let starts: Vec<_> = (0..n).map(|i| (1u64 << 35) + 8 * i).collect();
            for &a in &starts {
                index.push(a).unwrap();
            }
            index.starts.seal().unwrap();
            index.last.seal().unwrap();
            for a in starts.iter().rev() {
                for x in [a - 1, *a, a + 3, a + 4, a + 7] {
                    assert_eq!(
                        index.first_overlap(x, 4).unwrap(),
                        starts.partition_point(|&b| b + 4 <= x)
                    );
                }
            }
        }
    }
    #[test]
    fn high_table_address_and_group_checksum() {
        let mut d = Descriptor([0; 64]);
        d.set_table(0x12_3456_789a);
        assert_eq!(le(&d.0, 8), 0x3456_789a);
        assert_eq!(le(&d.0, 40), 0x12);
        let want = crc(crc(99, &64u32.to_le_bytes()), &d.0) as u16;
        put(&mut d.0, 30, 0x1234);
        assert_eq!(d.checksum(99, 64), want);
        assert_eq!(word(&d.0, 30), 0x1234);
    }
}
