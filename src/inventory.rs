// SPDX-License-Identifier: GPL-2.0-only
//! Physical ownership for the non-bigalloc profile. Claims are sorted once.
//! Shared xattr references stay in the map, but consume one physical block.
#![forbid(unsafe_code)]
pub(crate) mod estimate;
pub(crate) mod external;
use external::{Rows, Runs};
#[cfg(any(test, feature = "converter"))]
pub(crate) mod bounded;
mod links;
pub mod manifest;
pub mod mapping;
#[cfg(any(test, feature = "converter"))]
pub(crate) mod proof;
use crate::{
    Result,
    ffi::{Fs, Group, Inode},
    geometry::{BLOCK, count},
    image::Header,
};
use std::io::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum Kind {
    Super,
    Gdt,
    ReservedGdt,
    BlockBitmap,
    InodeBitmap,
    Table,
    ResizeIndex,
    Journal,
    Orphan,
    Directory,
    File,
    Unwritten,
    Symlink,
    ExtentNode,
    Xattr,
}
impl Kind {
    fn group_owned(self) -> bool {
        matches!(
            self,
            Self::Super
                | Self::Gdt
                | Self::ReservedGdt
                | Self::BlockBitmap
                | Self::InodeBitmap
                | Self::Table
        )
    }
    fn label(self) -> &'static str {
        match self {
            Self::Super => "super",
            Self::Gdt => "gdt",
            Self::ReservedGdt => "reserved_gdt",
            Self::BlockBitmap => "block_bitmap",
            Self::InodeBitmap => "inode_bitmap",
            Self::Table => "inode_table",
            Self::ResizeIndex => "resize_index",
            Self::Journal => "journal",
            Self::Orphan => "orphan_file",
            Self::Directory => "directory",
            Self::File => "file",
            Self::Unwritten => "unwritten",
            Self::Symlink => "symlink",
            Self::ExtentNode => "extent_node",
            Self::Xattr => "xattr",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Span {
    start: u64,
    len: u32,
    owner: u32,
    logical: u32,
    // Xattr reference count, or file blocks intersecting the file size.
    count: u16,
    kind: Kind,
    first_data: bool,
}
impl Span {
    fn key(&self) -> (u64, Kind, u32) {
        (self.start, self.kind, self.owner)
    }
    fn new(start: u64, len: u32, kind: Kind, owner: u32) -> Self {
        Self {
            start,
            len,
            kind,
            owner,
            logical: 0,
            count: 1,
            first_data: false,
        }
    }
    fn end(&self) -> u64 {
        self.start + u64::from(self.len)
    }
}

const MAX_GROWTH: usize = 1 << 20;

struct Budget {
    limit: usize,
    used: usize,
}
impl Budget {
    fn growth(&self, n: usize, unit: usize) -> usize {
        n.clamp(16, MAX_GROWTH).min((self.limit - self.used) / unit)
    }

    fn push<T>(&mut self, rows: &mut Vec<T>, row: T) -> Result<()> {
        let n = rows.len();
        if n == rows.capacity() {
            let extra = self.growth(n, size_of::<T>());
            if extra == 0 {
                return Err(format!(
                    "inventory index memory limit reached at {} bytes",
                    self.used
                ));
            }
            rows.try_reserve_exact(extra)
                .map_err(|_| format!("cannot grow inventory index at {} bytes", self.used))?;
            let more = (rows.capacity() - n) * size_of::<T>();
            if more > self.limit - self.used {
                return Err("inventory index memory limit exceeded".into());
            }
            self.used += more;
        }
        rows.push(row);
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Census {
    pub claims: u64,
    pub fixed: u64,
    pub directory_blocks: u64,
    pub references: u64,
    pub extent_nodes: u64,
    pub bodies: u64,
}

// Candidate-only pass. No per-inode or file extent index survives the
// visitor. The resize inode still needs its bounded GDT copy list.
struct Guard {
    ranges: Vec<std::ops::Range<u64>>,
    control: Option<u64>,
    counts: Census,
}

pub struct Inventory {
    #[cfg(any(test, feature = "converter"))]
    capture: Option<bounded::Window>,
    guard: Option<Guard>,
    estimate: Option<estimate::Estimate>,
    spans: Vec<Span>,
    runs: Option<Runs<Span>>,
    workspace: Option<external::Workspace>,
    disk_refs: Option<external::Paged<Reference>>,
    blocks: u64,
    budget: Budget,
    links: links::Links,
    objects: u64,
    expected_refs: u64,
    dirs: u64,
    fast_symlinks: u64,
}

#[derive(Default)]
struct Totals {
    used: u64,
    holes: u64,
    largest: u64,
    shared: u64,
    uninit: u32,
    by_kind: std::collections::BTreeMap<Kind, u64>,
}
impl Totals {
    fn free(&mut self, len: u64) {
        if len > 0 {
            self.holes += 1;
            self.largest = self.largest.max(len);
        }
    }
}

pub struct Checked {
    map: Inventory,
    totals: Totals,
    references: Vec<Reference>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Entry {
    Name,
    Dot,
    Parent,
}

#[derive(Clone, Copy)]
struct Reference {
    block: u64,
    dir: u32,
    target: u32,
    offset: u16,
    kind: Entry,
    file_type: u8,
}

impl Inventory {
    pub fn new(blocks: u64, limit: Option<usize>) -> Self {
        Self {
            #[cfg(any(test, feature = "converter"))]
            capture: None,
            guard: None,
            estimate: None,
            spans: Vec::new(),
            runs: None,
            workspace: None,
            disk_refs: None,
            blocks,
            budget: Budget {
                limit: limit.unwrap_or(usize::MAX),
                used: 0,
            },
            links: links::Links::default(),
            objects: 0,
            expected_refs: 0,
            dirs: 0,
            fast_symlinks: 0,
        }
    }

    pub fn external(
        blocks: u64,
        limit: Option<usize>,
        path: &std::path::Path,
        survey: bool,
    ) -> Result<Self> {
        let dir = crate::ffi::index_dir(path)?;
        let mut map = Self::new(blocks, limit);
        let runs = Runs::new(&dir, map.budget.limit, &mut map.spans)?;
        map.budget.used = runs.budget();
        map.runs = Some(runs);
        map.links = links::Links::external(&dir)?;
        let workspace = external::Workspace::new(dir, map.budget.used);
        if survey {
            workspace.enable_survey();
        }
        map.workspace = Some(workspace);
        Ok(map)
    }
    fn rows(&self) -> Rows<'_> {
        Rows::new(&self.spans, self.runs.as_ref())
    }

    pub(crate) fn check_reservation(
        fs: &mut Fs,
        h: &Header,
        mut ranges: Vec<std::ops::Range<u64>>,
        choices: &mut [crate::geometry::Candidate],
    ) -> Result<(u64, Census, crate::scan::Summary)> {
        ranges.sort_unstable_by_key(|r| r.start);
        if ranges.is_empty()
            || ranges.iter().any(|r| r.is_empty() || r.end > h.blocks)
            || ranges.windows(2).any(|w| w[0].end > w[1].start)
        {
            return Err("invalid bootstrap ranges".into());
        }
        let mut map = Self::guarded(h.blocks, ranges);
        let summary = map.guarded_scan(fs, h, choices)?;
        let mut guard = map.guard.unwrap();
        guard.counts.references = map.expected_refs;
        Ok((
            guard.control.ok_or("missing journal control block")?,
            guard.counts,
            summary,
        ))
    }

    fn guarded(blocks: u64, ranges: Vec<std::ops::Range<u64>>) -> Self {
        let mut map = Self::new(blocks, Some(1025 * size_of::<Span>()));
        map.guard = Some(Guard {
            ranges,
            control: None,
            counts: Census::default(),
        });
        map
    }

    fn guarded_scan(
        &mut self,
        fs: &mut Fs,
        h: &Header,
        choices: &mut [crate::geometry::Candidate],
    ) -> Result<crate::scan::Summary> {
        let summary = crate::scan::scan(fs, h, choices, Some(self))?;
        if let Some(inode) = self.resize_root(fs, h)? {
            // Reserved GDT spans arrive in group order.
            Self::resize(self.rows(), fs, inode)?;
        }
        Ok(summary)
    }

    fn add(&mut self, s: Span) -> Result<()> {
        if s.len == 0
            || s.start >= self.blocks
            || u64::from(s.len) > self.blocks - s.start
            || (s.start == 0 && s.kind != Kind::Super)
        {
            return Err(format!("invalid physical range {s:?}"));
        }
        #[cfg(any(test, feature = "converter"))]
        if let Some(capture) = &mut self.capture {
            return capture.push(s);
        }
        if let Some(estimate) = &mut self.estimate {
            estimate.span(s)?;
        }
        if let Some(guard) = &mut self.guard {
            let c = &mut guard.counts;
            c.claims += 1;
            match s.kind {
                Kind::Super | Kind::Gdt | Kind::BlockBitmap | Kind::InodeBitmap => {
                    c.fixed += u64::from(s.len);
                }
                Kind::ExtentNode => c.extent_nodes += 1,
                Kind::Directory => {
                    c.directory_blocks += u64::from(s.len);
                    c.bodies += 1;
                }
                Kind::File | Kind::Symlink => c.bodies += 1,
                _ => (),
            }
            // Do not let repeated claims on a damaged image inflate the
            // arithmetic beyond the validated volume geometry.
            if c.directory_blocks > self.blocks || c.extent_nodes > self.blocks {
                return Err("bootstrap ownership exceeds volume".into());
            }
            let i = guard.ranges.partition_point(|r| r.end <= s.start);
            if let Some(r) = guard.ranges.get(i)
                && r.start < s.end()
            {
                return Err(format!(
                    "bootstrap overlap at block {} with {} owner {}",
                    r.start.max(s.start),
                    s.kind.label(),
                    s.owner
                ));
            }
            if s.kind == Kind::Journal && s.logical == 0 {
                guard.control = Some(s.start);
            }
            if s.kind != Kind::ReservedGdt {
                return Ok(());
            }
        }
        match &mut self.runs {
            Some(r) => r.push(&mut self.spans, s),
            None => self.budget.push(&mut self.spans, s),
        }
    }

    pub fn group(&mut self, fs: &mut Fs, h: &Header, g: u32, d: &Group, bits: &[u8]) -> Result<()> {
        let start = u64::from(g) * u64::from(h.bpg);
        if d.has_super != 0 {
            self.add(Span::new(start, 1, Kind::Super, g))?;
        }
        let gdt = d
            .prefix
            .checked_sub(d.has_super + d.reserved_gdt)
            .ok_or_else(|| format!("group {g}: inconsistent GDT reservation"))?;
        if gdt > 0 {
            self.add(Span::new(start + u64::from(d.has_super), gdt, Kind::Gdt, g))?;
        }
        if d.reserved_gdt > 0 {
            if h.flags[0] & 16 == 0 {
                return Err("reserved GDT without resize_inode".into());
            }
            self.add(Span::new(
                start + 1 + u64::from(gdt),
                d.reserved_gdt,
                Kind::ReservedGdt,
                g,
            ))?;
        }
        self.add(Span::new(d.block_map, 1, Kind::BlockBitmap, g))?;
        self.add(Span::new(d.inode_map, 1, Kind::InodeBitmap, g))?;
        self.add(Span::new(d.table, h.ipg / 16, Kind::Table, g))?;
        let before = self.dirs;
        for (byte, &mask) in bits.iter().enumerate() {
            let mut active = mask;
            while active != 0 {
                let ino = g * h.ipg + byte as u32 * 8 + active.trailing_zeros() + 1;
                active &= active - 1;
                if ino == 2 || ino == 8 || ino >= 11 {
                    self.object(fs, h, ino)?;
                }
            }
        }
        if self.dirs - before != u64::from(d.directories) {
            return Err(format!("group {g}: directory count mismatch"));
        }
        Ok(())
    }

    fn object(&mut self, fs: &mut Fs, h: &Header, ino: u32) -> Result<()> {
        let i = fs.details(ino)?;
        self.objects += 1;
        if i.links == 0 || i.flags & (0x10000000 | 0x00200000 | 0x00100000 | 0x800) != 0 {
            return Err(format!(
                "inode {ino}: invalid links or unsupported inode flags {:#x}",
                i.flags
            ));
        }
        let visible = ino != 8 && ino != h.orphan;
        if visible {
            // Every directory contributes . and .. and, except for root,
            // one name in its parent. dir_nlink may set i_links_count to 1.
            // Other objects contribute exactly one reference per hard link.
            self.expected_refs += if i.mode & 0xf000 == 0x4000 {
                2 + u64::from(ino != 2)
            } else {
                u64::from(i.links)
            };
        }
        if let Some(estimate) = &mut self.estimate {
            estimate.allocated(ino);
            if visible {
                estimate.object(i.mode, i.links)?;
            }
        }
        let register = self.guard.is_none() && visible;
        #[cfg(any(test, feature = "converter"))]
        let register = register && self.capture.as_ref().is_none_or(|w| w.collect_links);
        if register {
            self.links
                .register(ino, i.mode, i.links, &mut self.budget)?;
        }
        let mut charged = 0u64;
        if i.xattr != 0 {
            let mut x = Span::new(i.xattr, 1, Kind::Xattr, ino);
            x.count = fs.xattr(ino, i.xattr)? as u16;
            self.add(x)?;
            charged += 1;
        }
        let kind = match i.mode & 0xf000 {
            0x4000 => {
                self.dirs += 1;
                Some(Kind::Directory)
            }
            0x8000 if ino == 8 => Some(Kind::Journal),
            0x8000 if ino == h.orphan => Some(Kind::Orphan),
            0x8000 => Some(Kind::File),
            0xa000 if i.fast_symlink != 0 => {
                self.fast_symlinks += 1;
                None
            }
            0xa000 => Some(Kind::Symlink),
            0x1000 | 0x2000 | 0x6000 | 0xc000 => None, // FIFO, device, socket
            _ => return Err(format!("inode {ino}: unexpected mode {:#x}", i.mode)),
        };
        if let Some(kind) = kind {
            if i.flags & 0x80000 == 0 {
                return Err(format!("inode {ino}: non-extent addressing is unsupported"));
            }
            let mut next = 0;
            let mut first_data = true;
            fs.for_extents(ino, |e| {
                let logical = u32::try_from(e.logical)
                    .map_err(|_| format!("inode {ino}: logical extent overflow"))?;
                let mut span = match e.flags {
                    0 => Span::new(e.physical, 1, Kind::ExtentNode, ino),
                    1 | 3 => {
                        let end = e.logical + u64::from(e.len);
                        if e.len == 0
                            || end > 1u64 << 32
                            || e.logical < next
                            || (kind != Kind::File && (e.logical != next || e.flags == 3))
                        {
                            return Err(format!(
                                "inode {ino}: invalid extent at logical block {logical}"
                            ));
                        }
                        next = end;
                        Span::new(
                            e.physical,
                            e.len,
                            if e.flags == 3 { Kind::Unwritten } else { kind },
                            ino,
                        )
                    }
                    _ => {
                        return Err(format!(
                            "inode {ino}: unexpected extent flags {:#x}",
                            e.flags
                        ));
                    }
                };
                span.logical = logical;
                if span.kind == Kind::File {
                    let left = i.size.div_ceil(BLOCK).saturating_sub(e.logical);
                    span.count = u16::try_from(left.min(u64::from(span.len)))
                        .map_err(|_| "invalid file extent length")?;
                    span.first_data = first_data && span.count > 0;
                    first_data &= span.count == 0;
                }
                charged += u64::from(span.len);
                self.add(span)
            })?;
            if kind != Kind::File && next != i.size.div_ceil(BLOCK) {
                return Err(format!("inode {ino}: incomplete {} coverage", kind.label()));
            }
        } else if i.flags & 0x80000 != 0 {
            return Err(format!("inode {ino}: unexpected extent tree"));
        }
        check_charge(ino, &i, charged)
    }

    // The DIND block is unique. Its indirect blocks and their targets
    // are the primary and backup GDT reservations already claimed above.
    fn resize_root(&mut self, fs: &mut Fs, h: &Header) -> Result<Option<Inode>> {
        if h.flags[0] & 16 == 0 {
            return Ok(None);
        }
        let inode = fs.details(7)?;
        if inode.dind == 0 || inode.flags & 0x80000 != 0 || inode.xattr != 0 {
            return Err("unsupported resize inode layout".into());
        }
        let root = u64::from(inode.dind);
        self.add(Span::new(root, 1, Kind::ResizeIndex, 7))?;
        Ok(Some(inode))
    }

    fn resize(rows: Rows<'_>, fs: &mut Fs, inode: Inode) -> Result<()> {
        let mut dind = fs.pointers(u64::from(inode.dind))?;
        let mut reserves = rows
            .iter()
            .filter(|s| !matches!(s, Ok(s) if s.kind != Kind::ReservedGdt));
        let mut charged = 1;
        if let Some(primary) = reserves.next().transpose()? {
            if primary.owner != 0 || primary.len > 1024 {
                return Err("invalid primary GDT reserve".into());
            }
            let copies = reserves.take(1025).collect::<Result<Vec<_>>>()?;
            if copies.len() > 1024 || copies.iter().any(|s| s.len != primary.len) {
                return Err("inconsistent GDT reserve copies".into());
            }
            for b in 0..u64::from(primary.len) {
                let addr = primary.start + b;
                let slot = ((addr - 1) % 1024) as usize;
                if u64::from(dind[slot]) != addr {
                    return Err(format!(
                        "resize inode: expected GDT block {addr} in slot {slot}"
                    ));
                }
                dind[slot] = 0;
                let pointers = fs.pointers(addr)?;
                for (idx, &ptr) in pointers.iter().enumerate() {
                    let want = copies.get(idx).map_or(0, |s| s.start + b);
                    if u64::from(ptr) != want {
                        return Err(format!("resize inode: invalid GDT copy at {addr}:{idx}"));
                    }
                }
                charged += 1 + copies.len() as u64;
            }
        }
        if dind.iter().any(|&v| v != 0) {
            return Err("resize inode: unexpected GDT pointer".into());
        }
        check_charge(7, &inode, charged)
    }

    fn verify(
        rows: Rows<'_>,
        fs: &mut Fs,
        h: &Header,
        resize: Option<Inode>,
        mut visit: impl FnMut(Span) -> Result<()>,
    ) -> Result<Totals> {
        // Each validated physical range feeds the current bitmap exactly once,
        // including shared xattrs whose owners straddle a replay window.
        let mut maps = Maps::default();
        let mut totals = account_visit(rows, h.blocks, |s| {
            maps.add(fs, h, s)?;
            visit(s)
        })?;
        while maps.group < h.groups {
            maps.finish_group(fs, h)?;
        }
        totals.uninit = maps.uninit;
        if let Some(inode) = resize {
            Self::resize(rows, fs, inode)?;
        }
        if totals.used != h.blocks - h.free_blocks {
            return Err("owner map and superblock disagree".into());
        }
        Ok(totals)
    }

    fn directories(
        rows: Rows<'_>,
        fs: &mut Fs,
        mut visit: impl FnMut(Reference) -> Result<()>,
    ) -> Result<()> {
        // Only parse directory bytes after every physical owner is confirmed.
        let mut buf = [0; 4096];
        for row in rows.iter() {
            let s = row?;
            if s.kind != Kind::Directory {
                continue;
            }
            for block in s.start..s.end() {
                fs.directory(s.owner, block, &mut buf)?;
                links::Links::block(
                    s.owner,
                    block,
                    u64::from(s.logical) + (block - s.start),
                    &buf,
                    &mut visit,
                )?;
            }
        }
        Ok(())
    }

    pub fn finish(mut self, fs: &mut Fs, h: &Header, collect: bool) -> Result<Checked> {
        let mut references = Vec::new();
        let resize = self.resize_root(fs, h)?;
        if let Some(r) = &mut self.runs {
            r.finish(&mut self.spans)?;
            if let Some(w) = &self.workspace {
                w.observe_owners(r);
            }
            self.links.seal()?;
        } else {
            self.spans.sort_unstable_by_key(Span::key);
        }
        let rows = Rows::new(&self.spans, self.runs.as_ref());
        let totals = Self::verify(rows, fs, h, resize, |_| Ok(()))?;
        let mut external = self
            .workspace
            .as_ref()
            .filter(|_| collect)
            .map(|w| w.sort(&mut references))
            .transpose()?;
        // Without planning there is no reference file. Reuse part of the
        // released owner sort buffer for a bounded batch of target lookups.
        let batch = !collect && self.links.exceeds_cache();
        let width = (384 << 10) / size_of::<Reference>();
        if batch {
            references
                .try_reserve_exact(width)
                .map_err(|_| "cannot reserve directory batch")?;
        }
        // A corrupt link count must never let the external sort exceed
        // the reference count used to reserve its checkpoints.
        let mut remaining = self.expected_refs;
        Self::directories(rows, fs, |r| {
            if let Some(sort) = &mut external {
                remaining = remaining.checked_sub(1).ok_or("too many directory links")?;
                sort.push(&mut references, r)
            } else if batch {
                references.push(r);
                if references.len() == width {
                    self.links.check_batch(&mut references)?;
                }
                Ok(())
            } else {
                self.links.check(r)?;
                if collect {
                    self.budget.push(&mut references, r)?;
                }
                Ok(())
            }
        })?;
        if let Some(sort) = external {
            if remaining != 0 {
                return Err(format!("missing {remaining} directory links"));
            }
            let rows = sort.complete(&mut references)?;
            self.links.check_sorted(&rows)?;
            self.disk_refs = Some(rows);
        } else if batch {
            self.links.check_batch(&mut references)?;
            references = Vec::new();
        } else {
            references.sort_unstable_by_key(|r| (r.target, r.block, r.offset));
        }
        self.links.finish()?;
        Ok(Checked {
            map: self,
            totals,
            references,
        })
    }
}

fn check_charge(ino: u32, i: &Inode, blocks: u64) -> Result<()> {
    let expected = blocks
        .checked_mul(BLOCK / 512)
        .ok_or_else(|| format!("inode {ino}: sector count overflow"))?;
    if expected != i.sectors {
        return Err(format!(
            "inode {ino}: i_blocks mismatch, expected {expected} sectors, found {}",
            i.sectors
        ));
    }
    Ok(())
}

#[cfg(test)]
fn account(spans: &[Span], blocks: u64) -> Result<Totals> {
    account_rows(Rows::new(spans, None), blocks)
}

#[cfg(test)]
fn account_rows(spans: Rows<'_>, blocks: u64) -> Result<Totals> {
    account_visit(spans, blocks, |_| Ok(()))
}

fn account_visit(
    spans: Rows<'_>,
    blocks: u64,
    mut visit: impl FnMut(Span) -> Result<()>,
) -> Result<Totals> {
    let mut t = Totals::default();
    let mut end = 0;
    let mut i = 0;
    while i < spans.len() {
        let s = spans.get(i)?;
        if s.start < end {
            return Err(format!(
                "overlapping owners at block {} ({:?} {})",
                s.start, s.kind, s.owner
            ));
        }
        if s.len == 0 || s.start >= blocks || u64::from(s.len) > blocks - s.start {
            return Err(format!("invalid physical range {s:?}"));
        }
        i += 1;
        let mut owners = 1;
        let mut last = s.owner;
        let mut valid = true;
        while i < spans.len() {
            let other = spans.get(i)?;
            if other.start != s.start {
                break;
            }
            if s.kind != Kind::Xattr || other.kind != Kind::Xattr {
                return Err(format!(
                    "conflicting owners at block {}: {:?} {} and {:?} {}",
                    s.start, s.kind, s.owner, other.kind, other.owner
                ));
            }
            valid &= other.owner > last && other.count == s.count && other.len == 1;
            last = other.owner;
            owners += 1;
            i += 1;
        }
        if s.kind == Kind::Xattr {
            if !valid || s.len != 1 || usize::from(s.count) != owners {
                return Err(format!(
                    "xattr block {}: refcount {} with {} owners",
                    s.start, s.count, owners
                ));
            }
            t.shared += u64::from(owners > 1);
        }
        visit(s)?;
        t.free(s.start - end);
        *t.by_kind.entry(s.kind).or_default() += u64::from(s.len);
        t.used += u64::from(s.len);
        end = s.end();
    }
    t.free(blocks - end);
    Ok(t)
}

// Set [from, to) in one physical group's block bitmap. Avoid per-block
// iteration over long extents. Only the end bytes can be partial.
fn mark(buf: &mut [u8; 4096], from: usize, to: usize) {
    if from == to {
        return;
    }
    let first = from / 8;
    let last = (to - 1) / 8;
    let left = 0xffu8 << (from % 8);
    let right = 0xffu8 >> (7 - (to - 1) % 8);
    if first == last {
        buf[first] |= left & right;
    } else {
        buf[first] |= left;
        buf[first + 1..last].fill(0xff);
        buf[last] |= right;
    }
}

struct Maps {
    group: u32,
    expected: [u8; 4096],
    first_object: Option<(Kind, u64)>,
    uninit: u32,
}

impl Default for Maps {
    fn default() -> Self {
        Self {
            group: 0,
            expected: [0; 4096],
            first_object: None,
            uninit: 0,
        }
    }
}

impl Maps {
    fn add(&mut self, fs: &mut Fs, h: &Header, s: Span) -> Result<()> {
        let width = u64::from(h.bpg);
        // account_visit guarantees monotonic, non-overlapping ranges.
        loop {
            let base = u64::from(self.group) * width;
            let end = (base + width).min(h.blocks);
            if s.start < end {
                if !s.kind.group_owned() {
                    self.first_object.get_or_insert((s.kind, s.start));
                }
                mark(
                    &mut self.expected,
                    s.start.saturating_sub(base) as usize,
                    (s.end().min(end) - base) as usize,
                );
                if s.end() <= end {
                    return Ok(());
                }
            }
            self.finish_group(fs, h)?;
        }
    }

    fn finish_group(&mut self, fs: &mut Fs, h: &Header) -> Result<()> {
        let g = self.group;
        if g >= h.groups {
            return Err("owner outside block groups".into());
        }
        let d = fs.group(g)?;
        let base = u64::from(g) * u64::from(h.bpg);
        let end = (base + u64::from(h.bpg)).min(h.blocks);
        let mut raw = [0u8; 4096];
        let initialized = fs.block_bitmap(g, &mut raw)?;
        let expected = &mut self.expected;
        // Padding, including the absent part of the final group, is allocated.
        mark(expected, (end - base) as usize, 32768);
        if !initialized && let Some((kind, start)) = self.first_object {
            return Err(format!("group {g}: {kind:?} block {start} in BLOCK_UNINIT"));
        }
        if initialized {
            if let Some(byte) = raw.iter().zip(expected.iter()).position(|(a, b)| a != b) {
                let bit = (raw[byte] ^ expected[byte]).trailing_zeros();
                let block = base + byte as u64 * 8 + u64::from(bit);
                let why = if block >= end {
                    "invalid block bitmap padding"
                } else if raw[byte] & (1 << bit) != 0 {
                    "allocated block without owner"
                } else {
                    "owned block marked free"
                };
                return Err(format!("group {g}: {why} at block {block}"));
            }
        } else {
            self.uninit += 1;
        }
        let free = 32768 - count(expected);
        if free != u64::from(d.free_blocks) {
            return Err(format!(
                "group {g}: owner map free={free}, descriptor free={}",
                d.free_blocks
            ));
        }
        expected.fill(0);
        self.first_object = None;
        self.group += 1;
        Ok(())
    }
}

impl Checked {
    pub(crate) fn free_ranges(&self) -> u64 {
        self.totals.holes
    }

    pub fn ranges(&self) -> impl Iterator<Item = Result<(u64, u64, Option<u32>)>> + '_ {
        self.map
            .rows()
            .iter()
            .map(|s| s.map(|s| (s.start, s.end(), (s.kind == Kind::Table).then_some(s.owner))))
    }
    pub(crate) fn workspace(&self) -> Option<&external::Workspace> {
        self.map.workspace.as_ref()
    }

    /// Visible targets include root, exclude 1 and 3..10 and the orphan file.
    pub fn used_through(&self, number: u64, orphan: u32) -> Result<u64> {
        if number <= 10 {
            return Ok(number);
        }
        Ok(self.map.links.visible_through(number)?
            + 9
            + u64::from(orphan != 0 && u64::from(orphan) <= number))
    }

    pub fn scratch_estimate(&self) -> Option<crate::journal::budget::Assessment> {
        self.map
            .workspace
            .as_ref()?
            .scratch_estimate(self.map.runs.as_ref()?, self.map.links.bytes())
    }

    pub fn index_stats(&self, scratch: u64) -> crate::Result<()> {
        if let Some(r) = &self.map.runs {
            let mut io = r.traffic() + self.map.links.traffic();
            if let Some(w) = &self.map.workspace {
                io = io + w.closed();
                if let Some(refs) = &self.map.disk_refs {
                    w.report()?;
                    io = io + refs.traffic();
                }
                if let Some(result) = self.scratch_estimate() {
                    crate::journal::budget::Estimate::report(result, scratch)?;
                }
            }
            crate::output::stats(format_args!(
                "index_read_bytes={} index_write_bytes={}",
                io.read, io.written
            ))?;
        }
        Ok(())
    }

    pub fn report(&self, verbose: bool) -> Result<()> {
        let m = &self.map;
        let t = &self.totals;
        reportln!(
            "inventory=verified objects={} directories={} fast_symlinks={} records={} map_bytes={}",
            m.objects,
            m.dirs,
            m.fast_symlinks,
            m.rows().len(),
            m.budget.used
        )?;
        if let Some(r) = &m.runs {
            r.report(
                m.links.bytes(),
                m.disk_refs.as_ref().map_or(0, external::Paged::bytes),
                m.workspace.as_ref().map_or(0, external::Workspace::peak),
            )?;
        }
        m.links.report()?;
        reportln!(
            "owned_blocks={} free_ranges={} largest_free={} block_uninit_groups={} shared_xattr_blocks={}",
            t.used,
            t.holes,
            t.largest,
            t.uninit,
            t.shared
        )?;
        for (kind, blocks) in &t.by_kind {
            reportln!("owner_kind={} blocks={blocks}", kind.label())?;
        }
        if verbose {
            let mut out = io::BufWriter::new(crate::output::stdout()?);
            self.dump(&mut out).map_err(|e| e.to_string())?;
            out.flush().map_err(crate::output::error)?;
        }
        Ok(())
    }

    fn dump(&self, out: &mut impl Write) -> io::Result<()> {
        let mut end = 0;
        for row in self.map.rows().iter() {
            let s = row.map_err(io::Error::other)?;
            if s.start > end {
                writeln!(out, "range={end}..{} kind=free", s.start)?;
            }
            let key = if s.kind.group_owned() {
                "group"
            } else {
                "inode"
            };
            write!(
                out,
                "range={}..{} kind={} {key}={}",
                s.start,
                s.end(),
                s.kind.label(),
                s.owner
            )?;
            match s.kind {
                Kind::Xattr => write!(out, " refs={}", s.count)?,
                Kind::ResizeIndex => (),
                k if k.group_owned() => (),
                _ => write!(out, " logical={}", s.logical)?,
            }
            writeln!(out)?;
            end = s.end();
        }
        if end < self.map.blocks {
            writeln!(out, "range={end}..{} kind=free", self.map.blocks)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bitmap_boundaries() {
        for begin in [0, 1, 7, 8, 15, 4095, 32767, 32768] {
            for end in [begin, (begin + 1).min(32768), (begin + 9).min(32768), 32768] {
                let mut bits = [0; 4096];
                mark(&mut bits, begin, end);
                for i in 0..32768 {
                    assert_eq!(bits[i / 8] & (1 << (i % 8)) != 0, (begin..end).contains(&i));
                }
            }
        }
    }
    #[test]
    fn only_distinct_xattr_owners_can_share() {
        let mut x = Span::new(22, 1, Kind::Xattr, 13);
        x.count = 2;
        let y = Span { owner: 14, ..x };
        let t = account(&[x, y], 40).unwrap();
        assert_eq!((t.shared, t.used, t.largest, t.holes), (1, 1, 22, 2));
        for other in [
            x,
            Span { count: 1, ..y },
            Span {
                kind: Kind::File,
                ..y
            },
        ] {
            assert!(account(&[x, other], 40).is_err());
        }
        assert!(account(&[x], 40).is_err());
        assert!(account(&[Span::new(20, 3, Kind::File, 12), x, y], 40).is_err());
    }
    #[test]
    fn bounds_and_budget() {
        let mut map = Inventory::new(30, Some(size_of::<Span>()));
        assert!(map.add(Span::new(u64::MAX, 2, Kind::File, 13)).is_err());
        assert!(map.add(Span::new(29, 2, Kind::File, 13)).is_err());
        map.add(Span::new(29, 1, Kind::File, 13)).unwrap();
        assert!(map.add(Span::new(3, 1, Kind::File, 13)).is_err());
    }
}
