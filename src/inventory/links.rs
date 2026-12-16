// SPDX-License-Identifier: GPL-2.0-only
//! Parse directory blocks in physical order and validate links without storing names.
#[cfg(any(test, feature = "converter"))]
pub(super) mod windows;
use super::external::{Index, Paged, Record, Traffic};
use super::{Budget, Entry, Reference};
use crate::Result;
use std::fs::File;

const TARGET_PAGES: usize = 48;

#[derive(Clone, Copy)]
pub(super) struct Target {
    ino: u32,
    remaining: u16,
    file_type: u8,
    state: State,
}

// Only directories can have an unknown link count. After finish(), regular
// files can use this byte to track coverage without another per-inode index.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum State {
    Exact,
    UnknownLinks,
    Selected,
    Skipped,
    Partial,
}
#[derive(Default, Clone, Copy)]
pub(super) struct Directory {
    ino: u32,
    incoming: u32,
    dotdot: u32,
    visit: u8,
}

const UNIT: usize = size_of::<Target>() + size_of::<Directory>();

pub(super) struct Layout {
    pub width: usize,
    pub bytes: usize,
    pub(super) dirs: usize,
}

impl Layout {
    pub fn new(targets: usize, dirs: usize, bytes: usize) -> Result<Self> {
        #[cfg(not(test))]
        let limit = bytes;
        #[cfg(test)]
        let limit = std::env::var("E4GR_TEST_LINK_BYTES")
            .ok()
            .map(|v| v.parse::<usize>().map_err(|_| "invalid link budget"))
            .transpose()?
            .unwrap_or(bytes)
            .min(bytes);
        // Each target can also be a directory, up to the census total.
        let (width, dirs) = if dirs > limit / UNIT {
            (limit / UNIT, limit / UNIT)
        } else {
            let room = (limit - dirs * size_of::<Directory>()) / size_of::<Target>();
            (targets.min(room), dirs)
        };
        if width == 0 || dirs == 0 || dirs > width {
            return Err("link window too small".into());
        }
        Ok(Self {
            width,
            dirs,
            bytes: width * size_of::<Target>() + dirs * size_of::<Directory>(),
        })
    }
}

impl Record for Target {
    const TAG: [u8; 4] = *b"LINK";
    const SIZE: usize = 8;
    fn encode(self, b: &mut [u8]) {
        b[..4].copy_from_slice(&self.ino.to_le_bytes());
        b[4..6].copy_from_slice(&self.remaining.to_le_bytes());
        b[6] = self.file_type;
        b[7] = self.state as u8;
    }
    fn decode(b: &[u8]) -> Result<Self> {
        use State::*;
        let states = [Exact, UnknownLinks, Selected, Skipped, Partial];
        Ok(Self {
            ino: u32::from_le_bytes(b[..4].try_into().unwrap()),
            remaining: u16::from_le_bytes(b[4..6].try_into().unwrap()),
            file_type: b[6],
            state: *states
                .get(b[7] as usize)
                .ok_or("invalid external link state")?,
        })
    }
}
impl Record for Directory {
    const TAG: [u8; 4] = *b"DIRS";
    const SIZE: usize = 16;
    fn encode(self, b: &mut [u8]) {
        b[..4].copy_from_slice(&self.ino.to_le_bytes());
        b[4..8].copy_from_slice(&self.incoming.to_le_bytes());
        b[8..12].copy_from_slice(&self.dotdot.to_le_bytes());
        b[12] = self.visit;
    }
    fn decode(b: &[u8]) -> Result<Self> {
        if b[12] > 2 || b[13..] != [0; 3] {
            return Err("invalid external directory state".into());
        }
        Ok(Self {
            ino: u32::from_le_bytes(b[..4].try_into().unwrap()),
            incoming: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            dotdot: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            visit: b[12],
        })
    }
}

#[derive(Default)]
pub(super) struct Links {
    targets: Index<Target>,
    dirs: Index<Directory>,
    names: u64,
    extra_names: u64,
}

fn missing(r: Reference) -> String {
    format!(
        "directory inode {}: unallocated or hidden target {}",
        r.dir, r.target
    )
}

impl Links {
    pub fn external(dir: &File) -> Result<Self> {
        Ok(Self {
            targets: Index::Disk(Paged::new(dir, TARGET_PAGES)?),
            dirs: Index::Disk(Paged::new(dir, 16)?),
            ..Default::default()
        })
    }
    pub fn traffic(&self) -> Traffic {
        self.targets.traffic() + self.dirs.traffic()
    }
    pub fn bytes(&self) -> u64 {
        self.targets.bytes() + self.dirs.bytes()
    }
    pub fn seal(&mut self) -> Result<()> {
        self.targets.seal()?;
        self.dirs.seal()
    }
    pub(super) fn reset_coverage(&mut self) -> Result<()> {
        for i in 0..self.targets.len() {
            let mut t = self.targets.get(i)?;
            if t.file_type == 1 && t.state != State::Exact {
                t.state = State::Exact;
                self.targets.put(i, t)?;
            }
        }
        Ok(())
    }

    pub(super) fn file(&mut self, ino: u32, update: impl FnOnce(State) -> State) -> Result<State> {
        let (i, mut t) = self
            .targets
            .find(ino, |t| t.ino)?
            .ok_or("missing file owner")?;
        if t.file_type != 1 {
            return Err("unexpected file owner".into());
        }
        let state = update(t.state);
        if state != t.state {
            t.state = state;
            self.targets.put(i, t)?;
        }
        Ok(state)
    }
    pub(super) fn coverage(&mut self) -> Result<(u64, u64)> {
        self.targets.seal()?;
        let mut complete = 0;
        let mut partial = 0;
        for i in 0..self.targets.len() {
            let t = self.targets.get(i)?;
            complete += u64::from(t.state == State::Selected);
            partial += u64::from(t.state == State::Partial);
        }
        Ok((complete, partial))
    }

    pub(super) fn visit_numbers(&self, mut f: impl FnMut(u32) -> Result<()>) -> Result<()> {
        for i in 0..self.targets.len() {
            f(self.targets.get(i)?.ino)?;
        }
        Ok(())
    }
    pub(super) fn numbers(&self) -> Result<impl Iterator<Item = u32> + '_> {
        let Index::Ram(rows) = &self.targets else {
            return Err("inode planning requires RAM indexes".into());
        };
        Ok(rows.iter().map(|t| t.ino))
    }

    pub(super) fn visible_through(&self, number: u64) -> Result<u64> {
        Ok(self.targets.partition(|t| u64::from(t.ino) <= number)? as u64)
    }

    // Registration follows ascending inode bitmap order.
    pub fn register(&mut self, ino: u32, mode: u32, links: u32, budget: &mut Budget) -> Result<()> {
        let file_type = match mode & 0xf000 {
            0x8000 => 1,
            0x4000 => 2,
            0x2000 => 3,
            0x6000 => 4,
            0x1000 => 5,
            0xc000 => 6,
            0xa000 => 7,
            _ => return Err(format!("inode {ino}: invalid type")),
        };
        let unknown_links = file_type == 2 && links == 1; // dir_nlink overflow marker
        if file_type == 2 {
            self.dirs.push(
                budget,
                Directory {
                    ino,
                    ..Default::default()
                },
            )?;
        } else {
            self.extra_names += u64::from(links - 1);
        }
        self.targets.push(
            budget,
            Target {
                ino,
                remaining: links as u16,
                file_type,
                state: if unknown_links {
                    State::UnknownLinks
                } else {
                    State::Exact
                },
            },
        )
    }

    fn index(&self, ino: u32) -> Result<usize> {
        self.dirs
            .find(ino, |d| d.ino)?
            .map(|(i, _)| i)
            .ok_or_else(|| format!("missing directory inode {ino}"))
    }

    pub fn block(
        dir: u32,
        physical: u64,
        logical: u64,
        buf: &[u8; 4096],
        mut record: impl FnMut(Reference) -> Result<()>,
    ) -> Result<()> {
        let mut off = 0;
        while off < buf.len() {
            let row = &buf[off..];
            let error =
                || format!("directory inode {dir}, block {physical}, offset {off}: invalid entry");
            if row.len() < 8 {
                return Err(error());
            }
            // libext2fs returns decoded directory headers in host byte order.
            let ino = u32::from_ne_bytes(row[..4].try_into().unwrap());
            let len = usize::from(u16::from_ne_bytes([row[4], row[5]]));
            let n = usize::from(row[6]);
            if len < 8 || !len.is_multiple_of(4) || len > row.len() || n > len - 8 {
                return Err(error());
            }
            let dot = logical == 0 && off == 0;
            let dotdot = logical == 0 && off == 12;
            // A deleted slot, dx interior block or checksum tail has inode 0.
            if ino != 0 {
                let name = &row[8..8 + n];
                if n == 0
                    || name.contains(&0)
                    || name.contains(&b'/')
                    || (name == b".") != dot
                    || (name == b"..") != dotdot
                    || (dot && (len != 12 || ino != dir))
                {
                    return Err(error());
                }
                record(Reference {
                    block: physical,
                    file_type: row[7],
                    dir,
                    target: ino,
                    offset: off as u16,
                    kind: if dot {
                        Entry::Dot
                    } else if dotdot {
                        Entry::Parent
                    } else {
                        Entry::Name
                    },
                })?;
            } else if dot || dotdot {
                return Err(error());
            }
            off += len;
        }
        Ok(())
    }

    pub fn exceeds_cache(&self) -> bool {
        matches!(self.targets, Index::Disk(_))
            && self.targets.len() > TARGET_PAGES * Target::PER_PAGE
    }

    pub fn check_batch(&mut self, refs: &mut Vec<Reference>) -> Result<()> {
        refs.sort_unstable_by_key(|r| r.target);
        for r in refs.drain(..) {
            self.check(r)?;
        }
        Ok(())
    }

    pub fn check(&mut self, r: Reference) -> Result<()> {
        let (index, t) = self
            .targets
            .find(r.target, |t| t.ino)?
            .ok_or_else(|| missing(r))?;
        self.account(r, index, t)
    }

    // Planning already requires all references sorted by target. Merge the
    // two streams instead of repeatedly evicting dirty link-count pages.
    pub fn check_sorted(&mut self, refs: &Paged<Reference>) -> Result<()> {
        let mut index = 0;
        for i in 0..refs.len() {
            let r = refs.get(i)?;
            loop {
                if index == self.targets.len() {
                    return Err(missing(r));
                }
                let t = self.targets.get(index)?;
                match t.ino.cmp(&r.target) {
                    std::cmp::Ordering::Less => index += 1,
                    std::cmp::Ordering::Greater => return Err(missing(r)),
                    std::cmp::Ordering::Equal => {
                        self.account(r, index, t)?;
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn account(&mut self, r: Reference, index: usize, t: Target) -> Result<()> {
        self.account_target(r, index, t)?;
        if r.kind == Entry::Parent {
            self.parent(r)?;
        }
        Ok(())
    }

    fn parent(&mut self, r: Reference) -> Result<()> {
        let idx = self.index(r.dir)?;
        let mut d = self.dirs.get(idx)?;
        d.dotdot = r.target;
        self.dirs.put(idx, d)
    }

    fn account_target(&mut self, r: Reference, index: usize, mut t: Target) -> Result<()> {
        let (dir, ino) = (r.dir, r.target);
        let error = || {
            format!(
                "directory inode {dir}, block {}, offset {}: invalid entry",
                r.block, r.offset
            )
        };
        if r.file_type != 0 && r.file_type != t.file_type {
            return Err(error());
        }
        if t.state != State::UnknownLinks {
            t.remaining = t
                .remaining
                .checked_sub(1)
                .ok_or_else(|| format!("inode {ino}: too many directory links"))?;
            self.targets.put(index, t)?;
        }
        if r.kind == Entry::Parent {
            if t.file_type != 2 {
                return Err(error());
            }
        } else if r.kind == Entry::Name {
            self.names += 1;
            if t.file_type == 2 {
                let idx = self.index(ino)?;
                let mut d = self.dirs.get(idx)?;
                if ino == 2 || d.incoming != 0 {
                    return Err(format!("directory inode {ino}: invalid second parent"));
                }
                d.incoming = dir;
                self.dirs.put(idx, d)?;
            }
        }
        Ok(())
    }

    fn check_counts(&mut self) -> Result<()> {
        self.seal()?;
        for i in 0..self.targets.len() {
            let t = self.targets.get(i)?;
            if t.state != State::UnknownLinks && t.remaining != 0 {
                return Err(format!(
                    "inode {}: missing {} directory links",
                    t.ino, t.remaining
                ));
            }
        }
        Ok(())
    }

    pub fn finish(&mut self) -> Result<()> {
        self.check_counts()?;
        let root = self.index(2)?;
        let mut r = self.dirs.get(root)?;
        if r.dotdot != 2 {
            return Err("root has incorrect parent".into());
        }
        r.visit = 2;
        self.dirs.put(root, r)?;
        // White -> grey -> black. Walk the parent chain twice to avoid a stack.
        for start in 0..self.dirs.len() {
            let mut j = start;
            loop {
                let mut d = self.dirs.get(j)?;
                if d.visit == 2 {
                    break;
                }
                if d.visit == 1 {
                    return Err(format!("directory cycle at inode {}", d.ino));
                }
                if d.incoming == 0 || d.incoming != d.dotdot {
                    return Err(format!("directory inode {}: inconsistent parent", d.ino));
                }
                d.visit = 1;
                self.dirs.put(j, d)?;
                j = self.index(d.incoming)?;
            }
            j = start;
            loop {
                let mut d = self.dirs.get(j)?;
                if d.visit != 1 {
                    break;
                }
                d.visit = 2;
                self.dirs.put(j, d)?;
                j = self.index(d.incoming)?;
            }
        }
        self.dirs.seal()
    }

    pub(super) fn names(&self) -> u64 {
        self.names
    }

    pub fn report(&self) -> crate::Result<()> {
        reportln!(
            "visible_objects={} names={} extra_hard_links={}",
            self.targets.len(),
            self.names,
            self.extra_names
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn directory(ino: u32, parent: u32) -> Directory {
        Directory {
            ino,
            dotdot: parent,
            incoming: parent,
            visit: 0,
        }
    }
    #[test]
    fn parent_chains_must_reach_root() {
        let mut tree = Links {
            dirs: Index::Ram(vec![directory(2, 2), directory(11, 12), directory(12, 2)]),
            ..Default::default()
        };
        tree.finish().unwrap();
        tree.dirs = Index::Ram(vec![directory(2, 2), directory(11, 12), directory(12, 11)]);
        assert!(tree.finish().unwrap_err().contains("cycle"));
        tree.dirs = Index::Ram(vec![
            directory(2, 2),
            Directory {
                dotdot: 11,
                ..directory(11, 2)
            },
        ]);
        assert!(tree.finish().unwrap_err().contains("inconsistent parent"));
    }
    #[test]
    fn sorted_counts_check_each_alias_and_type_across_pages() {
        let dir = crate::ffi::index_dir(&std::env::temp_dir()).unwrap();
        let run = |last: u32, file_type: u8, count: u16| -> Result<()> {
            let mut budget = Budget { limit: 0, used: 0 };
            let mut links = Links::external(&dir)?;
            links.register(12, 0x8000, u32::from(count), &mut budget)?;
            links.register(40000, 0x8000, 1, &mut budget)?;
            links.seal()?;
            let mut rows = Paged::new(&dir, 1)?;
            for i in 0..=Reference::PER_PAGE {
                let tail = i == Reference::PER_PAGE;
                rows.push(Reference {
                    target: if tail { last } else { 12 },
                    file_type: if tail { file_type } else { 1 },
                    kind: Entry::Name,
                    block: 1 + i as u64,
                    offset: 24,
                    dir: 2,
                })?;
            }
            rows.seal()?;
            links.check_sorted(&rows)?;
            assert_eq!(links.targets.get(0)?.remaining, 0);
            assert_eq!(links.targets.get(1)?.remaining, 0);
            Ok(())
        };
        let count = Reference::PER_PAGE as u16;
        run(40000, 1, count).unwrap();
        run(40000, 0, count).unwrap();
        assert!(run(40000, 2, count).unwrap_err().contains("invalid entry"));
        for target in [11, 13, 40001] {
            assert!(run(target, 1, count).unwrap_err().contains("unallocated"));
        }
        assert!(run(40000, 1, count - 1).unwrap_err().contains("too many"));
    }

    #[test]
    fn directory_records_and_dangling_links() {
        for target in [13u32, 99] {
            let mut budget = Budget {
                limit: 4096,
                used: 0,
            };
            let mut links = Links::default();
            links.register(2, 0x4000, 2, &mut budget).unwrap();
            links.register(13, 0x8000, 1, &mut budget).unwrap();
            let mut buf = [0u8; 4096];
            for (off, ino, len, kind, name) in [
                (0usize, 2u32, 12u16, 2, b".".as_slice()),
                (12, 2, 12, 2, b".."),
                (24, target, 4072, 1, b"x"),
            ] {
                buf[off..off + 4].copy_from_slice(&ino.to_ne_bytes());
                buf[off + 4..off + 6].copy_from_slice(&len.to_ne_bytes());
                buf[off + 6] = name.len() as u8;
                buf[off + 7] = kind;
                buf[off + 8..off + 8 + name.len()].copy_from_slice(name);
            }
            let result = Links::block(2, 40, 0, &buf, |r| links.check(r));
            if target == 13 {
                result.unwrap();
                links.finish().unwrap();
            } else {
                assert!(result.unwrap_err().contains("unallocated"));
            }
        }
    }
}
