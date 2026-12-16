// SPDX-License-Identifier: GPL-2.0-only
//! Verify consecutive ranges of visible inode numbers without scratch space.
use super::*;
use crate::{
    ffi::Fs,
    image::Header,
    inventory::{Inventory, Rows, manifest},
};
use std::ops::RangeInclusive;

impl Layout {
    // The superblock and the resident group descriptors give us a sizing
    // hint. The full scan still checks them against bitmaps and inodes.
    // Reserve only if the complete index fits alongside the maximum owner
    // window. Otherwise wait for its actual size and use normal link windows.
    pub(in crate::inventory) fn for_census(
        fs: &mut Fs,
        h: &Header,
        bytes: usize,
    ) -> Result<Option<Links>> {
        // Of slots 1..=10 only root is visible. The orphan file, if
        // present, also has no directory entry.
        let Some(targets) = (h.groups * h.ipg)
            .checked_sub(h.free_inodes)
            .and_then(|n| n.checked_sub(9 + u32::from(h.orphan != 0)))
        else {
            return Ok(None);
        };
        let targets = targets as usize;
        if targets == 0 || targets > bytes / size_of::<Target>() || bytes < UNIT {
            return Ok(None);
        }
        let mut dirs = 0;
        for g in 0..h.groups {
            let n = fs.group(g)?.directories as usize;
            if n > targets - dirs {
                return Ok(None);
            }
            dirs += n;
        }
        if dirs == 0 {
            return Ok(None);
        }
        let layout = Self::new(targets, dirs, bytes)?;
        if layout.width == targets {
            return layout.open().map(Some);
        }
        Ok(None)
    }

    fn allocate<T: Record>(count: usize) -> Result<Index<T>> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(count)
            .map_err(|_| "link window allocation")?;
        if rows.capacity() > count {
            return Err("link window exceeds budget".into());
        }
        Ok(Index::Ram(rows))
    }

    pub fn open(&self) -> Result<Links> {
        Ok(Links {
            targets: Self::allocate(self.width)?,
            dirs: Self::allocate(self.dirs)?,
            ..Default::default()
        })
    }
}

// Continue at the next allocated inode, even across empty or lazy groups.
// The numeric interval also includes every hole before the next target.
fn load(
    fs: &mut Fs,
    h: &Header,
    links: &mut Links,
    first: u32,
    count: usize,
) -> Result<(u32, bool)> {
    let mut has_data = false;
    let mut bits = [0; 4096];
    for g in (first - 1) / h.ipg..h.groups {
        if !fs.bitmap(g, &mut bits)? {
            continue;
        }
        let skip = (first - 1).saturating_sub(g * h.ipg) as usize / 8;
        for (i, &mask) in bits[..h.ipg as usize / 8].iter().enumerate().skip(skip) {
            let mut active = mask;
            while active != 0 {
                let ino = g * h.ipg + i as u32 * 8 + active.trailing_zeros() + 1;
                active &= active - 1;
                if ino < first || (ino != 2 && ino < 11) || ino == h.orphan {
                    continue;
                }
                let d = fs.details(ino)?;
                has_data |= d.mode & 0xf000 == 0x8000 && d.size != 0;
                // The window is already allocated. Any growth is an error.
                links.register(ino, d.mode, d.links, &mut Budget { limit: 0, used: 0 })?;
                if links.targets.len() == count {
                    return Ok((ino, has_data));
                }
            }
        }
    }
    Err("link census mismatch".into())
}

// Resolve a parent outside the window only through an allocated, visible
// directory. The earlier owner walk checked the complete extent tree.
fn parent_on_disk(fs: &mut Fs, h: &Header, ino: u32) -> Result<u32> {
    let n = ino.checked_sub(1).ok_or("zero parent")?;
    let mut buf = [0; 4096];
    let bit = n % h.ipg;
    if (ino != 2 && ino < 11)
        || ino == h.orphan
        || n / h.ipg >= h.groups
        || !fs.bitmap(n / h.ipg, &mut buf)?
        || buf[bit as usize / 8] & (1 << (bit % 8)) == 0
        || fs.details(ino)?.mode & 0xf000 != 0x4000
    {
        return Err(format!("missing directory inode {ino}"));
    }
    let mut first = None;
    fs.for_extents(ino, |e| {
        if e.flags == 1 && e.logical == 0 {
            first = Some(e.physical);
        }
        Ok(())
    })?;
    let block = first.ok_or("missing directory first block")?;
    fs.directory(ino, block, &mut buf)?;
    let mut parent = None;
    Links::block(ino, block, 0, &buf, |r| {
        if r.kind == Entry::Parent {
            parent = Some(r.target);
        }
        Ok(())
    })?;
    parent.ok_or_else(|| format!("missing parent of inode {ino}"))
}

// A valid chain reaches root or a lower-numbered directory already proved
// to reach root. Brent's cycle check also catches cycles entirely above it.
fn chain(
    start: u32,
    proved: Option<u32>,
    mut parent: impl FnMut(u32) -> Result<u32>,
) -> Result<()> {
    let mut anchor = start;
    let mut power = 1u64;
    let mut steps = 0;
    let mut current = start;
    while current >= start && Some(current) != proved {
        current = parent(current)?;
        steps += 1;
        if current == anchor {
            return Err(format!("directory cycle at inode {current}"));
        }
        if steps == power {
            anchor = current;
            power *= 2;
            steps = 0;
        }
    }
    Ok(())
}

impl Links {
    fn reference(&mut self, r: Reference, range: &RangeInclusive<u32>) -> Result<()> {
        if range.contains(&r.target) {
            let (index, t) = self
                .targets
                .find(r.target, |t| t.ino)?
                .ok_or_else(|| missing(r))?;
            self.account_target(r, index, t)?;
        }
        if r.kind == Entry::Parent && range.contains(&r.dir) {
            self.parent(r)?;
        }
        Ok(())
    }

    fn validate(
        &mut self,
        proved: &mut Option<u32>,
        mut outside: impl FnMut(u32) -> Result<u32>,
    ) -> Result<()> {
        self.check_counts()?;
        for i in 0..self.dirs.len() {
            let dir = self.dirs.get(i)?;
            if dir.ino == 2 {
                if dir.dotdot != 2 {
                    return Err("root has incorrect parent".into());
                }
                continue;
            }
            if dir.incoming == 0 || dir.incoming != dir.dotdot {
                return Err(format!("directory inode {}: inconsistent parent", dir.ino));
            }
            chain(dir.ino, *proved, |ino| {
                match self.dirs.find(ino, |d| d.ino)? {
                    Some((_, d)) => Ok(d.dotdot),
                    None => outside(ino),
                }
            })?;
            // This exact .. chain has reached root on the immutable view.
            // Remember one suffix across windows. Its incoming name and
            // link count must still be checked when its target is loaded.
            *proved = Some(dir.dotdot);
        }
        Ok(())
    }
}

pub(in crate::inventory) fn verify<'a>(
    fs: &mut Fs,
    h: &Header,
    (rows, files): (Rows<'_>, Rows<'_>),
    mut left: usize,
    layout: &Layout,
    links: &'a mut Links,
    sample: manifest::BlockSample,
) -> Result<manifest::Sampling<'a>> {
    let mut first = 1;
    let mut proved = None;
    let mut counts = (0, 0);
    if left <= layout.width {
        if links.targets.len() == 0 {
            load(fs, h, links, first, left)?;
        }
        if links.targets.len() != left || links.dirs.len() != layout.dirs {
            return Err("preloaded link census mismatch".into());
        }
        Inventory::directories(rows, fs, |r| links.check(r))?;
        links.finish()?;
        return Ok(manifest::Sampling::Index(links));
    }
    while left > 0 {
        let count = layout.width.min(left);
        let (last, has_data) = load(fs, h, links, first, count)?;
        left -= count;
        // The last interval also catches references above s_inodes_count.
        let range = first..=if left == 0 { u32::MAX } else { last };
        Inventory::directories(rows, fs, |r| links.reference(r, &range))?;
        links.validate(&mut proved, |ino| parent_on_disk(fs, h, ino))?;
        if has_data && sample.active() {
            let (complete, partial) = sample.coverage(files, links, &range)?;
            counts.0 += complete;
            counts.1 += partial;
        }
        if left > 0 {
            first = last.checked_add(1).ok_or("link window overflow")?;
        }
        clear_window(links);
    }
    // Reuse the same budget for sampling file spans in physical order.
    *links = Links::default();
    Ok(manifest::Sampling::Batch {
        bytes: layout.bytes,
        counts,
    })
}

fn clear_window(links: &mut Links) {
    let (Index::Ram(t), Index::Ram(d)) = (&mut links.targets, &mut links.dirs) else {
        unreachable!()
    };
    t.clear();
    d.clear();
    links.names = 0;
    links.extra_names = 0;
}

#[test]
fn cross_window_parents() {
    // Only 12 is local. Both its incoming name and its .. point across
    // the boundary. dir_nlink=1 must not skip the parent checks.
    let mut links = Links::default();
    links
        .register(
            12,
            0x4000,
            1,
            &mut Budget {
                limit: 1024,
                used: 0,
            },
        )
        .unwrap();
    let name = Reference {
        block: 3,
        dir: 99,
        target: 12,
        offset: 24,
        file_type: 2,
        kind: Entry::Name,
    };
    let range = 11..=12;
    links.reference(name, &range).unwrap();
    let dotdot = Reference {
        dir: 12,
        target: 99,
        kind: Entry::Parent,
        ..name
    };
    links.reference(dotdot, &range).unwrap();
    links
        .validate(&mut None, |ino| {
            assert_eq!(ino, 99);
            Ok(2)
        })
        .unwrap();
    for parent in [12, 99, 101] {
        let err = links
            .validate(&mut None, |ino| Ok(if ino == 99 { parent } else { 99 }))
            .unwrap_err();
        assert!(err.contains("directory cycle"), "{err}");
    }
    assert!(
        links
            .reference(name, &range)
            .unwrap_err()
            .contains("second parent")
    );
    links
        .reference(
            Reference {
                target: 100,
                ..dotdot
            },
            &range,
        )
        .unwrap();
    assert!(
        links
            .validate(&mut None, |_| unreachable!())
            .unwrap_err()
            .contains("inconsistent parent")
    );
}

#[test]
fn proved_suffix_does_not_skip_incoming_name() {
    let mut links = Links::default();
    let mut proved = None;
    let mut reads = 0;
    for ino in 12..=75 {
        let parent = if ino == 75 { 2 } else { ino + 1 };
        links
            .dirs
            .append(Directory {
                ino,
                incoming: parent,
                dotdot: parent,
                visit: 0,
            })
            .unwrap();
        links
            .validate(&mut proved, |n| {
                reads += 1;
                Ok(if n == 75 { 2 } else { n + 1 })
            })
            .unwrap();
        if ino == 12 {
            assert_eq!(reads, 63);
        }
        clear_window(&mut links);
        if ino == 12 {
            links
                .dirs
                .append(Directory {
                    ino: 13,
                    incoming: 2,
                    dotdot: 14,
                    visit: 0,
                })
                .unwrap();
            assert!(links.validate(&mut proved, |_| unreachable!()).is_err());
            clear_window(&mut links);
        }
    }
    assert_eq!(reads, 63);
}

#[test]
fn holes_aliases_and_type_checks() {
    let mut links = Links::default();
    links
        .register(
            30,
            0x8000,
            2,
            &mut Budget {
                limit: 1024,
                used: 0,
            },
        )
        .unwrap();
    let range = 13..=u32::MAX;
    let name = Reference {
        block: 8,
        dir: 2,
        target: 30,
        offset: 24,
        file_type: 1,
        kind: Entry::Name,
    };
    for target in [13, 29, 31, u32::MAX] {
        assert!(
            links
                .reference(Reference { target, ..name }, &range)
                .unwrap_err()
                .contains("unallocated")
        );
    }
    assert!(
        links
            .reference(
                Reference {
                    file_type: 2,
                    ..name
                },
                &range
            )
            .is_err()
    );
    links.reference(name, &range).unwrap();
    assert!(
        links
            .validate(&mut None, |_| unreachable!())
            .unwrap_err()
            .contains("missing 1")
    );
    links
        .reference(Reference { dir: 88, ..name }, &range)
        .unwrap();
    links.validate(&mut None, |_| unreachable!()).unwrap();
    assert!(
        links
            .reference(name, &range)
            .unwrap_err()
            .contains("too many")
    );
}
