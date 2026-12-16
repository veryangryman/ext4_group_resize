// SPDX-License-Identifier: GPL-2.0-only
//! Back the normal paged indexes with the journal's reusable S blocks
//! during a synchronous, single-threaded planning pass.
use super::PAGE;
use crate::journal::budget::Budget;
use std::{cell::RefCell, fs::File, io, os::unix::fs::FileExt};

type Block = [u8; PAGE];

pub(crate) trait Pages {
    fn read(&self, index: usize, page: &mut Block) -> crate::Result<()>;
    fn write(&self, index: usize, page: &Block) -> crate::Result<()>;
}

#[derive(Default)]
struct Arena {
    direct: Option<Box<dyn Pages>>,
    allocated: usize,
    blocks: Vec<Block>,
    free: Vec<usize>,
    capacity: usize,
    limit: usize,
    left: usize,
    interrupted: bool,
    peak: usize,
    merges: usize,
    publications: usize,
    staged: usize,
    estimate: Option<Budget>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Arena>> = const { RefCell::new(None) };
}

pub(super) fn active() -> bool {
    ACTIVE.with_borrow(Option::is_some)
}

pub(super) fn run_width(width: usize) -> usize {
    ACTIVE.with_borrow(|a| a.as_ref().map_or(width, |a| width.min(a.limit)))
}

// Private RAM in the small snapshot harness. No S addresses exist yet.
pub(crate) fn measure<T>(
    capacity: usize,
    limit: usize,
    build: impl FnOnce() -> crate::Result<T>,
) -> crate::Result<(T, usize, Budget)> {
    let arena = Arena {
        capacity,
        limit,
        left: usize::MAX,
        estimate: Some(Budget::default()),
        ..Arena::default()
    };
    assert!(ACTIVE.replace(Some(arena)).is_none());
    let result = build();
    let arena = ACTIVE.take().unwrap();
    assert_eq!(arena.free.len(), arena.blocks.len());
    let estimate = arena.estimate.unwrap();
    let output = result?;
    if estimate.passes() != arena.merges {
        return Err("unexpected merge count during estimation".into());
    }
    Ok((output, arena.peak, estimate))
}

pub(crate) fn observe(count: usize, width: usize, size: usize) -> crate::Result<()> {
    ACTIVE.with_borrow_mut(|a| {
        if let Some(b) = a.as_mut().and_then(|a| a.estimate.as_mut()) {
            b.include(count, width, size)?;
        }
        Ok(())
    })
}

pub(super) fn merged() {
    ACTIVE.with_borrow_mut(|a| {
        if let Some(a) = a {
            a.merges += 1;
        }
    });
}

// Publications and temporary page writes share one cut counter.
pub(crate) fn publish(f: impl FnOnce(&mut usize) -> crate::Result<bool>) -> crate::Result<()> {
    ACTIVE.with_borrow_mut(|a| {
        let a = a.as_mut().unwrap();
        let before = a.left;
        let complete = f(&mut a.left)?;
        a.publications += before - a.left;
        if !complete {
            a.interrupted = true;
            return Err("interrupted sort publication".into());
        }
        Ok(())
    })
}

// Unpublished redo, move pairs and directory pages are not checkpoints.
pub(crate) fn stage(write: impl FnOnce() -> crate::Result<()>) -> crate::Result<()> {
    ACTIVE.with_borrow_mut(|a| {
        let a = a.as_mut().unwrap();
        if a.left == 0 {
            a.interrupted = true;
            return Err("interrupted temporary plan".into());
        }
        a.left -= 1;
        a.staged += 1;
        write()
    })
}

// Reuse only page numbers handed out by this pass. Neither a journal
// address per reserved page nor its contents are allocated up front.
pub(crate) fn direct<T>(
    pages: Box<dyn Pages>,
    capacity: usize,
    limit: usize,
    build: impl FnOnce() -> crate::Result<T>,
) -> crate::Result<T> {
    let arena = Arena {
        direct: Some(pages),
        capacity,
        left: usize::MAX,
        limit,
        ..Arena::default()
    };
    assert!(ACTIVE.replace(Some(arena)).is_none());
    let result = build();
    let arena = ACTIVE.take().unwrap();
    assert_eq!(arena.free.len(), arena.allocated);
    println!(
        "direct_scratch pages={capacity} peak_pages={} sort_writes={} stage_writes={} merges={}",
        arena.peak,
        usize::MAX - arena.left - arena.publications - arena.staged,
        arena.staged,
        arena.merges
    );
    result
}

pub(crate) fn project<T>(
    disk: &mut Vec<Block>,
    pages: impl ExactSizeIterator<Item = usize> + Clone,
    limit: usize,
    left: &mut usize,
    build: impl FnOnce(&mut Vec<Block>) -> crate::Result<T>,
) -> crate::Result<Option<T>> {
    // Only verified S addresses. Transfer ownership temporarily, including
    // on an interrupted write. The working page directory is ephemeral.
    let arena = Arena {
        blocks: pages
            .clone()
            .map(|i| std::mem::replace(&mut disk[i], [0; PAGE]))
            .collect(),
        allocated: pages.len(),
        free: (0..pages.len()).rev().collect(),
        capacity: pages.len(),
        limit,
        left: *left,
        ..Arena::default()
    };
    assert!(ACTIVE.replace(Some(arena)).is_none());
    let result = build(disk);
    let arena = ACTIVE.take().unwrap();
    assert_eq!(arena.free.len(), pages.len());
    for (addr, b) in pages.clone().zip(arena.blocks) {
        disk[addr] = b;
    }
    println!(
        "sort_pages={} peak_pages={} sort_writes={} merges={} interrupted={} checkpoint_writes={} stage_writes={}",
        pages.len(),
        arena.peak,
        *left - arena.left - arena.publications - arena.staged,
        arena.merges,
        arena.interrupted,
        arena.publications,
        arena.staged
    );
    *left = arena.left;
    if arena.interrupted {
        return Ok(None);
    }
    result.map(Some)
}

pub(super) enum Backing {
    Anonymous(File),
    Scratch(RefCell<Vec<Option<usize>>>),
}

impl Backing {
    pub(super) fn open(dir: &File) -> crate::Result<Self> {
        if active() {
            Ok(Self::Scratch(RefCell::default()))
        } else {
            crate::ffi::temporary(dir).map(Self::Anonymous)
        }
    }

    pub(super) fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let indices = match self {
            Self::Anonymous(f) => return f.read_exact_at(buf, offset),
            Self::Scratch(indices) => indices,
        };
        let i = offset as usize / PAGE;
        assert_eq!((buf.len(), offset as usize % PAGE), (PAGE, 0));
        let index = indices
            .borrow()
            .get(i)
            .copied()
            .flatten()
            .ok_or_else(|| io::Error::other("unwritten sort page"))?;
        ACTIVE.with_borrow(|a| {
            let a = a.as_ref().unwrap();
            if let Some(pages) = &a.direct {
                pages
                    .read(index, buf.try_into().unwrap())
                    .map_err(io::Error::other)
            } else {
                buf.copy_from_slice(&a.blocks[index]);
                Ok(())
            }
        })
    }

    pub(super) fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        let indices = match self {
            Self::Anonymous(f) => return f.write_all_at(buf, offset),
            Self::Scratch(indices) => indices,
        };
        assert_eq!((buf.len(), offset as usize % PAGE), (PAGE, 0));
        ACTIVE.with_borrow_mut(|a| {
            let a = a.as_mut().unwrap();
            if a.left == 0 {
                a.interrupted = true;
                return Err(io::Error::other("interrupted sort"));
            }
            let i = offset as usize / PAGE;
            let mut rows = indices.borrow_mut();
            if i >= a.capacity {
                return Err(io::Error::other("sort capacity"));
            }
            if i >= rows.len() {
                rows.resize(i + 1, None);
            }
            let index = match rows[i] {
                Some(index) => index,
                None => {
                    let index = match a.free.pop() {
                        Some(index) => index,
                        None if a.allocated < a.capacity => {
                            if a.direct.is_none() {
                                a.blocks.push([0; PAGE]);
                            }
                            a.allocated += 1;
                            a.allocated - 1
                        }
                        None => return Err(io::Error::other("sort capacity")),
                    };
                    a.peak = a.peak.max(a.allocated - a.free.len());
                    rows[i] = Some(index);
                    index
                }
            };
            if let Some(pages) = &a.direct {
                pages
                    .write(index, buf.try_into().unwrap())
                    .map_err(io::Error::other)?;
            } else {
                a.blocks[index].copy_from_slice(buf);
            }
            a.left -= 1;
            Ok(())
        })
    }

    pub(super) fn sync_data(&self) -> io::Result<()> {
        match self {
            Self::Anonymous(f) => f.sync_data(),
            Self::Scratch(_) => Ok(()),
        }
    }

    pub(super) fn set_len(&self, len: u64) -> io::Result<()> {
        match self {
            Self::Anonymous(f) => f.set_len(len),
            Self::Scratch(indices) => {
                assert_eq!(len, 0);
                ACTIVE.with_borrow_mut(|a| {
                    a.as_mut()
                        .unwrap()
                        .free
                        .extend(indices.borrow_mut().drain(..).flatten())
                });
                Ok(())
            }
        }
    }
}

impl Drop for Backing {
    fn drop(&mut self) {
        if let Self::Scratch(_) = self {
            self.set_len(0).unwrap();
        }
    }
}
