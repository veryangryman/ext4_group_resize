// SPDX-License-Identifier: GPL-2.0-only
//! Immutable sparse overlay for the test-only libext2fs channel.
pub(crate) mod stream;
use super::*;
use crate::{
    image::Header,
    inventory::{Checked, Inventory},
};

type Block = [u8; 4096];

pub(crate) struct View<'a> {
    disk: &'a [Block],
    patches: Vec<(usize, &'a Block)>,
}

impl<'a> View<'a> {
    pub fn new(disk: &'a [Block], mut patches: Vec<(usize, &'a Block)>) -> Result<Self> {
        patches.sort_unstable_by_key(|p| p.0);
        if patches.last().is_some_and(|p| p.0 >= disk.len())
            || patches.windows(2).any(|w| w[0].0 == w[1].0)
        {
            return Err("invalid view overlay".into());
        }
        Ok(Self { disk, patches })
    }
    pub fn get(&self, n: usize) -> Option<&'a Block> {
        match self.patches.binary_search_by_key(&n, |p| p.0) {
            Ok(i) => Some(self.patches[i].1),
            Err(_) => self.disk.get(n),
        }
    }
    pub fn block(&self, n: usize) -> Result<&'a Block> {
        self.get(n)
            .ok_or_else(|| "view block outside snapshot".into())
    }

    pub fn open(&self) -> Result<Reader<'_>> {
        let h = Header::snapshot(self.block(0)?, self.disk.len() as u64 * 4096)?;
        if h.blocks != self.disk.len() as u64 {
            return Err("snapshot size mismatch".into());
        }
        let mut handle = std::ptr::null_mut();
        // SAFETY: the channel borrows self synchronously and stores no
        // reference beyond the lifetime of this private Fs. No block can
        // be modified or reallocated during the scan.
        let rc = unsafe {
            egr_view_open(
                std::ptr::from_ref(self).cast(),
                lookup,
                h.blocks,
                h.groups,
                h.ipg,
                &mut handle,
            )
        };
        if rc != 0 {
            return Err(format!("libext2fs snapshot open failed ({rc})"));
        }
        Ok(Reader {
            fs: Fs(NonNull::new(handle).ok_or("null snapshot handle")?),
            header: h,
            _view: self,
        })
    }
    pub fn actual_root(
        &self,
        control: usize,
        verify: crate::inventory::manifest::Verify,
        seed: [u8; 16],
    ) -> Result<[u8; 32]> {
        // Bitmap and directory reads may cause another physical-order
        // window to be loaded. Keep the two library cursors independent.
        let mut current = self.open()?;
        let mut scan = self.open()?;
        crate::inventory::bounded::actual(
            (&mut current.fs, &mut scan.fs),
            &current.header,
            crate::inventory::proof::index_limit()?,
            crate::inventory::bounded::Observe {
                phases: None,
                inodes: None,
                allocated: &mut |span| {
                    if span.file_data && span.blocks.contains(&(control as u64)) {
                        return Err("external data overlap".into());
                    }
                    Ok(())
                },
            },
            verify,
            seed,
            |start, buf, _| {
                for (i, block) in buf.chunks_exact_mut(4096).enumerate() {
                    block.copy_from_slice(self.block(start as usize + i)?);
                }
                Ok(())
            },
        )
        .map(|census| census.root)
    }

    pub fn scan(&self, limit: usize) -> Result<(Header, Checked)> {
        let Reader {
            mut fs, header: h, ..
        } = self.open()?;
        let mut owners = Inventory::new(h.blocks, Some(limit));
        crate::scan::scan(&mut fs, &h, &mut [], Some(&mut owners))?;
        // Validate references during the walk. The comparison reads
        // directory blocks in pairs after releasing this inventory.
        let checked = owners.finish(&mut fs, &h, false)?;
        Ok((h, checked))
    }
}

// Never expose a replaceable Fs to the caller. It holds a C pointer to
// the borrowed view, which must outlive even error exits from tree walks.
pub(crate) struct Reader<'v> {
    fs: Fs,
    header: Header,
    _view: &'v View<'v>,
}
impl Reader<'_> {
    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn group(&mut self, group: u32) -> Result<Group> {
        self.fs.group(group)
    }

    pub fn trees(&mut self) -> Trees<'_> {
        Trees(&mut self.fs)
    }
}

// Only borrow a cursor. The owning Fs must not escape the lifetime of
// the view (or the file-backed channel) behind its native callback.
pub(crate) struct Trees<'a>(&'a mut Fs);
impl Trees<'_> {
    pub fn group(&mut self, group: u32) -> Result<Group> {
        self.0.group(group)
    }

    pub fn same_tree(
        &mut self,
        other: &mut Trees<'_>,
        old: u32,
        new: u32,
        directory: bool,
        mut check: impl FnMut(u64, u64, &Block, &Block) -> Result<bool>,
    ) -> Result<bool> {
        let mut left = Cursor::open(self.0, old)?;
        let mut right = Cursor::open(other.0, new)?;
        let (mut a, mut b) = ([0; 4096], [0; 4096]);
        loop {
            let (x, y) = (left.next()?, right.next()?);
            if x != y {
                return Ok(false);
            }
            let Some(e) = x else { return Ok(true) };
            // The independent scans already rejected holes and unwritten
            // extents in directories. Internal extent nodes have flags=0.
            if directory && e.flags == 1 {
                for i in 0..u64::from(e.len) {
                    let physical = e.physical + i;
                    left._fs.directory(old, physical, &mut a)?;
                    right._fs.directory(new, physical, &mut b)?;
                    if !check(physical, e.logical + i, &a, &b)? {
                        return Ok(false);
                    }
                }
            }
        }
    }
}

unsafe extern "C" {
    fn egr_view_open(
        context: *const c_void,
        lookup: unsafe extern "C" fn(*const c_void, u64) -> *const u8,
        blocks: u64,
        groups: u32,
        ipg: u32,
        out: *mut Handle,
    ) -> c_long;
}

unsafe extern "C" fn lookup(context: *const c_void, block: u64) -> *const u8 {
    // SAFETY: only view_open receives this callback and the matching
    // pointer. C copies at most one block before the next request.
    let view = unsafe { &*context.cast::<View<'_>>() };
    usize::try_from(block)
        .ok()
        .and_then(|n| view.get(n))
        .map_or(std::ptr::null(), |b| b.as_ptr())
}

#[test]
fn sparse_view_borrows_only_replacements() {
    let disk = vec![[0; 4096]; 8192];
    let first = [1; 4096];
    let last = [2; 4096];
    let view = View::new(&disk, vec![(8191, &last), (0, &first)]).unwrap();
    assert_eq!(view.patches.len(), 2);
    assert!(std::ptr::eq(view.block(0).unwrap(), &first));
    assert!(std::ptr::eq(view.block(4096).unwrap(), &disk[4096]));
    assert!(std::ptr::eq(view.block(8191).unwrap(), &last));
    assert!(view.block(8192).is_err());
    assert!(View::new(&disk, vec![(0, &first), (0, &last)]).is_err());
    assert!(View::new(&disk, vec![(8192, &last)]).is_err());
}
