// SPDX-License-Identifier: GPL-2.0-only
//! File-backed projection. No pointer into the file or journal escapes.
use super::*;
use crate::inventory::manifest::BlockDigest;
use std::cell::RefCell;

struct Channel<'a> {
    read: &'a Read<'a>,
    scratch: RefCell<Block>,
    error: RefCell<Option<String>>,
}

unsafe extern "C" fn lookup(context: *const c_void, addr: u64) -> *const u8 {
    // SAFETY: The channel outlives every handle opened for this callback.
    // native/view.c immediately copies the requested range before another
    // callback. Neither cursor retains this pointer or uses another thread.
    let channel = unsafe { &*context.cast::<Channel<'_>>() };
    if channel.error.borrow().is_none() {
        match (channel.read)(addr, &mut channel.scratch.borrow_mut()) {
            Ok(_) => return channel.scratch.as_ptr().cast(),
            Err(e) => *channel.error.borrow_mut() = Some(e),
        }
    }
    std::ptr::null()
}

pub(crate) type Read<'a> = dyn Fn(u64, &mut Block) -> Result<Option<BlockDigest>> + 'a;

// Keep the native handles inside this module. A caller only receives a
// scoped borrow, never an Fs containing a pointer to a stack-local channel.
fn with_channel<R>(
    header: &Header,
    read: &Read<'_>,
    run: impl FnOnce(&dyn Fn() -> Result<Fs>) -> Result<R>,
) -> Result<R> {
    let channel = Channel {
        read,
        scratch: RefCell::new([0; 4096]),
        error: RefCell::new(None),
    };
    let open = || {
        let mut handle = std::ptr::null_mut();
        // SAFETY: all handles stay local to this call. Their shared
        // callback only reads the projection, including during open/close.
        let rc = unsafe {
            egr_view_open(
                std::ptr::from_ref(&channel).cast(),
                lookup,
                header.blocks,
                header.groups,
                header.ipg,
                &mut handle,
            )
        };
        if rc != 0 {
            return Err(format!("libext2fs projection open failed ({rc})"));
        }
        Ok(Fs(NonNull::new(handle).ok_or("null projection handle")?))
    };
    let result = run(&open);
    // Preserve the first I/O error even if the library retried or returned
    // a generic short read. All handles are closed at this point.
    match channel.error.into_inner() {
        Some(err) => Err(err),
        None => result,
    }
}

pub(crate) fn with_trees<R>(
    header: &Header,
    read: &Read<'_>,
    run: impl FnOnce(Trees<'_>) -> Result<R>,
) -> Result<R> {
    with_channel(header, read, |open| run(Trees(&mut open()?)))
}

pub(crate) fn root(
    header: &Header,
    limit: usize,
    observe: crate::inventory::bounded::Observe<'_>,
    verify: crate::inventory::manifest::Verify,
    seed: [u8; 16],
    read: impl Fn(u64, &mut Block) -> Result<Option<BlockDigest>>,
) -> Result<[u8; 32]> {
    census(header, limit, observe, verify, seed, read).map(|c| c.root)
}

pub(crate) fn census(
    header: &Header,
    limit: usize,
    observe: crate::inventory::bounded::Observe<'_>,
    verify: crate::inventory::manifest::Verify,
    seed: [u8; 16],
    read: impl Fn(u64, &mut Block) -> Result<Option<BlockDigest>>,
) -> Result<crate::inventory::bounded::Census> {
    with_channel(header, &read, |open| {
        let mut current = open()?;
        let mut scan = open()?;
        crate::inventory::bounded::actual(
            (&mut current, &mut scan),
            header,
            limit,
            observe,
            verify,
            seed,
            |start, buf, digests| {
                for (i, block) in buf.chunks_exact_mut(4096).enumerate() {
                    digests[i] = read(start + i as u64, block.try_into().unwrap())?;
                }
                Ok(())
            },
        )
    })
}

#[test]
fn failed_superblock_lookup_keeps_the_original_error() {
    let calls = std::cell::Cell::new(0);
    let channel = Channel {
        read: &|addr, _| {
            calls.set(calls.get() + 1);
            Err(format!("projection EIO at {addr}"))
        },
        scratch: RefCell::new([0; 4096]),
        error: RefCell::new(None),
    };
    let mut handle = std::ptr::null_mut();
    // SAFETY: as in root(), channel lives across the synchronous open.
    let rc = unsafe {
        egr_view_open(
            std::ptr::from_ref(&channel).cast(),
            lookup,
            7936,
            8,
            512,
            &mut handle,
        )
    };
    assert_ne!(rc, 0);
    assert!(handle.is_null());
    assert_eq!(calls.get(), 1);
    assert_eq!(
        channel.error.into_inner().as_deref(),
        Some("projection EIO at 0")
    );
}
