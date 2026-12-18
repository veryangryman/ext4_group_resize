// SPDX-License-Identifier: GPL-2.0-only
//! Only safe methods on an exclusively owned, read-only libext2fs handle.
use crate::Result;
#[cfg(any(test, feature = "converter"))]
pub(crate) mod view;
use std::{
    ffi::{c_int, c_long, c_void},
    fs::File,
    os::fd::{AsRawFd, FromRawFd},
    ptr::NonNull,
};

#[repr(C)]
#[derive(Default)]
pub struct Group {
    pub block_map: u64,
    pub inode_map: u64,
    pub table: u64,
    pub free_inodes: u32,
    pub free_blocks: u32,
    pub flags: u32,
    pub unused: u32,
    pub directories: u32,
    pub prefix: u32,
    pub has_super: u32,
    pub reserved_gdt: u32,
}

#[repr(C)]
#[derive(Default)]
pub struct Inode {
    pub size: u64,
    pub sectors: u64,
    pub xattr: u64,
    pub mode: u32,
    pub flags: u32,
    pub links: u32,
    pub fast_symlink: u32,
    pub dind: u32,
}

#[derive(Default, PartialEq, Eq)]
pub struct Extent {
    pub physical: u64,
    pub logical: u64,
    pub len: u32,
    pub flags: u32,
}

type Handle = *mut c_void;
unsafe extern "C" {
    #[cfg(e4gr_v6)]
    fn egr_peak_rss_kib(children: c_int) -> c_long;
    fn egr_device_geometry(fd: c_int, bytes: *mut u64, seq: *mut u64, sector: *mut c_int) -> c_int;
    fn egr_index_dir(path: *const std::ffi::c_char) -> c_int;
    fn egr_available_bytes(fd: c_int, bytes: *mut u64) -> c_int;
    fn egr_tmpfile(dirfd: c_int) -> c_int;
    fn ext2fs_crc32c_le(seed: u32, data: *const u8, len: usize) -> u32;
    fn ext2fs_descriptor_block_loc2(fs: Handle, group_block: u64, index: u32) -> u64;
    fn egr_open(fd: c_int, blocks: u64, groups: u32, ipg: u32, out: *mut Handle) -> c_long;
    fn egr_free(fs: Handle);
    fn egr_read_stats(fs: Handle, bytes: *mut u64) -> c_int;
    fn egr_group(fs: Handle, g: u32, out: *mut Group) -> c_long;
    fn egr_bitmap(fs: Handle, g: u32, dest: *mut u8) -> c_int;
    fn egr_block_bitmap(fs: Handle, g: u32, dest: *mut u8) -> c_int;
    fn egr_details(fs: Handle, ino: u32, out: *mut Inode) -> c_long;
    fn egr_xattr(fs: Handle, ino: u32, block: u64, refs: *mut u32) -> c_long;
    fn egr_pointers(fs: Handle, block: u64, out: *mut u32) -> c_long;
    fn egr_directory(fs: Handle, ino: u32, block: u64, dest: *mut u8) -> c_long;
    fn egr_extent_open(fs: Handle, ino: u32, out: *mut Handle) -> c_long;
    fn egr_extent_next(
        handle: Handle,
        physical: *mut u64,
        logical: *mut u64,
        len: *mut u32,
        flags: *mut u32,
    ) -> c_long;
    fn egr_extent_free(handle: Handle);
    fn egr_inode(fs: Handle, ino: u32, size: *mut u64, mode: *mut u32, blocks: *mut u32) -> c_long;
    fn egr_read_mapped(fs: Handle, ino: u32, index: u64, block: *mut u64, dest: *mut u8) -> c_long;
}

pub struct Fs(NonNull<c_void>);

pub fn index_dir(path: &std::path::Path) -> Result<File> {
    use std::os::unix::ffi::OsStrExt;
    let path =
        std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| "invalid index path")?;
    // SAFETY: path lives across open. A successful call transfers a new fd.
    let fd = unsafe { egr_index_dir(path.as_ptr()) };
    if fd < 0 {
        return Err(format!(
            "open index directory: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(e4gr_v6)]
pub fn peak_rss_kib(children: bool) -> Option<u64> {
    // SAFETY: getrusage uses only a local output struct in the C shim.
    u64::try_from(unsafe { egr_peak_rss_kib(children.into()) }).ok()
}

pub fn available_bytes(dir: &File) -> Option<u64> {
    let mut bytes = 0;
    // SAFETY: the borrowed descriptor and output slot live through fstatvfs.
    (unsafe { egr_available_bytes(dir.as_raw_fd(), &mut bytes) } == 0).then_some(bytes)
}

pub fn temporary(dir: &File) -> Result<File> {
    // SAFETY: the directory stays open. No name or existing fd is reused.
    let fd = unsafe { egr_tmpfile(dir.as_raw_fd()) };
    if fd < 0 {
        return Err(format!(
            "create anonymous index (O_TMPFILE): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn device_geometry(file: &File) -> Result<(u64, u64, i32)> {
    let (mut bytes, mut seq, mut sector) = (0, 0, 0);
    // SAFETY: live descriptor and distinct, correctly sized ioctl outputs.
    if unsafe { egr_device_geometry(file.as_raw_fd(), &mut bytes, &mut seq, &mut sector) } != 0 {
        return Err(format!(
            "block geometry: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok((bytes, seq, sector))
}

pub fn crc32c(seed: u32, data: &[u8]) -> u32 {
    // SAFETY: the library consumes this slice synchronously, without mutation.
    unsafe { ext2fs_crc32c_le(seed, data.as_ptr(), data.len()) }
}

#[link(name = "crypto")]
unsafe extern "C" {
    fn SHA256(input: *const u8, len: usize, digest: *mut u8) -> *mut u8;
    fn EVP_MD_CTX_new() -> Handle;
    fn EVP_MD_CTX_free(ctx: Handle);
    fn EVP_sha256() -> *const c_void;
    fn EVP_DigestInit_ex(ctx: Handle, md: *const c_void, engine: Handle) -> c_int;
    fn EVP_DigestUpdate(ctx: Handle, data: *const u8, len: usize) -> c_int;
    fn EVP_DigestFinal_ex(ctx: Handle, out: *mut u8, len: *mut u32) -> c_int;
}

pub fn try_sha256(data: &[u8]) -> Result<[u8; 32]> {
    let mut digest = [0; 32];
    // SAFETY: OpenSSL reads exactly len bytes synchronously and writes 32 bytes.
    let result = unsafe { SHA256(data.as_ptr(), data.len(), digest.as_mut_ptr()) };
    if result.is_null() {
        return Err("SHA256 unavailable".into());
    }
    Ok(digest)
}

#[cfg(any(test, feature = "converter"))]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    try_sha256(data).unwrap()
}

pub struct Sha256(NonNull<c_void>);

impl Sha256 {
    pub fn new() -> Result<Self> {
        // SAFETY: sole owner of the opaque context, also freed on init failure.
        let ctx = Self(
            NonNull::new(unsafe { EVP_MD_CTX_new() }).ok_or("cannot allocate SHA256 context")?,
        );
        // SAFETY: built-in immutable digest descriptor and the live context.
        let md = unsafe { EVP_sha256() };
        if md.is_null()
            || unsafe { EVP_DigestInit_ex(ctx.0.as_ptr(), md, std::ptr::null_mut()) } != 1
        {
            return Err("cannot initialize SHA256".into());
        }
        Ok(ctx)
    }

    pub fn update(&mut self, bytes: &[u8]) -> Result<()> {
        // SAFETY: initialized context, exclusive access, synchronous read.
        if unsafe { EVP_DigestUpdate(self.0.as_ptr(), bytes.as_ptr(), bytes.len()) } != 1 {
            return Err("SHA256 update failed".into());
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<[u8; 32]> {
        self.finalize()
    }

    fn finalize(&mut self) -> Result<[u8; 32]> {
        let mut digest = [0; 32];
        let mut n = 0;
        // SAFETY: only SHA256 can be initialized. Both callers drop the
        // context or reinitialize it before any subsequent update.
        if unsafe { EVP_DigestFinal_ex(self.0.as_ptr(), digest.as_mut_ptr(), &mut n) } != 1
            || n != 32
        {
            return Err("SHA256 finalization failed".into());
        }
        Ok(digest)
    }
}

// The manifest reads millions of independent 4 KiB blocks. Keep only
// an empty, initialized context per thread. Taking ownership before the
// first update means any error drops the context instead of caching it.
pub(crate) fn block_sha256(data: &[u8]) -> Result<[u8; 32]> {
    use std::cell::Cell;
    thread_local! {
        static EMPTY: Cell<Option<Sha256>> = const { Cell::new(None) };
    }
    let mut ctx = match EMPTY.take() {
        Some(ctx) => ctx,
        None => Sha256::new()?,
    };
    ctx.update(data)?;
    let digest = ctx.finalize()?;
    // SAFETY: after a successful EVP_DigestFinal_ex, a null digest
    // reinitializes the live context with its previous algorithm.
    if unsafe { EVP_DigestInit_ex(ctx.0.as_ptr(), std::ptr::null(), std::ptr::null_mut()) } != 1 {
        return Err("cannot reinitialize block SHA256".into());
    }
    EMPTY.set(Some(ctx));
    Ok(digest)
}

#[test]
fn independent_block_hashes_do_not_change_the_stream() {
    let mut root = Sha256::new().unwrap();
    let mut bytes = Vec::new();
    for value in [0, 1, 255, 0, 42, 42, 1] {
        let block = [value; 4096];
        let digest = block_sha256(&block).unwrap();
        let expected = try_sha256(&block).unwrap();
        assert_eq!(digest, expected);
        root.update(&digest).unwrap();
        bytes.extend_from_slice(&expected);
    }
    assert_eq!(root.finish().unwrap(), try_sha256(&bytes).unwrap());
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        // SAFETY: exclusively owned pointer returned by EVP_MD_CTX_new.
        unsafe { EVP_MD_CTX_free(self.0.as_ptr()) }
    }
}

struct Cursor<'fs> {
    handle: NonNull<c_void>,
    _fs: &'fs mut Fs,
    ino: u32,
}
impl<'fs> Cursor<'fs> {
    fn open(fs: &'fs mut Fs, ino: u32) -> Result<Self> {
        let mut raw = std::ptr::null_mut();
        // SAFETY: fs stays exclusively borrowed until the cursor is freed.
        let rc = unsafe { egr_extent_open(fs.0.as_ptr(), ino, &mut raw) };
        if rc != 0 {
            return Err(format!("inode {ino}: cannot open extent tree ({rc})"));
        }
        Ok(Self {
            handle: NonNull::new(raw).ok_or("null extent cursor")?,
            _fs: fs,
            ino,
        })
    }
    fn next(&mut self) -> Result<Option<Extent>> {
        let mut e = Extent::default();
        // SAFETY: distinct outputs and an exclusively owned live cursor.
        match unsafe {
            egr_extent_next(
                self.handle.as_ptr(),
                &mut e.physical,
                &mut e.logical,
                &mut e.len,
                &mut e.flags,
            )
        } {
            -1 => Ok(None),
            0 => Ok(Some(e)),
            rc => Err(format!(
                "inode {}: extent tree read or checksum failed ({rc})",
                self.ino
            )),
        }
    }
}
impl Drop for Cursor<'_> {
    fn drop(&mut self) {
        // SAFETY: the cursor is freed exactly once before its Fs borrow ends.
        unsafe { egr_extent_free(self.handle.as_ptr()) }
    }
}

impl Fs {
    pub fn primary_gdt(&self, groups: u32) -> impl Iterator<Item = u64> + '_ {
        // SAFETY: called on the checked handle, first_data_block=0, 64 descriptors per block.
        (0..groups.div_ceil(64))
            .map(|i| unsafe { ext2fs_descriptor_block_loc2(self.0.as_ptr(), 0, i) })
    }

    pub fn open(file: &File, blocks: u64, groups: u32, ipg: u32) -> Result<Self> {
        let mut handle = std::ptr::null_mut();
        // SAFETY: fd lives through the call. The adapter opens its own handle,
        // checks the 4096-byte block size and sets the output only on success.
        let rc = unsafe { egr_open(file.as_raw_fd(), blocks, groups, ipg, &mut handle) };
        if rc != 0 {
            return Err(format!("libext2fs open or geometry check failed ({rc})"));
        }
        NonNull::new(handle)
            .map(Self)
            .ok_or("null ext2fs handle".into())
    }
    pub fn group(&mut self, g: u32) -> Result<Group> {
        let mut out = Group::default();
        // SAFETY: live handle, writable repr(C) output. Adapter checks g.
        let rc = unsafe { egr_group(self.0.as_ptr(), g, &mut out) };
        if rc != 0 {
            return Err(format!(
                "group {g}: descriptor checksum or layout error ({rc})"
            ));
        }
        Ok(out)
    }
    pub fn bytes_read(&mut self) -> Option<u64> {
        let mut bytes = 0;
        // SAFETY: the adapter copies one counter to a valid local variable.
        let rc = unsafe { egr_read_stats(self.0.as_ptr(), &mut bytes) };
        (rc == 0).then_some(bytes)
    }
    pub fn bitmap(&mut self, g: u32, buf: &mut [u8; 4096]) -> Result<bool> {
        // SAFETY: buffer spans exactly one block. No pointers are retained.
        match unsafe { egr_bitmap(self.0.as_ptr(), g, buf.as_mut_ptr()) } {
            0 => Ok(false),
            1 => Ok(true),
            -2 => Err(format!("group {g}: inode bitmap checksum mismatch")),
            _ => Err(format!("group {g}: cannot read inode bitmap")),
        }
    }
    pub fn block_bitmap(&mut self, g: u32, buf: &mut [u8; 4096]) -> Result<bool> {
        // SAFETY: one writable block, group index checked in C.
        match unsafe { egr_block_bitmap(self.0.as_ptr(), g, buf.as_mut_ptr()) } {
            0 => Ok(false),
            1 => Ok(true),
            -2 => Err(format!("group {g}: block bitmap checksum mismatch")),
            _ => Err(format!("group {g}: cannot read block bitmap")),
        }
    }
    pub fn details(&mut self, ino: u32) -> Result<Inode> {
        let mut v = Inode::default();
        // SAFETY: repr(C) output with no borrowed data from the inode cache.
        let rc = unsafe { egr_details(self.0.as_ptr(), ino, &mut v) };
        if rc != 0 {
            return Err(format!("inode {ino}: invalid inode or checksum ({rc})"));
        }
        Ok(v)
    }
    pub fn xattr(&mut self, ino: u32, block: u64) -> Result<u32> {
        let mut refs = 0;
        // SAFETY: the C side owns the data buffer and copies a single value.
        let rc = unsafe { egr_xattr(self.0.as_ptr(), ino, block, &mut refs) };
        if rc != 0 {
            return Err(format!("inode {ino}: invalid xattr block {block} ({rc})"));
        }
        Ok(refs)
    }
    pub fn pointers(&mut self, block: u64) -> Result<[u32; 1024]> {
        let mut words = [0; 1024];
        // SAFETY: array is exactly one block, aligned for u32.
        let rc = unsafe { egr_pointers(self.0.as_ptr(), block, words.as_mut_ptr()) };
        if rc != 0 {
            return Err(format!("cannot read resize pointer block {block} ({rc})"));
        }
        Ok(words.map(u32::from_le))
    }
    pub fn directory(&mut self, ino: u32, block: u64, buf: &mut [u8; 4096]) -> Result<()> {
        // SAFETY: the aligned C buffer is copied to a full writable block.
        let rc = unsafe { egr_directory(self.0.as_ptr(), ino, block, buf.as_mut_ptr()) };
        if rc != 0 {
            return Err(format!(
                "directory inode {ino}, block {block}: read or checksum failed ({rc})"
            ));
        }
        Ok(())
    }
    pub fn for_extents(
        &mut self,
        ino: u32,
        mut callback: impl FnMut(Extent) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = Cursor::open(self, ino)?;
        while let Some(e) = cursor.next()? {
            callback(e)?;
        }
        Ok(())
    }
    pub fn inode(&mut self, ino: u32) -> Result<(u64, u32, u32)> {
        let (mut size, mut mode, mut blocks) = (0, 0, 0);
        // SAFETY: distinct valid outputs borrowed only for this call.
        let rc = unsafe { egr_inode(self.0.as_ptr(), ino, &mut size, &mut mode, &mut blocks) };
        if rc != 0 {
            return Err(format!("inode {ino}: read failed ({rc})"));
        }
        Ok((size, mode, blocks))
    }
    pub fn mapped(&mut self, ino: u32, index: u64, buf: &mut [u8; 4096]) -> Result<u64> {
        let mut block = 0;
        // SAFETY: one writable block and a separate output for its address.
        let rc =
            unsafe { egr_read_mapped(self.0.as_ptr(), ino, index, &mut block, buf.as_mut_ptr()) };
        if rc != 0 {
            return Err(format!(
                "inode {ino} block {index}: mapping, read or checksum failed ({rc})"
            ));
        }
        Ok(block)
    }
}
impl Drop for Fs {
    fn drop(&mut self) {
        // SAFETY: only open constructs Fs and it cannot be cloned. No flush.
        unsafe { egr_free(self.0.as_ptr()) }
    }
}
