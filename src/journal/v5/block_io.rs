// SPDX-License-Identifier: GPL-2.0-only
//! Live operations use the locked file descriptor.
//! The file, including incomplete transitions, survives process termination.
use super::*;
use std::{
    fs::{File, symlink_metadata},
    io::{Read, Write},
    os::unix::{
        fs::{FileExt, MetadataExt},
        io::AsRawFd,
    },
};

#[cfg(e4gr_qemu)]
mod guest;
mod plan_batch;
#[cfg(e4gr_device)]
mod primary;
pub(super) use plan_batch::PlanBatch;

const EIO: i32 = 5; // Linux

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Page {
    Exact,
    Retried,
    Missing,
}

// One physical block, with two independent probes only on Linux EIO.
fn probe(
    addr: usize,
    out: &mut Block,
    retry: bool,
    read: impl Fn(&mut Block) -> std::io::Result<usize>,
) -> Result<Page> {
    let err = match read(out) {
        Ok(BS) => return Ok(Page::Exact),
        Ok(_) => return Err(format!("short read at block {addr}")),
        Err(err) => err,
    };
    if !retry || err.raw_os_error() != Some(EIO) {
        return Err(format!("read block {addr}: {err}"));
    }
    let mut other = [0; BS];
    match (read(out), read(&mut other)) {
        (Err(x), Err(y)) if x.raw_os_error() == Some(EIO) && y.raw_os_error() == Some(EIO) => {
            out.fill(0);
            Ok(Page::Missing)
        }
        (Ok(BS), Ok(BS)) if *out == other => {
            println!("warning=transient_read address={addr} retries=2");
            Ok(Page::Retried)
        }
        _ => Err(format!("inconsistent read probes at block {addr}")),
    }
}

pub(super) trait BlockIo {
    fn blocks(&self) -> u64;
    fn read_block(&self, addr: u64, out: &mut Block) -> Result<()>;
    fn write_block(&mut self, addr: u64, data: &Block) -> Result<()>;
    fn sync(&mut self) -> Result<()>;

    // Check the external file even before restoring a missing slot.
    fn before_pair(&mut self, _h: &Header) -> Result<()> {
        Ok(())
    }
    fn confirmed(&mut self, _h: &Header) -> Result<()> {
        Ok(())
    }

    fn store(&mut self, addr: u64, data: &Block) -> Result<()> {
        require(addr < self.blocks(), "write outside image")?;
        self.write_block(addr, data)?;
        self.sync()?;
        let mut actual = [0; BS];
        self.read_block(addr, &mut actual)?;
        require(&actual == data, "block readback mismatch")
    }
}

impl BlockIo for [Block] {
    fn blocks(&self) -> u64 {
        self.len() as u64
    }

    fn read_block(&self, addr: u64, out: &mut Block) -> Result<()> {
        require(addr < self.blocks(), "read outside image")?;
        *out = self[addr as usize];
        Ok(())
    }

    fn write_block(&mut self, addr: u64, data: &Block) -> Result<()> {
        require(addr < self.blocks(), "write outside image")?;
        self[addr as usize] = *data;
        Ok(())
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Stamp {
    regular: bool,
    #[cfg(e4gr_device)]
    geometry: Option<(u64, u64, i32)>,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    pub fn read(file: &File) -> Result<Self> {
        let m = file.metadata().map_err(|e| e.to_string())?;
        Ok(Self {
            regular: m.is_file(),
            #[cfg(e4gr_device)]
            geometry: if m.is_file() {
                None
            } else {
                Some(crate::ffi::device_geometry(file)?)
            },
            len: m.len(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }

    pub fn check_length(&self, file: &File, len: u64) -> Result<()> {
        if self.regular {
            return require(self.len == len, "projection length changed");
        }
        #[cfg(e4gr_qemu)]
        return guest::recheck(file, len);
        #[cfg(e4gr_device)]
        {
            let geometry = crate::ffi::device_geometry(file)?;
            require(
                self.geometry == Some(geometry) && geometry.0 / BS as u64 * BS as u64 == len,
                "projection device changed",
            )
        }
        #[cfg(not(any(e4gr_qemu, e4gr_device)))]
        {
            let _ = file;
            Err("expected regular projection image".into())
        }
    }
}

#[cfg(any(e4gr_qemu, e4gr_device))]
impl FileBlocks {
    // sync_data does not evict the pages just written. Keep the exclusive
    // descriptor and its flags unchanged, and follow only its procfs link.
    // A device readback must never silently fall back to buffered I/O.
    pub fn cleanup_reader(&self) -> Result<Option<File>> {
        let locked = self.file.metadata().map_err(|e| e.to_string())?;
        if locked.is_file() {
            return Ok(None);
        }
        use std::os::unix::fs::OpenOptionsExt;
        const O_DIRECT: i32 = 0o40000;
        #[cfg(e4gr_qemu)]
        guest::recheck(&self.file, self.blocks * BS as u64)?;
        #[cfg(e4gr_device)]
        self.check_claim()?;
        let reader = File::options()
            .read(true)
            .custom_flags(O_DIRECT)
            .open(self.descriptor_path())
            .map_err(|e| format!("open direct cleanup reader: {e}"))?;
        let opened = reader.metadata().map_err(|e| e.to_string())?;
        require(
            (locked.dev(), locked.ino(), locked.rdev())
                == (opened.dev(), opened.ino(), opened.rdev()),
            "cleanup reader changed device",
        )?;
        Ok(Some(reader))
    }

    pub fn read_direct(&self, reader: &File, addr: u64) -> Result<Block> {
        #[repr(align(4096))]
        struct Aligned(Block);
        let mut page = Aligned([0; BS]);
        let size = reader
            .read_at(&mut page.0, self.offset(addr)?)
            .map_err(|e| format!("read block {addr}: {e}"))?;
        if size != BS {
            return Err(format!("short read at block {addr}"));
        }
        Ok(page.0)
    }
}

pub(super) struct FileBlocks {
    #[cfg(e4gr_device)]
    claim: Option<crate::device::Claim>,
    file: File,
    blocks: u64,
    pause_after: Option<usize>,
    before_sync: bool,
    #[cfg(feature = "converter")]
    pub(super) mirror: Option<Box<mirror::Mirror>>,
}

impl FileBlocks {
    #[cfg(test)]
    pub fn lab(file: File) -> Result<Self> {
        let meta = file.metadata().map_err(|e| e.to_string())?;
        require(
            meta.is_file() && meta.nlink() == 0 && meta.len().is_multiple_of(BS as u64),
            "expected private anonymous file",
        )?;
        Ok(Self {
            blocks: meta.len() / BS as u64,
            file,
            pause_after: None,
            before_sync: false,
            #[cfg(feature = "converter")]
            mirror: None,
            #[cfg(e4gr_device)]
            claim: None,
        })
    }

    #[cfg(test)]
    pub fn open(read_only: bool) -> Result<Self> {
        Self::open_image(std::path::Path::new("live.img"), read_only)
    }

    #[cfg(e4gr_device)]
    pub fn open_device(
        path: &std::path::Path,
        selection: &crate::device::Selection,
        read_only: bool,
        isolated: bool,
        proof: &str,
        op: String,
        command: String,
    ) -> Result<(Self, binding::Access)> {
        require(read_only || isolated, "device requires isolation")?;
        let (file, claim) = selection.claim(path, !read_only)?;
        let access = binding::Access::device(&claim, isolated, proof, op, command)?;
        let disk = Self {
            file,
            blocks: claim.len() / BS as u64,
            claim: Some(claim),
            pause_after: None,
            before_sync: false,
            mirror: None,
        };
        Ok((disk, access))
    }

    #[cfg(e4gr_device)]
    fn check_claim(&self) -> Result<()> {
        if let Some(claim) = &self.claim {
            claim.check(&self.file)?;
        }
        Ok(())
    }

    pub fn open_image(path: &std::path::Path, read_only: bool) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let before = symlink_metadata(path).map_err(|e| e.to_string())?;
        require(
            before.is_file() && before.nlink() == 1,
            "expected private image",
        )?;
        let file = File::options()
            .read(true)
            .write(!read_only)
            .custom_flags(0o400000 | 0o4000) // Linux O_NOFOLLOW | O_NONBLOCK
            .open(path)
            .map_err(|e| e.to_string())?;
        let lock = if read_only {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        lock.map_err(|e| format!("image lock: {e}"))?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        require(
            meta.is_file()
                && meta.nlink() == 1
                && before.dev() == meta.dev()
                && before.ino() == meta.ino(),
            "image changed during open",
        )?;
        require(
            meta.len() > 0 && meta.len().is_multiple_of(BS as u64),
            "unaligned image",
        )?;
        Ok(Self {
            file,
            blocks: meta.len() / BS as u64,
            pause_after: None,
            before_sync: false,
            #[cfg(feature = "converter")]
            mirror: None,
            #[cfg(e4gr_device)]
            claim: None,
        })
    }

    // A mirror scan can be as long as a full replay. Also check that
    // the image stayed put while the external descriptor was in use.
    #[cfg(feature = "converter")]
    pub(super) fn with_mirror(
        &mut self,
        run: impl FnOnce(&mut mirror::Mirror, &Self) -> Result<()>,
    ) -> Result<()> {
        let Some(mut mirror) = self.mirror.take() else {
            return Ok(());
        };
        let result = self.stable(|| run(&mut mirror, self).map_err(mirror::error));
        self.mirror = Some(mirror);
        result
    }

    pub fn stable<T>(&self, inspect: impl FnOnce() -> Result<T>) -> Result<T> {
        // A shared advisory lock cannot stop an unrelated writer. Detect
        // observable changes during a long scan of the same open file.
        // Guest device size is checked separately, not via st_size.
        #[cfg(e4gr_device)]
        self.check_claim()?;
        let before = Stamp::read(&self.file)?;
        let found = inspect()?;
        if before.regular {
            require(
                before.len == self.blocks * BS as u64 && before == Stamp::read(&self.file)?,
                "image changed during discovery",
            )?;
        } else {
            before.check_length(&self.file, self.blocks * BS as u64)?;
        }
        #[cfg(e4gr_device)]
        self.check_claim()?;
        Ok(found)
    }

    pub fn source(&self) -> &File {
        &self.file
    }

    pub fn discover(&self) -> Result<Option<discovery::Found>> {
        discovery::search(self.blocks, |addr, buf| self.grid_pair(addr, buf))
    }

    pub fn grid_pair(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        let n = self
            .file
            .read_at(buf, self.offset(addr)?)
            .map_err(|e| format!("grid read at block {addr}: {e}"))?;
        require(n == buf.len(), "short grid read")
    }

    #[cfg(feature = "converter")]
    pub fn check_reference(&self, access: &binding::Access, h: &Header) -> Result<()> {
        #[cfg(e4gr_device)]
        if let Some(claim) = &self.claim {
            access.check_device(h, claim)?;
        }
        access.check_reference(h)
    }

    // Only on entry. Internal rescans can observe a partially erased grid.
    pub fn selected_journal(
        &self,
        _access: &binding::Access,
        _diagnostic: bool,
    ) -> Result<Option<discovery::Found>> {
        let found = self.discover()?;
        #[cfg(e4gr_device)]
        if let Some(claim) = &self.claim {
            self.check_primary(claim, found.as_ref(), _access, _diagnostic)?;
        }
        Ok(found)
    }

    pub fn start_block(&self) -> Result<Block> {
        let mut first = [0; BS];
        self.read_block(0, &mut first)?;
        #[cfg(e4gr_device)]
        if let Some(claim) = &self.claim {
            self.confirm_primary(&first)?;
            require(
                first[1128..1144] == claim.expected_uuid(),
                "filesystem UUID mismatch",
            )?;
        }
        Ok(first)
    }

    pub fn preflight(&self, h: &Header, check: Check) -> Result<map::direct::Verified> {
        meter::phase("preflight")?;
        map::direct::verify(h, check, |addr, out, retry| self.page(addr, out, retry))
    }

    pub(super) fn page(&self, addr: usize, out: &mut Block, retry: bool) -> Result<Page> {
        let offset = self.offset(addr as u64)?;
        probe(addr, out, retry, |buf| self.file.read_at(buf, offset))
    }

    pub fn status(&self, access: &binding::Access, action: &str) -> Result<()> {
        let inspected = self.stable(|| {
            let Some(found) = self.selected_journal(access, true)? else {
                require(action == "status", "no verified header")?;
                return Ok(None);
            };
            let h = &found.header;
            let mut control = [0; BS];
            self.read_block(h.control as u64, &mut control)?;
            let check = match action {
                "status" => None,
                "check-map" => Some(Check::Map),
                "check-index" => Some(Check::Index),
                "check-plan" => Some(Check::Plan),
                "check-state" => Some(Check::State(found.rollback_start)),
                "check-overlay" => Some(Check::Overlay(found.rollback_start)),
                "check-views" => Some(Check::Views(found.rollback_start)),
                "check-objects" => Some(Check::Objects(found.rollback_start)),
                "check-actual" => Some(Check::Actual),
                "check-planning" => {
                    use completion::direct::prepare::{Restart, inspect_checkpoint};
                    require(h.phase == PLANNING, "not staged planning")?;
                    let verified = self.preflight(h, Check::Actual)?;
                    require(
                        !matches!(inspect_checkpoint(self, h, &verified)?, Restart::Cancel(_)),
                        "damaged planning checkpoint",
                    )?;
                    None
                }
                _ => return Err("unsupported diagnostic".into()),
            };
            if let Some(check) = check {
                self.preflight(h, check)?;
            }
            Ok(Some((found, sha256(&control))))
        })?;
        #[cfg(feature = "converter")]
        if let Some(mirror) = &self.mirror {
            mirror
                .status(inspected.as_ref().map(|(found, _)| &found.header))
                .map_err(mirror::error)?;
        }
        let Some((found, digest)) = inspected else {
            reportln!("status journal=not_found deep_check=not_run cleanup=unknown")?;
            return Ok(());
        };
        access.report(
            &found.header,
            found.copies,
            digest == found.header.control_hash,
        )
    }

    fn offset(&self, addr: u64) -> Result<u64> {
        require(addr < self.blocks(), "address outside image")?;
        Ok(addr * BS as u64) // bounded by the aligned u64 file length
    }

    pub fn descriptor_path(&self) -> String {
        format!("/proc/{}/fd/{}", std::process::id(), self.file.as_raw_fd())
    }
}

// A short write leaves the whole page unconfirmed. Never issue the suffix
// here: only recovery may retry, after reopening and checking the journal.
pub(super) fn write_page(file: &File, offset: u64, data: &Block) -> Result<()> {
    #[cfg(not(test))]
    crate::output::check_progress()?;
    match file.write_at(data, offset) {
        Ok(BS) => Ok(()),
        Ok(n) => Err(format!("short write: {n} of {BS} bytes")),
        Err(e) => Err(e.to_string()),
    }
}

impl BlockIo for FileBlocks {
    #[cfg(feature = "converter")]
    fn before_pair(&mut self, h: &Header) -> Result<()> {
        self.with_mirror(|m, _| m.check(h))
    }

    #[cfg(feature = "converter")]
    fn confirmed(&mut self, h: &Header) -> Result<()> {
        self.with_mirror(|m, image| m.record(image, h, false))
    }

    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read_block(&self, addr: u64, out: &mut Block) -> Result<()> {
        self.file
            .read_exact_at(out, self.offset(addr)?)
            .map_err(|e| format!("read block {addr}: {e}"))
    }

    fn write_block(&mut self, addr: u64, data: &Block) -> Result<()> {
        #[cfg(e4gr_qemu)]
        if !self.file.metadata().map_err(|e| e.to_string())?.is_file() {
            guest::recheck(&self.file, self.blocks * BS as u64)?;
        }
        #[cfg(e4gr_device)]
        if let Some(claim) = &self.claim {
            claim.check_geometry(&self.file)?;
        }
        write_page(&self.file, self.offset(addr)?, data)
            .map_err(|e| format!("write block {addr}: {e}"))?;
        if self.before_sync && self.pause_after == Some(1) {
            // Prove the guest already sees these bytes before cutting power.
            let mut visible = [0; BS];
            self.read_block(addr, &mut visible)?;
            require(&visible == data, "pre-sync readback mismatch")?;
            println!("pre-sync readback block={addr} ok");
            return wait_for_cut("before");
        }
        Ok(())
    }

    fn sync(&mut self) -> Result<()> {
        self.persist()?;
        if let Some(left) = &mut self.pause_after {
            *left -= 1;
            if *left == 0 {
                return wait_for_cut("after");
            }
        }
        Ok(())
    }
}

// The controller kills the process or the entire guest. Never acknowledge
// an unflushed write if the controller unexpectedly closes stdin.
fn wait_for_cut(point: &str) -> Result<()> {
    println!("paused {point} sync");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let _ = std::io::stdin().read_exact(&mut [0]);
    Err("unexpected continuation at sync".into())
}

impl FileBlocks {
    // A restart can see dirty header pages left by another process.
    // Only barriers associated with a new write count towards pause_after.
    pub fn persist(&self) -> Result<()> {
        self.file
            .sync_data()
            .map_err(|e| format!("sync image: {e}"))?;
        #[cfg(e4gr_device)]
        self.check_claim()?;
        Ok(())
    }

    pub fn arm(&mut self, pause: Option<usize>) -> Result<()> {
        require(pause != Some(0), "invalid sync number")?;
        self.pause_after = pause;
        #[cfg(test)]
        {
            self.before_sync = std::env::var_os("E4GR_TEST_BEFORE_SYNC").is_some();
        }
        require(
            !self.before_sync || pause.is_some(),
            "missing before-sync point",
        )
    }
}

impl Io {
    pub fn store(&mut self, disk: &mut [Block], addr: usize, data: &Block) -> Result<()> {
        disk.store(addr as u64, data)
    }
}

#[test]
fn memory_bounds() {
    let mut disk = [[0; BS]; 2];
    disk.store(1, &[7; BS]).unwrap();
    assert!(disk.store(2, &[9; BS]).is_err());
    assert!(disk.read_block(u64::MAX, &mut [0; BS]).is_err());
    assert_eq!(disk, [[0; BS], [7; BS]]);
}

#[test]
fn exact_file_io_rejects_short_reads_and_writes_past_end() -> Result<()> {
    let dir = crate::ffi::index_dir(std::path::Path::new("/tmp"))?;
    let file = crate::ffi::temporary(&dir)?;
    file.set_len(2 * BS as u64).map_err(|e| e.to_string())?;
    let mut target = FileBlocks {
        file,
        blocks: 2,
        pause_after: None,
        before_sync: false,
        #[cfg(feature = "converter")]
        mirror: None,
        #[cfg(e4gr_device)]
        claim: None,
    };
    target.store(1, &[42; BS])?;
    let mut page = [0; BS];
    target.read_block(0, &mut page)?;
    assert!(zero(&page));
    assert!(target.store(2, &[1; BS]).is_err());
    assert!(target.write_block(u64::MAX, &[1; BS]).is_err());
    assert_eq!(target.file.metadata().unwrap().len(), 2 * BS as u64);
    target.file.set_len(2 * BS as u64 - 1).unwrap();
    assert!(target.read_block(1, &mut page).is_err());
    Ok(())
}

#[test]
fn truncated_second_slot_is_a_grid_read_error() -> Result<()> {
    let dir = crate::ffi::index_dir(std::path::Path::new("/tmp"))?;
    let file = crate::ffi::temporary(&dir)?;
    let h = test_header();
    let [a, b] = h.positions();
    file.set_len(((b + 1) * BS - 1) as u64)
        .map_err(|e| e.to_string())?;
    file.write_all_at(&h.encode(), (a * BS) as u64)
        .map_err(|e| e.to_string())?;
    let target = FileBlocks {
        file,
        blocks: h.blocks as u64,
        pause_after: None,
        before_sync: false,
        #[cfg(feature = "converter")]
        mirror: None,
        #[cfg(e4gr_device)]
        claim: None,
    };
    assert_eq!(
        target.stable(|| target.discover()).err().as_deref(),
        Some("short grid read")
    );
    // The last probe now fits, but the window boundaries are stale.
    target
        .file
        .set_len(((b + 1) * BS) as u64)
        .map_err(|e| e.to_string())?;
    assert_eq!(
        target.stable(|| target.discover()).err().as_deref(),
        Some("image changed during discovery")
    );
    Ok(())
}

#[test]
fn failed_sync_or_readback_stops_publication() {
    struct Trace {
        sync_failure: bool,
        order: std::cell::RefCell<Vec<&'static str>>,
    }
    impl BlockIo for Trace {
        fn blocks(&self) -> u64 {
            1
        }
        fn read_block(&self, _: u64, out: &mut Block) -> Result<()> {
            self.order.borrow_mut().push("read");
            out.fill(0);
            Ok(())
        }
        fn write_block(&mut self, _: u64, _: &Block) -> Result<()> {
            self.order.get_mut().push("write");
            Ok(())
        }
        fn sync(&mut self) -> Result<()> {
            self.order.get_mut().push("sync");
            require(!self.sync_failure, "sync error")
        }
    }
    let mut trace = Trace {
        sync_failure: true,
        order: Default::default(),
    };
    assert_eq!(trace.store(0, &[1; BS]).unwrap_err(), "sync error");
    assert_eq!(trace.order.take(), ["write", "sync"]);
    trace.sync_failure = false;
    assert_eq!(
        trace.store(0, &[1; BS]).unwrap_err(),
        "block readback mismatch"
    );
    assert_eq!(trace.order.take(), ["write", "sync", "read"]);
}

#[test]
fn probe_distinguishes_persistent_transient_and_inconsistent_eio() {
    use std::cell::Cell;
    for (responses, expected) in [
        ([None, None, None], Ok(Page::Missing)),
        ([None, Some(7), Some(7)], Ok(Page::Retried)),
        (
            [None, None, Some(7)],
            Err("inconsistent read probes at block 12"),
        ),
        (
            [None, Some(1), Some(2)],
            Err("inconsistent read probes at block 12"),
        ),
    ] {
        let n = Cell::new(0);
        let mut buf = [9; BS];
        let result = probe(12, &mut buf, true, |b| {
            let i = n.get();
            n.set(i + 1);
            b.fill(responses[i].ok_or_else(|| std::io::Error::from_raw_os_error(EIO))?);
            Ok(BS)
        });
        assert_eq!(n.get(), 3);
        assert_eq!(result, expected.map_err(String::from));
        if result.is_ok() {
            assert_eq!(buf, [responses[1].unwrap_or(0); BS]);
        }
    }
    let mut buf = [0; BS];
    assert_eq!(
        probe(12, &mut buf, true, |_| Ok(BS - 1)).unwrap_err(),
        "short read at block 12"
    );
}
