// SPDX-License-Identifier: GPL-2.0-only
//! A duplicate of the open source descriptor, never a pathname or a
//! second image. The merge session can publish checkpoints while the
//! projection is running, so only its verified stores may advance the stamp.
use super::*;
use block_io::Stamp;
use std::rc::Rc;
use std::{cell::Cell, fs::File, os::unix::fs::FileExt, time::Instant};

pub(in crate::journal::v5) struct Input {
    file: File,
    len: u64,
    fs_blocks: u64,
    stamp: Cell<Stamp>,
    probes: Option<u64>,
}

impl Input {
    pub fn new(file: &File, len: u64) -> Result<Self> {
        let stamp = Stamp::read(file)?;
        stamp.check_length(file, len)?;
        Ok(Self {
            file: file.try_clone().map_err(|e| e.to_string())?,
            len,
            fs_blocks: len / BS as u64,
            stamp: Cell::new(stamp),
            probes: None,
        })
    }

    pub fn live(file: &block_io::FileBlocks, h: &Header) -> Result<Self> {
        let mut input = Self::new(file.source(), h.volume_blocks as u64 * BS as u64)?;
        let found = file.discover()?.ok_or("missing projection journal")?;
        require(
            h.phase == PLANNING && found.header == *h && found.copies == 2,
            "wrong projection journal",
        )?;
        input.check()?;
        input.fs_blocks = h.blocks as u64;
        input.probes = Some(Grid::V5.positions(h.volume_blocks as u64).count() as u64);
        Ok(input)
    }

    pub fn page(&self, addr: usize, page: &mut Block) -> Result<()> {
        require(
            (addr as u64) < self.fs_blocks,
            "temporary read outside volume",
        )?;
        self.file
            .read_exact_at(page, addr as u64 * BS as u64)
            .map_err(|e| format!("temporary read at {addr}: {e}"))
    }

    // S work pages and D0/D1 staging have no durability dependency.
    // The completed checkpoint is flushed separately before publication.
    pub fn temporary(&self, addr: usize, page: &Block) -> Result<()> {
        require(
            (addr as u64) < self.fs_blocks,
            "temporary write outside volume",
        )?;
        self.check()?;
        block_io::write_page(&self.file, addr as u64 * BS as u64, page)
            .map_err(|e| format!("temporary write at {addr}: {e}"))?;
        let mut actual = [0; BS];
        self.page(addr, &mut actual)?;
        require(&actual == page, "temporary page mismatch")?;
        self.written()
    }

    pub fn check(&self) -> Result<()> {
        let now = Stamp::read(&self.file)?;
        now.check_length(&self.file, self.len)?;
        require(now == self.stamp.get(), "projection input changed")
    }

    pub fn written(&self) -> Result<()> {
        let now = Stamp::read(&self.file)?;
        now.check_length(&self.file, self.len)?;
        self.stamp.set(now);
        Ok(())
    }

    // Before a header repair or a merge publication can change the
    // journal, bind the original grid to the authorized planning image.
    pub(super) fn bind(&mut self, h: &Header, disk: &[Block]) -> Result<()> {
        self.probes = None;
        require(
            h.phase == PLANNING && self.len == h.volume_blocks as u64 * BS as u64,
            "not planning input",
        )?;
        self.check()?;
        let mut probes = 0;
        let found = discovery::search(h.volume_blocks as u64, |addr, out| {
            probes += 1;
            self.file
                .read_exact_at(out, addr * BS as u64)
                .map_err(|e| format!("projection grid read: {e}"))
        })?
        .ok_or("missing projection journal")?;
        require(found.header == *h, "wrong projection journal")?;
        found.unchanged(disk)?;
        self.check()?;
        self.probes = Some(probes);
        Ok(())
    }

    pub fn analyze(&self, mut opts: crate::Options) -> Result<()> {
        let probes = self.probes.ok_or("unverified projection input")?;
        require(
            opts.write_map && !opts.auto_scratch && opts.grid == Some(Grid::V5),
            "unexpected projection options",
        )?;
        self.check()?;
        crate::configure_memory(&mut opts)?;
        println!(
            "projection_input=descriptor bytes={} probes={probes}",
            self.len
        );
        crate::analyze_scanned(
            opts,
            &self.file,
            self.len,
            &|| self.check(),
            Instant::now(),
            probes,
        )?;
        self.check()
    }
}

pub(in crate::journal::v5) struct Work(pub Rc<Input>, pub Runs);

impl crate::inventory::external::scratch::Pages for Work {
    fn read(&self, index: usize, page: &mut Block) -> Result<()> {
        self.0.page(self.1.get(index).ok_or("sort capacity")?, page)
    }
    fn write(&self, index: usize, page: &Block) -> Result<()> {
        self.0
            .temporary(self.1.get(index).ok_or("sort capacity")?, page)
    }
}

#[test]
fn projection_requires_the_selected_header_and_matching_slots() -> Result<()> {
    let dir = crate::ffi::index_dir(std::path::Path::new("/tmp"))?;
    let file = crate::ffi::temporary(&dir)?;
    let h = test_header();
    let len = (h.blocks * BS) as u64;
    file.set_len(len).unwrap();
    let mut disk = vec![[0; BS]; h.blocks];
    for addr in h.positions() {
        disk[addr] = h.encode();
        file.write_all_at(&disk[addr], (addr * BS) as u64).unwrap();
    }
    let mut input = Input::new(&file, len)?;
    input.bind(&h, &disk)?;
    assert_eq!(input.probes, Some(2));
    let mut other = h.clone();
    other.map_hash[0] ^= 1;
    assert_eq!(
        input.bind(&other, &disk).unwrap_err(),
        "wrong projection journal"
    );
    assert!(input.probes.is_none());
    disk[h.slots[0]][0] ^= 1;
    assert_eq!(
        input.bind(&h, &disk).unwrap_err(),
        "journal changed during open"
    );
    assert!(input.probes.is_none());
    Ok(())
}

#[test]
fn projection_rechecks_the_open_file() -> Result<()> {
    let dir = crate::ffi::index_dir(std::path::Path::new("/tmp"))?;
    let file = crate::ffi::temporary(&dir)?;
    file.set_len(BS as u64).unwrap();
    let input = Input::new(&file, BS as u64)?;
    let args = ["--image", "in.img", "--write-map", "--ipg=64"];
    let opts = crate::parse(args.into_iter().map(Into::into))?.unwrap();
    assert_eq!(
        input.analyze(opts).unwrap_err(),
        "unverified projection input"
    );
    input.check()?;
    file.set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap();
    assert_eq!(input.check().unwrap_err(), "projection input changed");
    file.set_len(BS as u64 - 1).unwrap();
    assert_eq!(input.check().unwrap_err(), "projection length changed");
    assert_eq!(input.written().unwrap_err(), "projection length changed");
    Ok(())
}
