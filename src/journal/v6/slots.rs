// SPDX-License-Identifier: GPL-2.0-only
//! Private images and exclusive device claims. Opening uses no hints from the previous session.
//! Single-session publications only reread the four discovered slots.
use super::*;
use crate::image::{self, Grid};
use std::{
    fs::{self, File},
    os::unix::fs::{FileExt, OpenOptionsExt},
    sync::atomic::{AtomicU64, Ordering},
};

#[derive(Clone)]
pub(super) enum Access {
    Anonymous,
    #[cfg(e4gr_v6)]
    Device(std::sync::Arc<crate::device::Claim>),
}

impl Access {
    pub(super) fn check(&self, file: &File) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        match self {
            Self::Anonymous => {
                let meta = file.metadata().map_err(|e| e.to_string())?;
                require(
                    meta.is_file() && meta.nlink() == 0,
                    "expected anonymous lab image",
                )
            }
            #[cfg(e4gr_v6)]
            Self::Device(claim) => claim.check(file),
        }
    }
    pub(super) fn bind(&self, _h: &Header) -> Result<()> {
        match self {
            Self::Anonymous => Ok(()),
            #[cfg(e4gr_v6)]
            Self::Device(claim) => device::validate(claim, _h),
        }
    }
}

pub(super) struct Image {
    access: Access,
    pub(super) file: File,
    pub(super) audit: Audit,
    pub(super) mirror: Option<mirror::Session>,
    pub(super) external: Option<(File, u64)>,
    pub(super) reads: body::Reads,
    bytes: u64,
    positions: [u64; 2],
}

#[derive(Debug)]
pub(super) struct Selected {
    pub header: Header,
    pub missing: Option<usize>,
}

pub(super) fn length(file: &File) -> Result<u64> {
    #[cfg(e4gr_v6)]
    {
        use std::os::unix::fs::FileTypeExt;
        if file
            .metadata()
            .map_err(|e| e.to_string())?
            .file_type()
            .is_block_device()
        {
            return crate::ffi::device_geometry(file).map(|v| v.0);
        }
    }
    file.metadata().map(|m| m.len()).map_err(|e| e.to_string())
}

pub(super) fn preflight(file: &File) -> Result<()> {
    let volume = length(file)? / BLOCK;
    for grid in [Grid::Quarters, Grid::Thirds, Grid::Fifths] {
        image::discover(file, grid.positions(volume))?;
    }
    Ok(())
}

// Keep at most two candidate positions, even on a forged sparse image.
// Any additional signature (including an incomplete one) is ambiguous.
fn locate(file: &File) -> Result<Option<[u64; 2]>> {
    let bytes = length(file)?;
    let mut found = None;
    let mut candidates = Vec::new();
    let mut pair = [0u8; 8192];
    for pos in Grid::Fifths.positions(bytes / BLOCK) {
        file.read_exact_at(&mut pair, pos * BLOCK)
            .map_err(|e| e.to_string())?;
        for (parity, raw) in pair.chunks_exact(4096).enumerate() {
            if !raw.starts_with(b"E4GRJNL") {
                continue;
            }
            require(raw.starts_with(MAGIC), "foreign journal on search grid")?;
            if candidates.last() != Some(&pos) {
                require(candidates.len() < 2, "extra journal position")?;
                candidates.push(pos);
            }
            let p: &Page = raw.try_into().unwrap();
            if p[END..] != codec::digest(p)? {
                continue;
            }
            let h = Header::decode(p)?;
            require(
                h.bytes == bytes && h.seq % 2 == parity as u64 && h.slots.contains(&pos),
                "misplaced journal or wrong length",
            )?;
            require(
                *found.get_or_insert(h.slots) == h.slots,
                "conflicting slot pairs",
            )?;
        }
    }
    if candidates.is_empty() {
        return Ok(None);
    }
    let positions = found.ok_or("no intact journal on search grid")?;
    require(
        candidates.iter().all(|p| positions.contains(p)),
        "unrelated damaged journal",
    )?;
    Ok(Some(positions))
}

impl Image {
    pub(super) fn blank(bytes: u64) -> Result<File> {
        static ID: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "e4gr-v6-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        let file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| e.to_string())?;
        fs::remove_file(path).map_err(|e| e.to_string())?;
        file.set_len(bytes).map_err(|e| e.to_string())?;
        Ok(file)
    }

    pub fn new(init: &Header) -> Result<Self> {
        Self::seeded(init, &[])
    }

    pub(super) fn seeded(init: &Header, source: &[Page]) -> Result<Self> {
        init.validate()?;
        require(init.phase == Phase::Init, "expected INIT")?;
        let file = Self::blank(init.bytes)?;
        if !source.is_empty() {
            require(source.len() as u64 == init.blocks, "wrong source size")?;
            file.write_all_at(source.as_flattened(), 0)
                .map_err(|e| e.to_string())?;
        }
        Self::initialize(
            init,
            file,
            if source.is_empty() {
                Audit::Synthetic
            } else {
                Audit::Ext4
            },
        )
    }

    pub(super) fn initialize(init: &Header, file: File, audit: Audit) -> Result<Self> {
        Self::initialize_with(init, file, audit, |_| Ok(None))
    }

    pub(super) fn initialize_with(
        init: &Header,
        file: File,
        audit: Audit,
        before: impl FnOnce(&File) -> Result<Option<mirror::Session>>,
    ) -> Result<Self> {
        Self::initialize_on(init, file, audit, Access::Anonymous, before)
    }

    pub(super) fn check_init(init: &Header, file: &File, access: &Access) -> Result<()> {
        init.validate()?;
        access.check(file)?;
        access.bind(init)?;
        require(
            init.phase == Phase::Init && length(file)? == init.bytes,
            "invalid INIT source",
        )?;
        preflight(file)
    }

    pub(super) fn initialize_on(
        init: &Header,
        file: File,
        audit: Audit,
        access: Access,
        before: impl FnOnce(&File) -> Result<Option<mirror::Session>>,
    ) -> Result<Self> {
        Self::check_init(init, &file, &access)?;
        let mirror = before(&file)?;
        access.check(&file)?;
        let image = Self {
            access,
            file,
            audit,
            mirror,
            external: None,
            reads: Default::default(),
            bytes: init.bytes,
            positions: init.slots,
        };
        let page = init.encode()?;
        image.before_pair(None, init)?;
        image.store(1, &page)?;
        image.store(3, &page)?;
        image.record_pair(init)?;
        Ok(image)
    }

    pub(super) fn from_snapshot(input: &File, audit: Audit) -> Result<(Self, Selected)> {
        Self::open_on(input, audit, Access::Anonymous)
    }

    pub(super) fn reopen(&self) -> Result<(Self, Selected)> {
        Self::open_on(&self.file, self.audit, self.access.clone())
    }

    pub(super) fn open_on(input: &File, audit: Audit, access: Access) -> Result<(Self, Selected)> {
        Self::discover_on(input, audit, access)?
            .ok_or_else(|| "no intact journal on search grid".into())
    }

    pub(super) fn discover_on(
        input: &File,
        audit: Audit,
        access: Access,
    ) -> Result<Option<(Self, Selected)>> {
        let file = input.try_clone().map_err(|e| e.to_string())?;
        access.check(&file)?;
        #[cfg(e4gr_v6)]
        if matches!(access, Access::Device(_)) {
            for grid in [Grid::Quarters, Grid::Thirds] {
                image::discover(&file, grid.positions(length(&file)? / BLOCK))?;
            }
        }
        let Some(positions) = locate(&file)? else {
            return Ok(None);
        };
        let image = Self {
            access,
            audit,
            mirror: None,
            external: None,
            reads: Default::default(),
            positions,
            bytes: length(&file)?,
            file,
        };
        let selected = image.select()?;
        Ok(Some((image, selected)))
    }

    pub(super) fn masks_grid(&self, block: u64, page: &Page) -> bool {
        if !page.starts_with(b"E4GRJNL") {
            return false;
        }
        #[cfg(e4gr_v6)]
        if matches!(self.access, Access::Device(_)) {
            return crate::journal::Probes::new(self.bytes / BLOCK, None).contains(block);
        }
        state::grid_hits(self.bytes / BLOCK, block, block + 1)
    }

    fn offset(&self, slot: usize) -> u64 {
        (self.positions[slot / 2] + (slot % 2) as u64) * BLOCK
    }

    pub fn load(&self, slot: usize) -> Result<Page> {
        let mut p = [0; BLOCK as usize];
        self.file
            .read_exact_at(&mut p, self.offset(slot))
            .map_err(|e| e.to_string())?;
        Ok(p)
    }

    // Also used to inject damaged bytes in the lab.
    pub fn store(&self, slot: usize, p: &Page) -> Result<()> {
        self.file
            .write_all_at(p, self.offset(slot))
            .map_err(|e| e.to_string())?;
        self.file.sync_data().map_err(|e| e.to_string())?;
        require(self.load(slot)? == *p, "slot readback")
    }

    pub fn select(&self) -> Result<Selected> {
        require(length(&self.file)? == self.bytes, "image length changed")?;
        self.access.check(&self.file)?;
        let mut records = Vec::new();
        for slot in 0..4 {
            let p = self.load(slot)?;
            require(
                !p.starts_with(b"E4GRJNL") || p.starts_with(MAGIC),
                "foreign journal",
            )?;
            if p[END..] != codec::digest(&p)? {
                continue;
            }
            // An intact but unsupported or nonsensical record is a conflict.
            let h = Header::decode(&p)?;
            require(
                h.bytes == self.bytes
                    && h.slots == self.positions
                    && h.seq % 2 == (slot % 2) as u64,
                "wrong slot or geometry",
            )?;
            records.push((slot, h));
        }
        records.sort_unstable_by_key(|(_, h)| h.seq);
        for w in records.windows(2) {
            let old = &w[0].1;
            let new = &w[1].1;
            if old.seq == new.seq {
                require(old == new, "conflicting copies")?;
            } else {
                new.follows(old)?;
            }
        }
        let (slot, header) = records.pop().ok_or("no valid control page")?;
        self.access.bind(&header)?;
        let paired = records.last().is_some_and(|(_, h)| *h == header);
        Ok(Selected {
            header,
            missing: (!paired).then_some(slot ^ 2),
        })
    }

    pub(super) fn confirm(&self, expected: &Header) -> Result<()> {
        let selected = self.select()?;
        require(
            selected.header == *expected && selected.missing.is_none(),
            "pair not confirmed",
        )
    }

    // Control-only primitives for the independent page tests. Use the
    // fixed-object layer for sessions with real MAP and PARAMS pages.
    pub fn repair_slots(&self, expected: &Header) -> Result<()> {
        let selected = self.select()?;
        require(selected.header == *expected, "stale repair")?;
        self.before_pair(None, expected)?;
        if let Some(slot) = selected.missing {
            self.store(slot, &expected.encode()?)?;
        }
        self.record_pair(expected)
    }

    pub fn publish_slots(&self, next: &Header) -> Result<()> {
        self.publish_between(next, || Ok(()))
    }

    pub(super) fn publish_between(
        &self,
        next: &Header,
        between: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let current = self.select()?;
        require(current.missing.is_none(), "repair first")?;
        next.follows(&current.header)?;
        self.before_pair(Some(&current.header), next)?;
        let page = next.encode()?;
        let parity = (next.seq % 2) as usize;
        self.store(parity, &page)?;
        between()?;
        self.store(parity + 2, &page)?;
        self.record_pair(next)
    }
}

#[test]
fn legacy_preflight_and_damaged_first_publication() -> Result<()> {
    let file = Image::blank(32768 * BLOCK)?;
    for block in [8192, 10922, 6553] {
        let offset = (block + 1) * BLOCK;
        preflight(&file)?;
        file.write_all_at(b"E4GRJNL5", offset).unwrap();
        assert!(preflight(&file).is_err());
        file.write_all_at(&[0; 8], offset).unwrap();
    }
    file.write_all_at(MAGIC, 6554 * BLOCK).unwrap();
    assert!(locate(&file).is_err());
    assert!(preflight(&file).is_err());
    Ok(())
}
