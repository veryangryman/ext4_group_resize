// SPDX-License-Identifier: GPL-2.0-only
//! Explicit Linux block-device selection. No search for a matching disk.
pub(crate) mod range;
use crate::{Result, ffi, geometry::BLOCK, manifest};
use std::{
    fs::{self, File},
    os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub(crate) fn block_output() -> bool {
    [1, 2].into_iter().any(|fd| {
        fs::metadata(format!("/proc/self/fd/{fd}")).is_ok_and(|s| s.file_type().is_block_device())
    })
}

fn require(ok: bool, reason: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(reason.into()) }
}

#[derive(Clone)]
pub(crate) struct Selection {
    uuid: [u8; 16],
    part: Option<String>,
    #[cfg(e4gr_device)]
    previous: Option<(String, Option<String>)>,
}

fn id(value: &str, lengths: &[usize]) -> bool {
    let mut parts = value.split('-');
    lengths.iter().all(|&n| {
        parts
            .next()
            .is_some_and(|s| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit()))
    }) && parts.next().is_none()
}

impl Selection {
    pub fn new(uuid: &str, part: Option<String>) -> Result<Self> {
        let format = &[8, 4, 4, 4, 12];
        require(id(uuid, format), "invalid --expect-uuid")?;
        if let Some(p) = &part {
            require(id(p, format) || id(p, &[8, 2]), "invalid --expect-partuuid")?;
        }
        Ok(Self {
            uuid: manifest::decode_hex(&uuid.replace('-', ""))?,
            part: part.map(|p| p.to_ascii_lowercase()),
            #[cfg(e4gr_device)]
            previous: None,
        })
    }

    #[cfg(e4gr_device)]
    pub fn with_previous(mut self, wwid: String, part: Option<String>) -> Result<Self> {
        if let Some(p) = &part {
            require(
                id(p, &[8, 4, 4, 4, 12]) || id(p, &[8, 2]),
                "invalid --previous-partuuid",
            )?;
        }
        self.previous = Some((wwid, part.map(|p| p.to_ascii_lowercase())));
        Ok(self)
    }

    fn inspect(&self, path: &Path, write: bool) -> Result<Identity> {
        let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        let extent = range::inspect(&m, write)?;
        self.identify(m, extent)
    }

    fn identify(&self, m: fs::Metadata, extent: range::Extent) -> Result<Identity> {
        if extent.node != extent.parent {
            let part = self
                .part
                .as_ref()
                .ok_or("partition requires --expect-partuuid")?;
            let alias = fs::metadata(Path::new("/dev/disk/by-partuuid").join(part))
                .map_err(|e| format!("PARTUUID lookup: {e}"))?;
            require(alias.rdev() == m.rdev(), "partition identity mismatch")?;
        } else {
            require(self.part.is_none(), "expected partition")?;
        }
        let seq = fs::read_to_string(extent.parent.join("diskseq"))
            .map_err(|e| format!("diskseq: {e}"))?
            .trim()
            .parse()
            .map_err(|_| "invalid diskseq")?;
        #[cfg(e4gr_device)]
        let wwid = ["wwid", "device/wwid"]
            .into_iter()
            .find_map(|attr| fs::read_to_string(extent.parent.join(attr)).ok())
            .unwrap_or_default()
            .trim()
            .to_owned();
        Ok(Identity {
            node: (m.dev(), m.ino(), m.rdev()),
            extent,
            seq,
            #[cfg(e4gr_device)]
            wwid,
        })
    }

    // Only the diagnostic reader can use a shared descriptor. Never hand a
    // non-exclusive Claim to the ordinary analyzer or to recovery.
    pub fn mounted_estimate<T>(
        &self,
        path: &Path,
        sample: impl FnOnce(&File, u64) -> Result<T>,
    ) -> Result<T> {
        let inspect = || {
            let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
            let extent = range::inspect_for(&m, range::Access::MountedEstimate)?;
            self.identify(m, extent)
        };
        let identity = inspect()?;
        let file = File::options()
            .read(true)
            .custom_flags(0o400000) // O_NOFOLLOW
            .open(path)
            .map_err(|e| e.to_string())?;
        let claim = Claim {
            selection: self.clone(),
            path: path.to_owned(),
            identity,
            write: false,
        };
        let check = || {
            let m = file.metadata().map_err(|e| e.to_string())?;
            require(
                claim.identity.node == (m.dev(), m.ino(), m.rdev()) && inspect()? == claim.identity,
                "mounted device identity changed",
            )?;
            claim.check_geometry(&file)?;
            claim.check_uuid(&file)
        };
        check()?;
        let result = sample(&file, claim.len())?;
        check()?;
        Ok(result)
    }

    pub fn open(&self, path: &Path, write: bool) -> Result<(File, Claim)> {
        let (file, claim) = self.claim(path, write)?;
        claim.check_uuid(&file)?;
        Ok((file, claim))
    }

    // Physical identity only. Recovery can locate its journal even when
    // a torn write has destroyed the primary superblock.
    pub fn claim(&self, path: &Path, write: bool) -> Result<(File, Claim)> {
        let identity = self.inspect(path, write)?;
        let file = File::options()
            .read(true)
            .write(write)
            .custom_flags(0o200 | 0o400000) // Linux O_EXCL | O_NOFOLLOW
            .open(path)
            .map_err(|e| format!("exclusive device open: {e}"))?;
        file.try_lock().map_err(|e| format!("device flock: {e}"))?;
        let claim = Claim {
            selection: self.clone(),
            path: path.to_owned(),
            identity,
            write,
        };
        claim.check(&file)?;
        Ok((file, claim))
    }
}

#[derive(PartialEq, Eq)]
struct Identity {
    node: (u64, u64, u64),
    extent: range::Extent,
    seq: u64,
    #[cfg(e4gr_device)]
    wwid: String,
}

pub(crate) struct Claim {
    selection: Selection,
    path: PathBuf,
    identity: Identity,
    write: bool,
}

impl Claim {
    #[cfg(e4gr_device)]
    pub fn expected_uuid(&self) -> [u8; 16] {
        self.selection.uuid
    }

    #[cfg(e4gr_device)]
    pub fn writable(&self) -> bool {
        self.write
    }

    pub fn len(&self) -> u64 {
        let bytes = &self.identity.extent.bytes;
        bytes.end - bytes.start
    }

    pub fn check(&self, file: &File) -> Result<()> {
        let m = file.metadata().map_err(|e| e.to_string())?;
        require(
            self.identity.node == (m.dev(), m.ino(), m.rdev())
                && self.selection.inspect(&self.path, self.write)? == self.identity,
            "device identity changed",
        )?;
        self.check_geometry(file)
    }

    pub fn check_geometry(&self, file: &File) -> Result<()> {
        let (length, seq, sector) = ffi::device_geometry(file)?;
        require(
            length == self.len()
                && seq == self.identity.seq
                && matches!(sector, 512 | 1024 | 2048 | 4096)
                && length >= BLOCK
                && length.is_multiple_of(sector as u64),
            "device geometry mismatch",
        )
    }

    #[cfg(e4gr_device)]
    pub fn binding(&self) -> Result<(usize, Vec<u8>)> {
        let start = self.identity.extent.bytes.start;
        require(start.is_multiple_of(BLOCK), "unaligned device start")?;
        let id = self.identity_bytes(&self.identity.wwid, self.selection.part.as_deref())?;
        Ok((start.try_into().map_err(|_| "device offset too large")?, id))
    }

    #[cfg(e4gr_device)]
    pub fn previous_identity(&self) -> Result<Option<Vec<u8>>> {
        self.selection
            .previous
            .as_ref()
            .map(|(wwid, part)| self.identity_bytes(wwid, part.as_deref()))
            .transpose()
    }

    #[cfg(e4gr_device)]
    fn identity_bytes(&self, wwid: &str, part: Option<&str>) -> Result<Vec<u8>> {
        require(
            !wwid.is_empty() && wwid.bytes().all(|b| b.is_ascii_graphic()),
            "device requires sysfs WWID",
        )?;
        // The v5 range contains complete pages. Bind the final partial
        // sector(s) too, even though the journal can never address them.
        let mut id = self.len().to_le_bytes().to_vec();
        id.extend(self.selection.uuid);
        id.extend(part.unwrap_or_default().as_bytes());
        id.push(0);
        id.extend(wwid.as_bytes());
        Ok(id)
    }

    pub fn check_uuid(&self, file: &File) -> Result<()> {
        let mut raw = [0; 16];
        file.read_exact_at(&mut raw, 1024 + 104)
            .map_err(|e| e.to_string())?;
        require(raw == self.selection.uuid, "filesystem UUID mismatch")
    }
}

#[test]
fn explicit_device_ids() {
    let uuid = "01234567-89ab-cdef-8123-0123456789ab";
    assert!(Selection::new(uuid, Some("012345ab-03".into())).is_ok());
    assert!(Selection::new(uuid, Some(uuid.into())).is_ok());
    assert!(Selection::new(uuid, Some("../disk".into())).is_err());
    assert!(Selection::new(&uuid.replace('-', ""), None).is_err());
    assert!(Selection::new(uuid, Some("012345ab-03/".into())).is_err());
}

#[cfg(all(e4gr_device, test))]
#[test]
fn binding_covers_the_unused_tail_and_partition() {
    let mut claim = Claim {
        selection: Selection::new(
            "01234567-89ab-cdef-8123-0123456789ab",
            Some("01234567-03".into()),
        )
        .unwrap(),
        path: "/dev/example3".into(),
        identity: Identity {
            node: (1, 2, 3),
            extent: range::Extent {
                node: "example3".into(),
                parent: "example".into(),
                bytes: BLOCK..3 * BLOCK + 512,
            },
            seq: 7,
            wwid: "naa.1234".into(),
        },
        write: true,
    };
    let initial = claim.binding().unwrap();
    assert_eq!(initial.0, BLOCK as usize);
    claim.identity.seq += 1;
    claim.path = "/dev/renamed3".into();
    assert_eq!(initial, claim.binding().unwrap());
    claim.identity.extent.bytes.end -= 512;
    assert_ne!(initial, claim.binding().unwrap());
    claim.identity.extent.bytes.end += 512;
    claim.selection.part = Some("01234567-04".into());
    assert_ne!(initial, claim.binding().unwrap());
    claim.identity.extent.bytes.start += 512;
    assert!(claim.binding().is_err());
    claim.identity.extent.bytes.start -= 512;
    claim.identity.wwid.clear();
    assert!(claim.binding().is_err());
}
