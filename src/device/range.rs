// SPDX-License-Identifier: GPL-2.0-only
//! Linux block node coordinates. A partition is a byte range of its immediate
//! parent. Never descend into the storage stack or add this offset to I/O.
use super::require;
use crate::{Result, geometry::BLOCK};
use std::{
    fs::{self, Metadata},
    ops::Range,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Extent {
    pub node: PathBuf,
    pub parent: PathBuf,
    pub bytes: Range<u64>,
}

fn attr(node: &Path, name: &str) -> Result<String> {
    let path = node.join(name);
    let data = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(data.strip_suffix('\n').unwrap_or(&data).to_owned())
}

fn sectors(node: &Path, name: &str) -> Result<u64> {
    // sysfs start and size are in 512-byte sectors, even on 4Kn.
    attr(node, name)?
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(512))
        .ok_or_else(|| format!("invalid block {name}"))
}

fn partition(node: &Path) -> Result<bool> {
    node.join("partition")
        .try_exists()
        .map_err(|e| e.to_string())
}

fn bounds(start: u64, len: u64, capacity: u64) -> Result<Range<u64>> {
    let end = start.checked_add(len).ok_or("block range overflow")?;
    require(len > 0 && end <= capacity, "invalid block range")?;
    Ok(start..end)
}

#[derive(Clone, Copy)]
pub(super) enum Access {
    Offline { write: bool },
    MountedEstimate,
}

fn visible(node: &Path, mounts: &str, access: Access) -> Result<()> {
    let id = attr(node, "dev")?;
    let mut found = false;
    for line in mounts.lines() {
        let mounted = line.split_whitespace().nth(2).ok_or("invalid mountinfo")?;
        if mounted == id && matches!(access, Access::MountedEstimate) {
            require(
                line.split_once(" - ")
                    .is_some_and(|(_, tail)| tail.starts_with("ext4 ")),
                "expected a mounted ext4 filesystem",
            )?;
            found = true;
            continue;
        }
        require(
            mounted != id,
            if cfg!(e4gr_qemu) {
                "guest disk mounted"
            } else {
                "block device mounted"
            },
        )?;
    }
    require(
        found || matches!(access, Access::Offline { .. }),
        "ext4 mount not visible",
    )?;
    require(
        fs::read_dir(node.join("holders"))
            .map_err(|e| e.to_string())?
            .next()
            .is_none(),
        "block device has holders",
    )?;
    require(
        !matches!(access, Access::Offline { write: true }) || attr(node, "ro")? == "0",
        "read-only block device",
    )
}

pub(crate) fn dev_id(dev: u64) -> String {
    // Linux userspace dev_t, including high minor bits.
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffffff00);
    format!("{major}:{minor}")
}

pub(crate) fn inspect(meta: &Metadata, write: bool) -> Result<Extent> {
    inspect_for(meta, Access::Offline { write })
}

pub(super) fn inspect_for(meta: &Metadata, access: Access) -> Result<Extent> {
    require(meta.file_type().is_block_device(), "expected block device")?;
    let id = dev_id(meta.rdev());
    let node = fs::canonicalize(format!("/sys/dev/block/{id}")).map_err(|e| e.to_string())?;
    require(attr(&node, "dev")? == id, "block device number changed")?;
    let mounts = fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
    require(!mounts.is_empty(), "missing mount table")?;
    visible(&node, &mounts, access)?;
    let (parent, start) = if partition(&node)? {
        let parent = node.parent().ok_or("missing partition parent")?;
        let write = matches!(access, Access::Offline { write: true });
        visible(parent, &mounts, Access::Offline { write })?;
        (parent.to_owned(), sectors(&node, "start")?)
    } else {
        (node.clone(), 0)
    };
    let capacity = sectors(&parent, "size")?;
    let bytes = bounds(start, sectors(&node, "size")?, capacity)?;
    require(
        !cfg!(e4gr_qemu) || (start.is_multiple_of(BLOCK) && bytes.end.is_multiple_of(BLOCK)),
        "unaligned block range",
    )?;
    // Inspect kernel-visible partitions only. Selecting a partitioned
    // parent also fails this overlap check.
    for entry in fs::read_dir(&parent).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            continue;
        }
        let other = entry.path();
        if other == node || !partition(&other)? {
            continue;
        }
        let span = bounds(
            sectors(&other, "start")?,
            sectors(&other, "size")?,
            capacity,
        )?;
        require(
            span.end <= bytes.start || bytes.end <= span.start,
            "overlapping partition",
        )?;
    }
    Ok(Extent {
        node,
        parent,
        bytes,
    })
}

#[test]
fn linux_range_coordinates() {
    assert_eq!(dev_id(0x801), "8:1");
    assert_eq!(dev_id(0x10_0801), "8:257");
    assert_eq!(dev_id(0x0010_0000_0000_0801), "1048584:1");
    assert_eq!(bounds(4096, 8192, 12288).unwrap(), 4096..12288);
    assert!(bounds(4096, 8192, 12287).is_err());
    assert!(bounds(0, 0, 4096).is_err());
    assert!(bounds(u64::MAX, 1, u64::MAX).is_err());
}
