// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use crate::{
    Result,
    geometry::{self, BLOCK},
};
use std::{fs::File, os::unix::fs::FileExt};

pub struct Header {
    pub blocks: u64,
    pub bpg: u32,
    pub ipg: u32,
    pub groups: u32,
    pub free_inodes: u32,
    pub free_blocks: u64,
    pub flags: [u32; 3],
    pub first_meta: u32,
    pub flex: u32,
    pub orphan: u32,
    pub lpf: u32,
    pub uuid: [u8; 16],
    pub creator_os: u32,
    pub csum_seed: u32,
    pub stable: bool,
}

fn u16le(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
pub fn le(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn pair(b: &[u8], low: usize, high: usize) -> u64 {
    u64::from(le(b, low)) | (u64::from(le(b, high)) << 32)
}
pub fn crc(mut c: u32, data: &[u8]) -> u32 {
    for b in data {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = (c >> 1) ^ if c & 1 == 1 { 0x82f63b78 } else { 0 };
        }
    }
    c
}

fn read(file: &File, buf: &mut [u8], offset: u64) -> Result<()> {
    file.read_exact_at(buf, offset)
        .map_err(|e| format!("read offset {offset}: {e}"))
}

// Windows are anchored at the end of the volume. Visit them in ascending
// order, starting with the possibly short window at the beginning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Grid {
    Quarters = 1,
    Thirds = 2,
    Fifths = 3,
}

pub(crate) const GRID_STEP: u64 = 262144;
impl Grid {
    // Discovery, reservation and staged recovery share this on-disk rule.
    pub const V5: Self = Self::Fifths;

    pub fn name(self) -> &'static str {
        match self {
            Self::Quarters => "quarters",
            Self::Thirds => "thirds",
            Self::Fifths => "fifths",
        }
    }
    pub fn positions(self, volume: u64) -> impl Iterator<Item = u64> {
        const STEP: u64 = GRID_STEP;
        let d = match self {
            Self::Quarters => 4,
            Self::Thirds => 3,
            Self::Fifths => 5,
        };
        let short = volume % STEP;
        (0..=volume / STEP).flat_map(move |i| {
            let end = short + i * STEP;
            let start = end.saturating_sub(STEP);
            let a = start + (end - start) / d;
            let b = start + (end - start) * (d - 1) / d;
            // A four-block short window can produce overlapping thirds.
            [a, b].into_iter().enumerate().filter_map(move |(i, x)| {
                (x != 0 && x + 1 < end && (i == 0 || a == 0 || x > a + 1)).then_some(x)
            })
        })
    }
}

// v5 draft grid. Both blocks matter, even when the first is empty.
pub fn discover(file: &File, positions: impl Iterator<Item = u64>) -> Result<u64> {
    let mut pair = [0u8; 8192];
    let mut probes = 0;
    for x in positions {
        read(file, &mut pair, x * BLOCK)?;
        probes += 1;
        for (slot, bytes) in pair.chunks_exact(4096).enumerate() {
            if bytes.starts_with(b"E4GRJNL") {
                return Err(format!(
                    "possible converter journal at block {} (slot {slot}), analysis stopped",
                    x + slot as u64
                ));
            }
        }
    }
    Ok(probes)
}

fn mmp(file: &File, s: &[u8], blocks: u64) -> Result<String> {
    let block = pair(s, 0x168, 0x16c);
    if block == 0 || block >= blocks {
        return Err("MMP block outside filesystem".into());
    }
    let mut buf = [0; 1024];
    read(file, &mut buf, block * BLOCK)?;
    let seed = if le(s, 96) & 0x2000 != 0 {
        le(s, 0x270)
    } else {
        crc(!0, &s[104..120])
    };
    if le(&buf, 0) != 0x4d4d50 || crc(seed, &buf[..1020]) != le(&buf, 1020) {
        return Err("MMP magic or checksum invalid".into());
    }
    let status = match le(&buf, 4) {
        0xff4d4d50 => "CLEAN",
        0xe24d4d50 => "FSCK",
        0..=0xe24d4d4f => "possibly active",
        _ => "unknown",
    };
    Ok(format!(
        "MMP block={block} status={status}, diagnostics only"
    ))
}

impl Header {
    pub fn read(file: &File, len: u64) -> Result<Self> {
        // Validate the fixed-size superblock before libext2fs allocates the GDT.
        let mut s = [0u8; 1024];
        read(file, &mut s, 1024)?;
        Self::parse_super(s, len, false, |s, blocks| mmp(file, s, blocks))
    }

    pub(crate) fn mounted(file: &File, len: u64) -> Result<Self> {
        let mut s = [0u8; 1024];
        read(file, &mut s, 1024)?;
        Self::parse_super(s, len, true, |_, _| Ok("MMP on mounted filesystem".into()))
    }

    #[cfg(any(test, feature = "converter"))]
    pub(crate) fn snapshot(first: &[u8; 4096], len: u64) -> Result<Self> {
        Self::parse_super(first[1024..2048].try_into().unwrap(), len, false, |_, _| {
            Ok("MMP on snapshot".into())
        })
    }

    fn parse_super(
        s: [u8; 1024],
        len: u64,
        mounted: bool,
        diagnose_mmp: impl FnOnce(&[u8], u64) -> Result<String>,
    ) -> Result<Self> {
        if u16le(&s, 56) != 0xef53 {
            return Err("invalid ext4 magic".into());
        }
        let flags = [le(&s, 92), le(&s, 96), le(&s, 100)];
        let [c, mut i, mut r] = flags;
        if r & 0x400 == 0 || s[0x175] != 1 {
            return Err(format!("metadata_csum CRC32C required, flags={flags:x?}"));
        }
        if crc(!0, &s[..1020]) != le(&s, 1020) {
            return Err("superblock checksum mismatch".into());
        }
        if i & 8 != 0 {
            return Err("journal_dev is not an ext4 filesystem image".into());
        }
        let blocks = pair(&s, 4, 0x150);
        if le(&s, 24) != 2 || le(&s, 20) != 0 {
            return Err("profile requires 4096 byte blocks and first_data_block=0".into());
        }
        if blocks == 0 || blocks > len / BLOCK {
            return Err(format!(
                "truncated or invalid image: ext4 blocks={blocks}, bytes={len}"
            ));
        }
        if i & 0x100 != 0 {
            return Err(diagnose_mmp(&s, blocks)?);
        }
        if c & 4 != 0 && (le(&s, 224) != 8 || le(&s, 228) != 0 || s[208..224] != [0; 16]) {
            return Err("external or inconsistent journal, diagnostics only".into());
        }
        // A mounted journal can carry RECOVER and ORPHAN_PRESENT. Only
        // normalize the local profile comparison, never the original flags.
        let active = mounted && i & 4 != 0 && c & 4 != 0;
        if active {
            i &= !4;
            if c & 0x1000 != 0 {
                r &= !0x10000;
            }
        }
        if i & 4 != 0 {
            return Err("needs_recovery: journal replay required".into());
        }
        let state = u16le(&s, 58);
        if (state != 1 && !(active && state == 0)) || le(&s, 232) != 0 || r & 0x10000 != 0 {
            return Err("unclean filesystem or pending orphan recovery".into());
        }
        // Add stable_inodes to the baseline for read-only analysis only.
        if c & 0x2c != 0x2c
            || i & 0x2c2 != 0x2c2
            || r != 0x46b
            || c & !0x183c != 0
            || i & !0x22d2 != 0
            || (c & 16 != 0 && i & 16 != 0)
        {
            return Err(format!(
                "unsupported features compat={c:#x} incompat={i:#x} ro_compat={r:#x}, extra={:#x}/{:#x}/{:#x}, backup_bgs={}/{}",
                c & !0x183c,
                i & !0x22d2,
                r & !0x46b,
                le(&s, 0x24c),
                le(&s, 0x250)
            ));
        }
        let bpg = le(&s, 32);
        let ipg = le(&s, 40);
        geometry::check_ipg(ipg)?;
        if bpg == 0
            || bpg > 32768
            || !bpg.is_multiple_of(8)
            || le(&s, 36) != bpg
            || le(&s, 28) != 2
            || u16le(&s, 88) != 256
            || u16le(&s, 254) != 64
            || le(&s, 84) != 11
            || s[0x174] > 31
        {
            return Err("unsupported group, cluster, inode, descriptor or flex geometry".into());
        }
        let groups = geometry::groups(blocks, bpg);
        let first_meta = le(&s, 260);
        if groups > geometry::MAX
            || groups * u64::from(ipg) != u64::from(le(&s, 0))
            || u64::from(first_meta) > groups.div_ceil(64)
        {
            return Err("inconsistent group count, first_meta_bg or inode count".into());
        }
        let orphan = le(&s, 0x280);
        let lpf = le(&s, 0x268);
        if (c & 0x1000 != 0) != (orphan != 0)
            || (orphan != 0 && orphan == lpf)
            || [orphan, lpf]
                .iter()
                .any(|&v| v != 0 && (v < 11 || v > le(&s, 0)))
        {
            return Err("invalid orphan_file or lost+found inode".into());
        }
        Ok(Self {
            blocks,
            bpg,
            ipg,
            groups: groups as u32,
            free_inodes: le(&s, 16),
            free_blocks: pair(&s, 12, 0x158),
            flags,
            first_meta,
            flex: 1 << s[0x174],
            orphan,
            lpf,
            uuid: s[104..120].try_into().unwrap(),
            creator_os: le(&s, 72),
            csum_seed: if i & 0x2000 != 0 {
                le(&s, 0x270)
            } else {
                crc(!0, &s[104..120])
            },
            stable: c & 0x800 != 0,
        })
    }
}
