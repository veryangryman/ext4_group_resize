// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use crate::{
    Result,
    ffi::Fs,
    geometry::{BLOCK, Candidate, count},
    image::{Header, crc, le},
};

pub struct Summary {
    pub used: u64,
    pub high: u64,
    pub pin: u64,
    pub reason: &'static str,
    pub uninit: u32,
    pub histogram: Vec<u32>,
    pub range_bytes: usize,
}

fn journal(fs: &mut Fs, h: &Header, buf: &mut [u8; 4096]) -> Result<u64> {
    let (size, mode, _) = fs.inode(8)?;
    if mode & 0xf000 != 0x8000 || !size.is_multiple_of(BLOCK) || size / BLOCK > h.blocks {
        return Err("invalid journal inode".into());
    }
    let block = fs.mapped(8, 0, buf)?;
    let be = |i: usize| u32::from_be_bytes(buf[i..i + 4].try_into().unwrap());
    if be(0) != 0xc03b3998
        || be(4) != 4
        || be(12) != 4096
        || u64::from(be(16)) != size / BLOCK
        || be(20) == 0
        || be(20) >= be(16)
        || be(64) != 1
    {
        return Err("JBD2 header: invalid geometry or magic".into());
    }
    if buf[48..64] != h.uuid {
        return Err("JBD2 header: internal journal UUID differs from filesystem UUID, outside current profile".into());
    }
    if be(28) != 0 || be(32) != 0 {
        return Err(format!(
            "JBD2 start={} errno={}, unclean journal",
            be(28),
            be(32)
        ));
    }
    let features = be(40);
    if be(36) != 0 || be(44) != 0 || features & !0x1f != 0 || features & 0x18 == 0x18 {
        return Err(format!(
            "unsupported JBD2 features {:#x}/{features:#x}/{:#x}",
            be(36),
            be(44)
        ));
    }
    if features & 0x18 != 0 {
        let expected = be(252);
        buf[252..256].fill(0);
        if buf[80] != 4 || crc(!0, &buf[..1024]) != expected {
            return Err("JBD2 checksum mismatch".into());
        }
    }
    Ok(block)
}

fn special(fs: &mut Fs, h: &Header, mut spans: Option<&mut Vec<(u64, u64)>>) -> Result<()> {
    for ino in 1..=10 {
        let (size, mode, blocks) = fs.inode(ino)?;
        let valid = match ino {
            2 => mode & 0xf000 == 0x4000,
            7 if h.flags[0] & 16 != 0 => mode & 0xf000 == 0x8000,
            8 => true, // journal() checks the type, size and JBD2 header below.
            _ => size == 0 && blocks == 0 && mode == 0,
        };
        if !valid {
            return Err(format!("unexpected reserved inode {ino}"));
        }
    }
    if h.lpf != 0 && fs.inode(h.lpf)?.1 & 0xf000 != 0x4000 {
        return Err("lost+found is not a directory".into());
    }
    let mut buf = [0; 4096];
    let j = journal(fs, h, &mut buf)?;
    if let Some(v) = spans.as_deref_mut() {
        v.push((j, j + 1));
    }
    if h.orphan != 0 {
        let (size, mode, _) = fs.inode(h.orphan)?;
        if mode & 0xf000 != 0x8000
            || size == 0
            || !size.is_multiple_of(BLOCK)
            || size / BLOCK > h.blocks
        {
            return Err("invalid orphan_file inode".into());
        }
        for i in 0..size / BLOCK {
            let block = fs.mapped(h.orphan, i, &mut buf)?;
            if le(&buf, 4088) != 0x0b10ca04 || buf[..4088].iter().any(|&v| v != 0) {
                return Err(format!("invalid or nonempty orphan_file block {i}"));
            }
            if let Some(v) = spans.as_deref_mut() {
                v.try_reserve(1)
                    .map_err(|_| "insufficient memory for orphan_file ranges")?;
                v.push((block, block + 1));
            }
        }
    }
    Ok(())
}

// A flex group often places both bitmaps and all tables back-to-back.
// Check each batch before merging adjacent spans. Even disjoint sets of
// logical groups can own overlapping physical blocks, so sort and check
// the entire remaining union again, including the journal and orphan file.
const BATCH_GROUPS: u32 = 1024;
fn merge_adjacent(spans: &mut Vec<(u64, u64)>, start: usize) -> Result<()> {
    spans[start..].sort_unstable();
    let mut out = start;
    for i in start..spans.len() {
        let (a, b) = spans[i];
        if out > start {
            let last = &mut spans[out - 1];
            if last.1 > a {
                return Err(format!("overlapping metadata at block {a}"));
            }
            if last.1 == a {
                last.1 = b;
                continue;
            }
        }
        spans[out] = (a, b);
        out += 1;
    }
    spans.truncate(out);
    Ok(())
}

pub fn scan(
    fs: &mut Fs,
    h: &Header,
    choices: &mut [Candidate],
    inventory: Option<&mut crate::inventory::Inventory>,
) -> Result<Summary> {
    scan_with_bitmaps(fs, h, choices, inventory, |_, _| Ok(()))
}

pub(crate) fn scan_with_bitmaps(
    fs: &mut Fs,
    h: &Header,
    choices: &mut [Candidate],
    mut inventory: Option<&mut crate::inventory::Inventory>,
    mut visit: impl FnMut(u32, &[u8]) -> Result<()>,
) -> Result<Summary> {
    let mut total = Summary {
        used: 0,
        high: 0,
        pin: 10,
        reason: "reserved",
        uninit: 0,
        histogram: vec![0; h.ipg as usize + 1],
        range_bytes: 0,
    };
    // The full inventory checks all the same intervals at finish(). Keep
    // the smaller auxiliary index only in the fast bitmap-only mode.
    let mut spans = inventory.is_none().then(Vec::new);
    let mut batch_start = 0;
    let mut buf = [0u8; 4096];
    let mut free_blocks = 0u64;
    let ipg = u64::from(h.ipg);
    for g in 0..h.groups {
        let d = fs.group(g)?;
        let first = u64::from(g) * u64::from(h.bpg);
        let length = u64::from(h.bpg).min(h.blocks - first);
        if d.flags & !7 != 0
            || d.free_inodes > h.ipg
            || d.unused > d.free_inodes
            || d.directories > h.ipg - d.free_inodes
            || u64::from(d.free_blocks) > length
            || u64::from(d.prefix) > length
        {
            return Err(format!("group {g}: invalid flags, prefix or counters"));
        }
        if let Some(v) = &mut spans {
            if g.is_multiple_of(BATCH_GROUPS) {
                merge_adjacent(v, batch_start)?;
                batch_start = v.len();
                let batch = BATCH_GROUPS.min(h.groups - g) as usize;
                v.try_reserve(4 * batch + 1)
                    .map_err(|_| "insufficient memory for group ranges")?;
            }
            if d.prefix > 0 {
                v.push((first, first + u64::from(d.prefix)));
            }
        }
        for (start, n) in [(d.inode_map, 1), (d.block_map, 1), (d.table, ipg / 16)] {
            if start == 0 || start >= h.blocks || n > h.blocks - start {
                return Err(format!("group {g}: metadata out of bounds at {start}"));
            }
            if let Some(v) = &mut spans {
                v.push((start, start + n));
            }
        }
        free_blocks += u64::from(d.free_blocks);
        let base = u64::from(g) * ipg;
        let initialized = fs.bitmap(g, &mut buf)?;
        let len = h.ipg as usize / 8;
        if !initialized {
            total.uninit += 1;
            buf[..len].fill(0);
        } else if buf[len..].iter().any(|&b| b != 0xff) {
            return Err(format!("group {g}: invalid inode bitmap padding"));
        }
        let bits = &buf[..len];
        let used = count(bits);
        if used + u64::from(d.free_inodes) != ipg {
            return Err(format!(
                "group {g}: inode bitmap used={used}, descriptor used={}",
                h.ipg - d.free_inodes
            ));
        }
        if let Some(last) = bits.iter().rposition(|&b| b != 0) {
            let high = last as u64 * 8 + 8 - u64::from(bits[last].leading_zeros());
            if high > ipg - u64::from(d.unused) {
                return Err(format!("group {g}: allocated inode in unused tail"));
            }
            total.high = base + high;
        }
        if g == 0 && (bits[0] != 255 || bits[1] & 3 != 3) {
            return Err("missing reserved inode".into());
        }
        for (ino, reason) in [(h.orphan, "orphan_file"), (h.lpf, "lost+found")] {
            let n = u64::from(ino);
            if n > base && n <= base + ipg {
                let b = (n - base - 1) as usize;
                if bits[b / 8] & (1 << (b % 8)) == 0 {
                    return Err(format!("unallocated {reason} inode {ino}"));
                }
                if n > total.pin {
                    total.pin = n;
                    total.reason = reason;
                }
            }
        }
        // Only live bits, with INODE_UNINIT groups normalized to zero.
        visit(g, bits)?;
        total.used += used;
        total.histogram[used as usize] += 1;
        for c in &mut *choices {
            c.add(g, bits, used);
        }
        if let Some(map) = inventory.as_deref_mut() {
            map.group(fs, h, g, &d, bits)?;
        }
    }
    if free_blocks != h.free_blocks
        || total.used + u64::from(h.free_inodes) != ipg * u64::from(h.groups)
    {
        return Err(format!(
            "superblock counter mismatch: used={} free_blocks={free_blocks}",
            total.used
        ));
    }
    special(fs, h, spans.as_mut())?;
    if let Some(mut spans) = spans {
        total.range_bytes = spans.capacity() * size_of::<(u64, u64)>();
        merge_adjacent(&mut spans, 0)?;
    }
    if h.stable {
        total.pin = total.high;
        total.reason = "stable_inodes";
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_batches_keep_cross_batch_and_special_collisions_visible() {
        let mut spans = vec![(10, 14), (5, 7), (7, 10), (18, 19)];
        merge_adjacent(&mut spans, 0).unwrap();
        assert_eq!(spans, [(5, 14), (18, 19)]);
        let next = spans.len();
        spans.extend([(2, 3), (14, 15), (3, 5)]);
        merge_adjacent(&mut spans, next).unwrap();
        let mut clean = spans.clone();
        merge_adjacent(&mut clean, 0).unwrap();
        assert_eq!(clean, [(2, 15), (18, 19)]);
        for collision in [(3, 4), (6, 8), (10, 11), (13, 14), (14, 16), (18, 19)] {
            let mut v = spans.clone();
            v.push(collision);
            assert!(merge_adjacent(&mut v, 0).is_err());
        }
        assert!(merge_adjacent(&mut vec![(9, 10), (7, 9), (8, 9)], 0).is_err());
    }
}
