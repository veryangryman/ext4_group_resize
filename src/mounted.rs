// SPDX-License-Identifier: GPL-2.0-only
//! A non-atomic sample of mounted ext4 counters, never input to planning.
use crate::{Candidate, MAX, Options, Result, ffi::Fs, geometry, image::Header, output};
use std::{fs::File, time::Instant};

struct Sample {
    header: Header,
    used: u64,
    free_after: u32,
    choices: Vec<Candidate>,
    bitmaps: u32,
    bytes: Option<u64>,
}

fn sample(file: &File, len: u64, opts: &Options) -> Result<Sample> {
    let h = Header::mounted(file, len)?;
    let target = opts.target.unwrap_or(h.blocks);
    if target < h.blocks {
        return Err("target smaller than current filesystem".into());
    }
    let groups = geometry::groups(target, h.bpg);
    let mut choices: Vec<_> = opts
        .ipgs
        .iter()
        .map(|&p| Candidate::new(p, h.groups, groups))
        .collect();
    let mut fs = Fs::open(file, h.blocks, h.groups, h.ipg)?;
    let ipg = u64::from(h.ipg);
    let mut used = 0;
    let mut bitmaps = 0;
    let mut buf = [0; 4096];
    for g in 0..h.groups {
        let d = fs.group(g)?;
        if d.flags & !7 != 0
            || d.free_inodes > h.ipg
            || d.unused > d.free_inodes
            || d.directories > h.ipg - d.free_inodes
            || (d.flags & 1 != 0 && d.free_inodes != h.ipg)
        {
            return Err(format!(
                "group {g}: inconsistent inode counters during sample"
            ));
        }
        let live = ipg - u64::from(d.free_inodes);
        used += live;
        if live == 0 {
            continue;
        }
        let base = u64::from(g) * ipg;
        let mut loaded = false;
        for c in &mut choices {
            // This group's numbers are (base, base + ipg]. Only a
            // partially occupied group split by the limit needs a bitmap.
            let keep = c.limit.saturating_sub(base).min(ipg);
            if keep == 0 {
                c.above += live;
            } else if keep < ipg {
                if live == ipg {
                    c.above += ipg - keep;
                    continue;
                }
                let end = h.ipg as usize / 8;
                if !loaded {
                    if d.inode_map == 0
                        || d.inode_map >= h.blocks
                        || !fs.bitmap(g, &mut buf)?
                        || geometry::count(&buf[..end]) != live
                    {
                        return Err(format!(
                            "group {g}: boundary bitmap and descriptor disagree during sample"
                        ));
                    }
                    bitmaps += 1;
                    loaded = true;
                }
                c.above += geometry::count(&buf[(keep / 8) as usize..end]);
            }
        }
    }
    let after = Header::mounted(file, len)?;
    if h.uuid != after.uuid
        || h.blocks != after.blocks
        || h.ipg != after.ipg
        || h.bpg != after.bpg
        || h.flags != after.flags
        || h.first_meta != after.first_meta
        || h.flex != after.flex
        || h.csum_seed != after.csum_seed
    {
        return Err("mounted geometry or features changed during sample".into());
    }
    Ok(Sample {
        header: h,
        used,
        free_after: after.free_inodes,
        choices,
        bitmaps,
        bytes: fs.bytes_read(),
    })
}

pub(super) fn run(opts: &Options, started: Instant) -> Result<()> {
    let device = opts
        .device
        .as_ref()
        .ok_or("mounted estimate requires device")?;
    let Sample {
        header: h,
        used,
        free_after,
        choices,
        bitmaps,
        bytes,
    } = device.mounted_estimate(&opts.image, |f, len| sample(f, len, opts))?;
    let target = opts.target.unwrap_or(h.blocks);
    let groups = geometry::groups(target, h.bpg);
    let old = u64::from(h.groups) * u64::from(h.ipg);
    reportln!(
        "stage=mounted-estimate read_only=yes consistent_snapshot=no journal_probes=not_run write_set=not_run"
    )?;
    reportln!(
        "flags={:x?} first_meta_bg={} flex={} bpg={} groups={} blocks={} block_size=4096",
        h.flags,
        h.first_meta,
        h.flex,
        h.bpg,
        h.groups,
        h.blocks
    )?;
    reportln!(
        "original_ipg={} inodes={old} used_estimate={used} super_free_inodes_start={} super_free_inodes_end={free_after}",
        h.ipg,
        h.free_inodes
    )?;
    reportln!(
        "target_blocks={target} target_groups={groups} max_target_ipg={}",
        (MAX / groups).min(32768) / 16 * 16
    )?;
    for c in choices {
        let blocked = (h.stable && c.above != 0) || u64::from(h.lpf.max(h.orphan)) > c.limit;
        let ceiling = (MAX / u64::from(c.p)) * u64::from(h.bpg);
        let spare = i128::from(ceiling) - i128::from(target);
        reportln!(
            "ipg={} limit={} mandatory_moves_estimate={} free_after_estimate={} capacity_estimate_ok={} known_pin_conflict={} target_inodes={} target_free_estimate={} target_counter_ok={} counter_limit_blocks={ceiling} beyond_target_tib={:.2}",
            c.p,
            c.limit,
            c.above,
            i128::from(c.limit) - i128::from(used),
            c.fits(used, 0),
            blocked,
            c.future,
            c.future as i128 - i128::from(used),
            c.future <= u128::from(MAX),
            spare as f64 / (1u64 << 28) as f64
        )?;
    }
    if opts.stats {
        output::stats(format_args!(
            "elapsed_ms={} descriptor_groups={} boundary_bitmaps={bitmaps} libext2fs_read_bytes={}",
            started.elapsed().as_millis(),
            h.groups,
            bytes.map_or_else(|| "unknown".into(), |n| n.to_string())
        ))?;
    }
    Ok(())
}
