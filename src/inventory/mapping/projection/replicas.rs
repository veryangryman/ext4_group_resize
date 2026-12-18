// SPDX-License-Identifier: GPL-2.0-only
//! Reconcile physical GDT and superblock copies with the ownership map.
//! Each target is a full block, including its original unused bytes.
use super::{Block, Descriptor, Kind, Planner, Result, Source, Totals, crc32c, le, put, word};
#[cfg(test)]
use crate::journal::plan_size;
use std::io::{self, Write};

use super::ranges::Ranges;

#[derive(Default)]
pub(super) struct Writes {
    enabled: bool,
    change: bool,
    supers: Vec<u32>,
    // Old-style copies have one contiguous prefix per backup group.
    legacy: Vec<u64>,
    first_meta: u32,
    // At most two backup blocks per new-style descriptor block.
    modern: u64,
    bpg: u32,
    probes: Option<crate::journal::Probes>,
    backup_writes: u64,
    collision: Option<u64>,
    runs: Ranges,
    #[cfg(any(test, feature = "converter"))]
    pub(super) sample: crate::sample::Blocks,
}

fn has_super(group: u32) -> bool {
    group < 2
        || [3, 5, 7].into_iter().any(|base| {
            let mut g = group;
            while g.is_multiple_of(base) {
                g /= base;
            }
            g == 1
        })
}

impl Writes {
    pub(super) fn new(source: &Source<'_>, plan: &Planner<'_>, change: bool) -> Result<Self> {
        if source.writes.is_none() {
            return Ok(Self::default());
        }
        let h = plan.h;
        let first_meta = if h.flags[1] & 16 != 0 {
            h.first_meta
        } else {
            h.groups.div_ceil(64)
        };
        let mut result = Self {
            enabled: true,
            change,
            first_meta,
            bpg: h.bpg,
            probes: source.journal.as_ref().map(|r| r.probes()),
            runs: Ranges::new(plan.map.map.workspace.as_ref())?,
            ..Self::default()
        };
        let mut spans = plan.map.map.rows().iter().filter(|row| match row {
            Ok(s) => matches!(s.kind, Kind::Super | Kind::Gdt),
            Err(_) => true,
        });
        let mut expect = |kind, group, block, len| {
            if spans.next().transpose()?.is_some_and(|s| {
                s.kind == kind && s.owner == group && s.start == block && s.len == len
            }) {
                Ok(())
            } else {
                Err(format!(
                    "group {group}: unexpected {kind:?} layout at block {block}"
                ))
            }
        };
        for g in 0..h.groups {
            let base = u64::from(g) * u64::from(h.bpg);
            let sb = has_super(g);
            if sb {
                expect(Kind::Super, g, base, 1)?;
                result.supers.push(g);
            }
            let block = base + u64::from(sb);
            let index = g / 64;
            if index < first_meta {
                if sb {
                    expect(Kind::Gdt, g, block, first_meta)?;
                    if g == 0 {
                        for i in 0..first_meta {
                            if source.gdt.get(i as usize)?.0 != block + u64::from(i) {
                                return Err(format!("unexpected legacy primary GDT index {i}"));
                            }
                        }
                    } else {
                        result.legacy.push(block);
                    }
                }
            } else if matches!(g % 64, 0 | 1 | 63) {
                expect(Kind::Gdt, g, block, 1)?;
                if g % 64 == 0 {
                    if source.gdt.get(index as usize)?.0 != block {
                        return Err(format!("unexpected meta_bg primary GDT index {index}"));
                    }
                } else {
                    result.modern += 1;
                }
            }
        }
        if spans.next().transpose()?.is_some() {
            return Err("unaccounted superblock or GDT".into());
        }
        Ok(result)
    }

    pub(super) fn record(
        &mut self,
        block: u64,
        kind: Kind,
        undo: bool,
        data: &Block,
    ) -> Result<()> {
        #[cfg(any(test, feature = "converter"))]
        if self.enabled && (self.sample.capture_rows() || self.sample.streaming.is_some()) {
            self.sample.record(block, undo, data)?;
        }
        if self.collision.is_none()
            && data.starts_with(b"E4GRJNL")
            && self.probes.is_some_and(|p| p.contains(block))
        {
            self.collision = Some(block);
        }
        if self.enabled {
            self.runs.add(block, kind, undo)?;
        }
        Ok(())
    }

    pub(super) fn gdt(
        &mut self,
        source: &Source<'_>,
        last: u32,
        (original, target): (&Block, &Block),
        key: &str,
        out: &mut impl Write,
    ) -> Result<()> {
        let index = last / 64;
        let bytes = (last % 64 + 1) as usize * 64;
        let primary = source.gdt.get(index as usize)?.0;
        let report = |block, data: &Block, changed: bool, out: &mut dyn Write| -> Result<()> {
            if source.writes == Some(true) {
                writeln!(out,"virtual_gdt {key} index={index} block={block} primary={primary} changed={changed} crc32c={:08x}",crc32c(!0,data)).map_err(crate::output::error)?;
            }
            Ok(())
        };
        if original != target {
            self.record(primary, Kind::Gdt, true, target)?;
        }
        report(primary, target, original != target, out)?;
        let legacy = index < self.first_meta;
        // The layout pass has already checked every expected physical
        // address against the owner stream. A partial meta group may
        // have zero or one backup, otherwise both offsets are present.
        let count = if legacy {
            self.legacy.len()
        } else {
            usize::from(last % 64 >= 1) + usize::from(last % 64 == 63)
        };
        for n in 0..count {
            let block = if legacy {
                self.legacy[n] + u64::from(index)
            } else {
                let group = index * 64 + [1, 63][n];
                u64::from(group) * u64::from(self.bpg) + u64::from(has_super(group))
            };
            let mut data = [0; 4096];
            source.read(block, &mut data, &source.io.backup)?;
            // Backup counters can predate a clean unmount. Validate their
            // own checksums and layout, never use them as current counters.
            for off in (0..bytes).step_by(64) {
                let group = index * 64 + (off / 64) as u32;
                let mut copy = Descriptor(data[off..off + 64].try_into().unwrap());
                let old = Descriptor(original[off..off + 64].try_into().unwrap());
                if copy.checksum(source.seed, group) != word(&copy.0, 30)
                    || [0, 4, 8].iter().any(|&a| copy.address(a) != old.address(a))
                {
                    return Err(format!(
                        "invalid backup GDT block {block} descriptor {group}"
                    ));
                }
            }
            let changed = self.change && data[..bytes] != target[..bytes];
            if changed {
                data[..bytes].copy_from_slice(&target[..bytes]);
                self.record(block, Kind::Gdt, true, &data)?;
                self.backup_writes += 1;
            }
            report(block, &data, changed, out)?;
        }
        Ok(())
    }
}

fn set32(b: &mut [u8], offset: usize, value: u32) {
    b[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn group_number(group: u32) -> u16 {
    group.min(u32::from(u16::MAX)) as u16
}
fn validate_super(sb: &[u8], primary: &[u8], group: u32) -> Result<()> {
    let error = |field: &str| format!("invalid superblock copy in group {group}: {field}");
    if crc32c(!0, &sb[..1020]) != le(sb, 1020) {
        return Err(error("checksum"));
    }
    if word(sb, 90) != group_number(group) {
        return Err(error("s_block_group_nr"));
    }
    for (range, field) in [
        (0..8, "inode or block count"),
        (20..44, "group geometry"),
        (56..58, "magic"),
        (72..80, "creator OS or revision"),
        (84..90, "first inode or inode size"),
        (92..104, "features"),
        (104..120, "UUID"),
        (206..208, "reserved GDT blocks"),
        (254..256, "descriptor size"),
        (260..264, "s_first_meta_bg"),
        (336..340, "high block count"),
        (372..374, "flex size or checksum type"),
    ] {
        if sb[range.clone()] != primary[range] {
            return Err(error(field));
        }
    }
    if le(primary, 96) & 0x2000 != 0 && le(sb, 0x270) != le(primary, 0x270) {
        return Err(error("checksum seed"));
    }
    Ok(())
}

impl Source<'_> {
    pub(super) fn finish_writes(
        &self,
        plan: &Planner<'_>,
        layout: super::Layout<'_>,
        key: &str,
        mut totals: Totals,
        tables: impl Iterator<Item = u64>,
    ) -> Result<crate::journal::Fit> {
        let mut out = io::BufWriter::new(crate::output::stdout()?);
        let h = plan.h;
        let ipg = layout.p;
        let mut first = [0; 4096];
        self.read(0, &mut first, &self.io.superblocks)?;
        let primary = &first[1024..2048];
        let mut target = [0; 1024];
        target.copy_from_slice(primary);
        let capacity = h.groups.checked_mul(ipg).ok_or("inode count overflow")?;
        set32(&mut target, 0, capacity);
        set32(&mut target, 40, ipg);
        set32(
            &mut target,
            16,
            totals
                .free_inodes
                .try_into()
                .map_err(|_| "free inode overflow")?,
        );
        set32(&mut target, 12, totals.free_blocks as u32);
        set32(&mut target, 0x158, (totals.free_blocks >> 32) as u32);
        if ipg != h.ipg && le(primary, 0x248) != 0 {
            // K=1. The resize inode's index and orphan file are not overhead.
            let fixed: u64 = plan
                .map
                .totals
                .by_kind
                .iter()
                .filter(|&(&k, _)| (k.group_owned() && k != Kind::Table) || k == Kind::Journal)
                .map(|(_, n)| *n)
                .sum();
            let overhead = fixed + u64::from(capacity / 16);
            set32(
                &mut target,
                0x248,
                overhead.try_into().map_err(|_| "overhead overflow")?,
            );
        }
        let combined = totals.subset() + totals.link_blocks;
        let writes = &mut totals.writes;
        let mut super_writes = 0;
        for i in 0..writes.supers.len() {
            let g = writes.supers[i];
            let block = u64::from(g) * u64::from(h.bpg);
            let mut buf = first;
            let off = if g == 0 {
                1024
            } else {
                self.read(block, &mut buf, &self.io.superblocks)?;
                0
            };
            let sb = &mut buf[off..off + 1024];
            validate_super(sb, primary, g)?;
            if writes.change {
                let state = word(primary, 58);
                put(&mut target, 58, if g == 0 { state } else { state & !1 });
                put(&mut target, 90, group_number(g));
                let crc = crc32c(!0, &target[..1020]);
                set32(&mut target, 1020, crc);
            }
            let changed = writes.change && sb != target;
            if changed {
                sb.copy_from_slice(&target);
                writes.record(block, Kind::Super, true, &buf)?;
                super_writes += 1;
            }
            if self.writes == Some(true) {
                let tail = off + 1020;
                let payload = crc32c(crc32c(!0, &buf[..tail]), &buf[tail + 4..]);
                writeln!(out,"virtual_super {key} group={g} block={block} changed={changed} checksum={:08x} payload_crc32c={payload:08x}",le(&buf,tail)).map_err(crate::output::error)?;
            }
        }
        let total = combined + super_writes + writes.backup_writes;
        let ranges = std::mem::take(&mut writes.runs).verify(
            plan.map.map.workspace.as_ref(),
            plan.map.map.rows(),
            h.blocks,
            total,
            totals.initialized,
            writes.change,
        )?;
        #[cfg(any(test, feature = "converter"))]
        if let Some(selected) = writes.sample.streaming {
            if selected {
                let mut rows = ranges.iter();
                let mut pending = 0..0;
                let mut undo = false;
                crate::journal::merge::complete(std::iter::from_fn(|| {
                    loop {
                        if let Some(a) = pending.next() {
                            return Some(Ok((a, undo)));
                        }
                        match rows.next()? {
                            Ok(r) => {
                                pending = r.start..r.end;
                                undo = r.undo;
                            }
                            Err(e) => return Some(Err(e)),
                        }
                    }
                }))?;
                writes.sample.capture(key, std::iter::empty());
            }
        } else if writes.sample.capture_rows() {
            let checked = ranges.iter().collect::<Result<Vec<_>>>()?;
            writes.sample.capture(
                key,
                checked
                    .iter()
                    .flat_map(|r| (r.start..r.end).map(move |a| (a, r.undo))),
            );
        }
        if self.writes == Some(true) {
            for r in ranges.iter() {
                let r = r?;
                writeln!(
                    out,
                    "write_range {key} start={} end={} kind={} undo={}",
                    r.start,
                    r.end,
                    r.kind.label(),
                    r.undo
                )
                .map_err(crate::output::error)?;
            }
        }
        let copies = writes.legacy.len() as u64 * u64::from(writes.first_meta) + writes.modern;
        let work = crate::journal::Work {
            writes: total,
            undo: total - totals.initialized,
            moves: totals.rekeyed,
        };
        let (index, plan_blocks) = work.size();
        writeln!(out,"journal_plan {key} format=5 pairs={} index_blocks={index} one_copy_blocks={plan_blocks} both_copies_blocks={}",totals.rekeyed,plan_blocks*2).map_err(crate::output::error)?;
        writeln!(out,"write_set=verified {key} inodes={capacity} free_inodes={} free_blocks={} overhead_clusters={} superblocks={} super_writes={super_writes} backup_gdt_blocks={copies} backup_gdt_writes={} write_blocks={total} undo_blocks={} new_blocks={} ranges={}",
            totals.free_inodes,totals.free_blocks,le(&target,0x248),writes.supers.len(),writes.backup_writes,total-totals.initialized,totals.initialized,ranges.len()).map_err(crate::output::error)?;
        if let Some(w) = plan.map.workspace() {
            // A full search also evaluates the hybrid baseline. Survey
            // both, even when neither produces any target blocks.
            w.observe_plan(plan_blocks, plan.full);
        }
        let fit = if let Some(request) = &self.journal {
            // JBD2 is a fixed, occupied object outside every supported W.
            let control = self.control.ok_or("missing journal control block")?;
            request.report(
                &mut out,
                key,
                work,
                crate::journal::Inputs {
                    map: plan.map,
                    tables,
                    table_len: u64::from(ipg / 16),
                    common_free: h
                        .free_blocks
                        .checked_sub(totals.initialized)
                        .ok_or("invalid new table allocation")?,
                    writes: ranges.iter().map(|r| r.map(|r| r.start..r.end)),
                    collision: writes.collision,
                    control,
                },
            )?
        } else {
            crate::journal::Fit::Other
        };
        out.flush().map_err(crate::output::error)?;
        Ok(fit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_super_positions_and_large_group_numbers() {
        let groups: Vec<_> = (0..130).filter(|&g| has_super(g)).collect();
        assert_eq!(groups, [0, 1, 3, 5, 7, 9, 25, 27, 49, 81, 125]);
        assert!(has_super(78125));
        assert_eq!(group_number(78125), 65535);
        assert_eq!(group_number(625), 625);
    }

    #[test]
    fn journal_index_rounding() {
        assert_eq!(plan_size(0, 0, 0), (0, 0));
        assert_eq!(plan_size(2, 1, 0), (2, 5));
        assert_eq!(plan_size(46, 46, 512), (3, 95));
        assert_eq!(plan_size(47, 46, 513), (5, 98));
        assert_eq!(
            plan_size(1 << 32, 1, 0).1,
            (1u64 << 32) + (1u64 << 32).div_ceil(46) + 2
        );
    }
}
