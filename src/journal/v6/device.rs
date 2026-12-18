// SPDX-License-Identifier: GPL-2.0-only
//! Explicit v6 Linux block-device commands. No fallback to another format.
mod preview;
mod receipt;
mod reserve;
use super::{
    boundary::Receipt,
    fixed::Params,
    plan::{
        Outline,
        reader::execute::{Action, Event, check_fs},
    },
    slots::{Access, Image},
    *,
};
use crate::{
    device::{Claim, Selection},
    image,
    inventory::manifest::{self, Verify},
    journal::v5::{hex, writer},
    output::{line, meter},
};
use std::{
    fs::File,
    ops::Range,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub(in crate::journal) const USAGE: &str =
    "ext4-group-convert v6 COMMAND --device NODE --expect-uuid UUID [--expect-partuuid PARTUUID]
Experimental. Disposable offline devices with sysfs WWID only.
  status                              Read control records. With --journal-mirror, compare generations.
  dry-run                             Same inputs as prepare, no mirror. Read only, offline.
                                      Estimate source inventory passes and recovery memory.
  prepare | convert                   --isolated --ipg N [--inode-policy hybrid|full]
                                      [--pause-before-commit] [--reserve-range START..END]...
                                      [--verify-data metadata|full|blocks|files]
                                      [--sample-bytes N | --sample-ppm N]
                                      full without --ipg keeps current density
  apply | resume | rollback | cancel | commit   --isolated --op HEX32
  repair-journal                      --isolated --op HEX32 --journal-mirror FILE [--dry-run]
                                      Compare or repair journal pages and stop. Requires an exact pair.
  check-boundary                      --isolated --op HEX32 with --receipt HEX, --receipt-file FILE
                                      or --journal-mirror FILE
  finish-boundary                     Same options. Erase only a proven torn last RELEASE slot.
  cancel-boundary                     Same options. Erase only a torn first INIT slot.
Options: --memory-gib N, --progress auto|plain|json|off, --journal-mirror FILE (except dry-run).
Keep isolated until cleanup completes. Save the receipts on stdout.";

pub(in crate::journal) struct Request {
    pub selection: Selection,
    pub path: PathBuf,
    pub action: String,
    pub op: String,
    pub command: String,
    pub mirror: Option<PathBuf>,
    pub repair_preview: bool,
    pub receipt: Option<String>,
    pub receipt_file: Option<PathBuf>,
    pub verify: Verify,
    pub excluded: Vec<Range<usize>>,
}

fn identity(claim: &Claim) -> Result<(u64, Hash)> {
    let (offset, bytes) = claim.binding()?;
    let mut hash = crate::ffi::Sha256::new()?;
    hash.update(b"E4GR/v6/device\0")?;
    hash.update(&(offset as u64).to_le_bytes())?;
    hash.update(&bytes)?;
    Ok((offset as u64, hash.finish()?))
}

pub(super) fn validate(claim: &Claim, h: &Header) -> Result<()> {
    require(
        h.bytes == claim.len()
            && h.uuid == claim.expected_uuid()
            && identity(claim)? == (h.offset, h.binding)
            && h.binding_kind == 0,
        "v6 device binding mismatch",
    )
}

pub(super) fn stamp(mut h: Header) -> Result<Header> {
    let (_, hash) = writer()?;
    h.writer_hash = hash;
    h.writer = [
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH"),
    ]
    .map(|n| n.parse().unwrap());
    h.published = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos()
        .try_into()
        .map_err(|_| "clock overflow")?;
    if h.seq == 1 {
        h.started = h.published;
        h.creator = h.writer;
        h.creator_hash = hash;
    }
    Ok(h)
}

fn initial(claim: &Claim, geo: &image::Header, ipg: u32, verify: Verify) -> Result<Header> {
    let (offset, binding) = identity(claim)?;
    let operation = manifest::seed()?;
    stamp(Header {
        seq: 1,
        phase: Phase::Init,
        outcome: 0,
        operation,
        command: operation,
        uuid: geo.uuid,
        offset,
        bytes: claim.len(),
        blocks: geo.blocks,
        slots: [0; 2],
        ipg: [geo.ipg.into(), ipg.into()],
        batch: 4096,
        fixed: [[0; 2]; 5],
        binding,
        map: ZERO,
        params: ZERO,
        source: ZERO,
        target: ZERO,
        plan: ZERO,
        previous: ZERO,
        checkpoint: ZERO,
        streams: [Stream::default(); 5],
        writes: 0,
        undo: 0,
        moves: 0,
        packets: 0,
        applied: 0,
        restored: 0,
        frontier: 0,
        erased: 0,
        epoch: 0,
        built: 0,
        started: 0,
        published: 0,
        creator: [0; 3],
        writer: [0; 3],
        creator_hash: ZERO,
        writer_hash: ZERO,
        replacements: vec![],
        binding_seq: 1,
        binding_kind: 0,
        parent: ZERO,
        verify,
        seed: manifest::seed()?,
    })
}

fn report(h: &Header) -> Result<()> {
    line(format_args!(
        "v6 op={} phase={:?} seq={} ipg={} target_ipg={} writes={} moves={} packets={} applied={} restored={} outcome={} published_ns={}",
        hex(&h.operation),
        h.phase,
        h.seq,
        h.ipg[0],
        h.ipg[1],
        h.writes,
        h.moves,
        h.packets,
        h.applied,
        h.restored,
        h.outcome,
        h.published
    ))
}

fn receipt(r: &Receipt) -> Result<()> {
    use std::io::Write;
    meter::interrupt()?;
    let mut out = crate::output::stdout()?;
    let mut send = || -> std::io::Result<()> {
        out.write_all(receipt::PREFIX.as_bytes())?;
        for p in &r.0 {
            out.write_all(hex(p).as_bytes())?;
        }
        out.write_all(b"\n")?;
        out.flush()
    };
    send().map_err(|e| e.to_string())
}

fn event(h: &Header, e: Event<'_>) -> Result<()> {
    match e {
        Event::Receipt(r) => receipt(r),
        Event::Published => {
            meter::phase(match h.phase {
                Phase::Applying => "apply",
                Phase::Rollback => "rollback",
                Phase::Verified => "verified",
                Phase::EraseBody | Phase::EraseFixed | Phase::Release => "cleanup",
                _ => "decision",
            })?;
            report(h)
        }
        Event::Degraded | Event::Transient(_) | Event::Relocated { .. } | Event::Mapping { .. } => {
            line(format_args!("v6 journal={e:?}"))
        }
        _ => meter::check(),
    }
}

fn prepare(image: &Image, h: &Header, outline: Outline) -> Result<Header> {
    meter::phase("build-plan")?;
    let result = outline.prepare(image, h, |step, current| match step {
        plan::Step::Audit => meter::phase("verify-plan"),
        plan::Step::Sealed => report(current),
        _ => meter::check(),
    })?;
    report(&result)?;
    Ok(result)
}

fn proceed(image: &Image, h: &Header, cmd: &str) -> Result<()> {
    use Phase::*;
    let action = match cmd {
        "rollback" | "cancel" => Action::Rollback,
        "commit" => Action::Resume,
        "prepare" if h.phase == Prepared => {
            return line(format_args!(
                "v6 paused=prepared next=apply op={}",
                hex(&h.operation)
            ));
        }
        _ => Action::Device {
            apply: cmd == "apply",
        },
    };
    meter::phase("verify-journal")?;
    let last = image.execute(h, action, event)?;
    if last.phase == Prepared {
        line(format_args!(
            "v6 paused=prepared next=apply op={}",
            hex(&last.operation)
        ))
    } else if last.phase == Verified {
        line(format_args!(
            "v6 paused=verified next=commit op={}",
            hex(&last.operation)
        ))
    } else {
        line(format_args!(
            "v6 cleanup=complete outcome={} op={}",
            last.outcome,
            hex(&last.operation)
        ))
    }
}

// Common read-only path. Only the caller owns the write-capable descriptor.
pub(super) fn admit(
    file: &File,
    geo: &image::Header,
    mut h: Header,
    params: Params,
    dry_run: bool,
) -> Result<Option<(Header, fixed::Fixed, Outline)>> {
    let preview = preview::Report { enabled: dry_run };
    if dry_run {
        line(format_args!(
            "v6 dry_run=true read_only=true ipg={} target_ipg={} policy={} free_blocks={} memory_bytes={}",
            geo.ipg,
            h.ipg[1],
            if params.full { "full" } else { "hybrid" },
            geo.free_blocks,
            crate::Memory::automatic()?.bytes
        ))?;
    }
    preview.stage("preflight", || slots::preflight(file))?;
    preview.stage("check-source", || check_fs(file))?;
    let outline = preview.stage("plan", || Outline::read(file, &h, &params))?;
    if outline.rows.is_empty() {
        require(
            params.full && outline.pairs.is_empty(),
            "empty v6 conversion",
        )?;
        return Ok(None);
    }
    let (fixed, init) = preview.stage("reserve", || {
        let fixed = reserve::allocate(file, geo, &mut h, params, &outline, dry_run)?;
        let init = fixed.bind(h)?;
        Ok((fixed, init))
    })?;
    if dry_run {
        preview::placement(&init, &fixed)?;
    }
    preview.stage("verify-source", || {
        require(
            outline.source(file, &init, &fixed)? == init.source,
            "source changed before INIT",
        )
    })?;
    Ok(Some((init, fixed, outline)))
}

fn inspect_mirror(
    path: &std::path::Path,
    selected: Option<&slots::Selected>,
) -> Result<mirror::Mirror> {
    let mirror = mirror::Mirror::inspect(path)?;
    let comparison = mirror.compare(selected);
    let h = comparison.header;
    let seq = |x: Option<u64>| x.map_or_else(|| "none".into(), |s| s.to_string());
    line(format_args!(
        "v6 mirror={} disk_seq={} mirror_seq={} mirror_pair_seq={} mirror_phase={:?} mirror_event={} mirror_op={} scope=chain_and_header",
        comparison.relation,
        seq(selected.map(|s| s.header.seq)),
        h.seq,
        seq(comparison.pair_seq),
        h.phase,
        comparison.event,
        hex(&h.operation)
    ))?;
    require(
        comparison.relation == "exact",
        "mirror and confirmed device pair do not match",
    )?;
    Ok(mirror)
}

impl Request {
    fn start(&self, cmd: &str, words: &[&str]) -> Result<()> {
        let dry_run = cmd == "dry-run";
        let (file, claim) = self.selection.open(&self.path, !dry_run)?;
        let geo = image::Header::read(&file, claim.len())?;
        let full = words.contains(&"full");
        let target = match words.first() {
            Some(&"full") => geo.ipg,
            Some(n) => n.parse().map_err(|_| "invalid target density")?,
            None => return Err("missing density".into()),
        };
        require(full || geo.ipg != target, "same density requires full")?;
        require(!geo.stable || !full, "stable_inodes excludes full")?;
        let h = initial(&claim, &geo, target, self.verify)?;
        let mut ranges = self.excluded.clone();
        ranges.sort_unstable_by_key(|r| r.start);
        let mut excluded: Vec<Range<u64>> = Vec::new();
        for r in ranges {
            require(
                r.start > 0 && r.end as u64 <= geo.blocks,
                "v6 exclusion outside ext4",
            )?;
            if let Some(last) = excluded.last_mut()
                && last.end >= r.start as u64
            {
                last.end = last.end.max(r.end as u64);
            } else {
                excluded.push(r.start as u64..r.end as u64);
            }
        }
        let pauses =
            u64::from(cmd != "convert") + 2 * u64::from(words.contains(&"--pause-before-commit"));
        let params = Params {
            bpg: geo.bpg.into(),
            strategy: match target.cmp(&geo.ipg) {
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Less => 1,
                std::cmp::Ordering::Greater => 3,
            },
            full,
            stable: geo.stable,
            pauses,
            verify: self.verify,
            seed: h.seed,
            sort_mib: 64,
            run_limit: 128,
            scratch: 0,
            saved: 0,
            excluded,
        };
        let Some((init, fixed, outline)) = admit(&file, &geo, h, params, dry_run)? else {
            if dry_run {
                claim.check(&file)?;
                claim.check_uuid(&file)?;
                return line(format_args!(
                    "v6 dry_run=complete unchanged=true moves=0 writes=0 undo=0 index_bytes=0 journal_blocks=0 receipt_hex_chars=0"
                ));
            }
            return line(format_args!("v6 unchanged=true"));
        };
        claim.check_uuid(&file)?;
        let access = Access::Device(Arc::new(claim));
        if dry_run {
            let preview = preview::Report { enabled: true };
            preview.stage("check-init", || {
                Image::check_init(&init, &file, &access)?;
                Receipt::new(&init, &fixed)?;
                access.check(&file)
            })?;
            return line(format_args!("v6 dry_run=complete unchanged=false"));
        }
        let image = Image::initialize_on(&init, file, Audit::Ext4, access, |_| {
            let token = Receipt::new(&init, &fixed)?;
            let mirror = self
                .mirror
                .as_deref()
                .map(|p| mirror::Mirror::create(p, &init, &fixed))
                .transpose()?;
            report(&init)?;
            receipt(&token)?;
            Ok(mirror)
        })?;
        image.install(&init, &fixed)?;
        let planning = image.start_planning(&init)?;
        let prepared = prepare(&image, &planning, outline)?;
        proceed(&image, &prepared, cmd)
    }

    pub(in crate::journal) fn run(&self) -> Result<()> {
        meter::phase("discover")?;
        let words: Vec<_> = self.action.split_ascii_whitespace().collect();
        let cmd = words[0];
        match cmd {
            "prepare" | "convert" | "dry-run" => return self.start(cmd, &words[1..]),
            "status" | "repair-journal" => {}
            "check-boundary" | "finish-boundary" | "cancel-boundary" | "apply" | "resume"
            | "rollback" | "cancel" | "commit" => {}
            _ => return Err("unsupported v6 command".into()),
        }
        let writing = !matches!(cmd, "status" | "check-boundary") && !self.repair_preview;
        let (file, claim) = self.selection.claim(&self.path, writing)?;
        let (_, binding) = identity(&claim)?;
        if matches!(
            cmd,
            "check-boundary" | "finish-boundary" | "cancel-boundary"
        ) {
            let r = match &self.receipt_file {
                Some(path) => Some(receipt::read(path)?),
                None => self.receipt.as_deref().map(receipt::parse).transpose()?,
            };
            let op = manifest::decode_hex(&self.op)?;
            let command = manifest::decode_hex(&self.command)?;
            if writing {
                writer()?;
                let edge = if cmd == "cancel-boundary" {
                    meter::phase("cancel-boundary")?;
                    boundary::Edge::First
                } else {
                    meter::phase("finish-boundary")?;
                    boundary::Edge::Last
                };
                let (result, slot) = boundary::erase(
                    &file,
                    &Access::Device(Arc::new(claim)),
                    edge,
                    (op, command),
                    binding,
                    r.as_ref(),
                    self.mirror.as_deref(),
                )?;
                let erased = slot.map_or_else(|| "none".into(), |n| n.to_string());
                return line(format_args!("v6 boundary={result:?} erased_slot={erased}"));
            }
            let result = boundary::check(
                &file,
                op,
                command,
                binding,
                r.as_ref(),
                self.mirror.as_deref(),
            )?;
            claim.check(&file)?;
            return line(format_args!("v6 boundary={result:?}"));
        }
        let claim = Arc::new(claim);
        let access = Access::Device(claim.clone());
        let Some((image, selected)) = Image::discover_on(&file, Audit::Ext4, access)? else {
            require(cmd == "status", "no intact journal on search grid")?;
            claim.check(&file)?;
            claim.check_uuid(&file)?;
            line(format_args!("v6 journal=absent cleanup=unknown"))?;
            if let Some(path) = &self.mirror {
                inspect_mirror(path, None)?;
            }
            return Ok(());
        };
        let mut h = selected.header.clone();
        if cmd == "status" {
            report(&h)?;
            line(format_args!(
                "v6 missing_slot={:?} scope=control",
                selected.missing
            ))?;
            if let Some(path) = &self.mirror {
                let _mirror = inspect_mirror(path, Some(&selected))?;
                image.confirm(&h)?;
            }
            return Ok(());
        }
        require(
            h.operation == manifest::decode_hex(&self.op)?
                && h.command == manifest::decode_hex(&self.command)?,
            "wrong v6 operation",
        )?;
        if cmd == "repair-journal" {
            let path = self
                .mirror
                .as_deref()
                .ok_or("repair-journal requires --journal-mirror")?;
            if writing {
                writer()?;
            }
            report(&h)?;
            meter::phase("verify-mirror")?;
            let mirror = inspect_mirror(path, Some(&selected))?;
            meter::phase(if writing {
                "repair-journal"
            } else {
                "compare-journal"
            })?;
            let repair = image.repair_from(&h, &mirror, self.repair_preview)?;
            return line(format_args!(
                "v6 repair={} fixed_pages={} stream_pages={} seq={} phase={:?} continued=false",
                if writing { "complete" } else { "dry_run" },
                repair.fixed,
                repair.streams,
                h.seq,
                h.phase
            ));
        }
        use Phase::*;
        require(
            match cmd {
                "apply" => h.phase == Prepared,
                "commit" => h.phase == Verified,
                "cancel" => matches!(h.phase, Init | Planning | Prepared),
                "rollback" => matches!(
                    h.phase,
                    Init | Planning | Prepared | Applying | Verified | Rollback
                ),
                "resume" => h.phase != Init,
                _ => false,
            },
            "command not permitted in current v6 phase (INIT requires cancel)",
        )?;
        writer()?;
        let image = match &self.mirror {
            Some(path) => image.attach_mirror(selected, path)?.0,
            None => image,
        };
        report(&h)?;
        if h.phase == Planning && cmd == "resume" {
            h = image.execute(&h, Action::RecoverPlanning, event)?;
            let fixed = image.read_objects(&h)?.fixed;
            meter::phase("reconstruct-plan")?;
            let outline = Outline::read(&image.file, &h, &fixed.params)?;
            require(
                outline.source(&image.file, &h, &fixed)? == h.source,
                "source changed during PLANNING",
            )?;
            h = prepare(&image, &h, outline)?;
        }
        proceed(&image, &h, cmd)
    }
}
