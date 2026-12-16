// SPDX-License-Identifier: GPL-2.0-only
#![deny(unsafe_code)]
#[macro_use]
mod output;
mod archive;
mod device;
#[allow(unsafe_code)]
mod ffi;
mod geometry;
mod image;
mod inventory;
mod journal;
mod memory;
mod mounted;
mod placement;
#[cfg(any(test, feature = "converter"))]
mod sample;
mod scan;

use geometry::{BLOCK, Candidate, MAX};
use inventory::manifest::{self, Verify};
use journal::bootstrap::Capacity;
use memory::Memory;
use std::{
    env,
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::ExitCode,
};
type Result<T> = std::result::Result<T, String>;

const USAGE: &str = "ext4-group-analyze --image FILE [--ipg P[,P...]] [--target-blocks N]
                   [--min-free-inodes Q] [--inode-policy=hybrid|full] [--stats]
                   [--inventory] [--block-map] [--memory-gib N] [--map-memory-mib N] [--index-dir DIR]
                   [--verify-data metadata|blocks|files|full]
                   [--sample-bytes B | --sample-ppm P] [--manifest-seed HEX32]
                   [--expect-manifest HEX64]
                   [--plan-tables] [--table-map] [--reserve-range START..END]...
                   [--plan-inodes] [--inode-map]
                   [--build-tables] [--group-map]
                   [--build-links] [--link-map]
                   [--write-set] [--write-map]
                   [--plan-journal] [--journal-map] [--scratch-blocks S|auto]
                   [--journal-tail START..END] [--journal-grid fifths|quarters|thirds|auto]
ext4-group-analyze (--image FILE | --device NODE --expect-uuid UUID [--expect-partuuid PARTUUID])
                   --work-dir DIR [--mounted-estimate | --geometry-only] [--ipg P[,P...]]
                   [--target-blocks N] [--memory-gib N]
ext4-group-analyze --index-cost FILE [--memory-gib N]
--work-dir creates a private ext4-report-* directory with summary.txt, report.txt and stats.txt.
Archive defaults: --ipg 512,896 --target-blocks 150397018868. Offline: compare hybrid/full
using anonymous temporary indexes in DIR. --geometry-only skips planning. Mounted devices
require --mounted-estimate (no planning, temporary indexes or --memory-gib).
--index-cost reads a saved --write-set report (use - for stdin) without opening the volume.
ext4-group-analyze --device NODE --expect-uuid UUID [--expect-partuuid PARTUUID]
                   --mounted-estimate --ipg P[,P...] [--target-blocks N] [--stats]
ext4-group-analyze --image FILE --estimate-memory [--ipg P[,P...]] [--memory-gib N] [--map-memory-mib N]
                   [--inventory | --index-dir DIR] [--stats]
ext4-group-analyze --image FILE --bootstrap-journal D --scratch-blocks S
                   [--map-memory-mib N] [--reserve-range START..END]...
ext4-group-analyze --image FILE --bootstrap-journal auto --ipg P
                   [--inode-policy=hybrid|full] [--map-memory-mib N] [--reserve-range START..END]...
--bootstrap-journal checks a candidate v5 reservation without external indexes.
Its --map-memory-mib budget is 1..64 MiB (default 64), as for prepare/convert.
Set D per copy (>=1) and S (>=2), or bound both for one target IPG with auto.
Only --mounted-estimate samples a visible ext4 mount, shared read-only.
It estimates inode moves and growth, never a consistent snapshot or a write plan.
For offline analysis on Linux replace --image FILE with --device NODE --expect-uuid UUID
and for a partition --expect-partuuid PARTUUID. Use an offline, isolated
device. Open is read-only and exclusive. Without --ipg use current IPG.
Read-only analysis of a local, immutable ext4 source. Without --ipg, full uses
the original density, as does inventory mode. Target units are 4096-byte blocks.
--estimate-memory counts records without building the full ownership map.
It predicts RAM indexes, post-S verification passes and planner memory
for both hybrid and full at each IPG. Tree payloads exclude node overhead.
Add --inventory or --index-dir DIR to verify owners and directory counts.
--inventory checks allocated blocks against their owners. --block-map also
prints physical ranges. --memory-gib N sets the working memory target for
inventory (positive integer GiB, default half of /proc/meminfo MemTotal).
Indexes may use up to 75% of this target. RSS can exceed it. --map-memory-mib
can further limit inventory indexes and external planning buffers.
--index-dir DIR enables inventory with anonymous temporary indexes in DIR
(1..64 MiB buffers, default 64). Supports table, inode and journal planning.
--verify-data implies inventory and computes a source E4GRMAN1 root.
blocks needs --sample-bytes >=4096, files needs --sample-ppm 1..1000000.
The seed is random unless supplied. Reuse it with the same mode and argument
for --expect-manifest (exit 1 on mismatch). No manifest pass by default.
--plan-tables includes inventory and compares final table locations.
--table-map adds logical and physical group detail. --reserve-range excludes
currently free blocks [START, END) from placement. No journal is created.
--plan-inodes includes table plans and computes inode assignments per layout.
--inode-map also lists changed numbers and directory references without names.
--build-tables constructs virtual inode tables, bitmaps and group descriptors.
--group-map adds per-group counters and checksums. No target bytes are saved.
--build-links includes tables and rebuilds affected directory and extent blocks.
--link-map adds per-block addresses, owners, reference counts and checksums.
--write-set includes links, superblocks and GDT copies. Counts writes and undo.
--write-map also prints checksums and physical ranges. Neither writes the image.
--plan-journal simulates v5 placement in free space, excluding reserved ranges.
Journal reports compare eligible plans per density for writes, journal size,
renumberings and locality. Use --inode-policy=full to compare both policies.
--journal-map also lists physical extents. --scratch-blocks adds peak scratch
space (default 0). --journal-tail models a specified range beyond ext4 as free.
With --index-dir and --write-set or journal planning, --stats estimates scratch for this
run on stderr. --scratch-blocks=auto requires --index-dir, repeats analysis
until the run-wide size agrees and emits only the final report.
--journal-grid defaults to fifths (v5). Comparison only: quarters, thirds,
or legacy auto (quarters, then thirds if fewer than two pairs are free).
Exit 0: report produced (check each candidate), 1: analysis or output failed, 2: usage.";

#[derive(Clone, Default)]
struct Options {
    image: PathBuf,
    device: Option<device::Selection>,
    work_dir: Option<PathBuf>,
    geometry_only: bool,
    index_cost: Option<PathBuf>,
    mounted: bool,
    ipgs: Vec<u32>,
    target: Option<u64>,
    reserve: u64,
    full: bool,
    stats: bool,
    inventory: bool,
    estimate: bool,
    block_map: bool,
    plan: bool,
    table_map: bool,
    assign: bool,
    inode_map: bool,
    build: bool,
    group_map: bool,
    build_links: bool,
    link_map: bool,
    write_set: bool,
    write_map: bool,
    journal: bool,
    journal_map: bool,
    grid: Option<image::Grid>,
    scratch: Option<u64>,
    auto_scratch: bool,
    bootstrap: Option<Capacity>,
    tail: Option<std::ops::Range<u64>>,
    ranges: Vec<std::ops::Range<u64>>,
    memory: Option<Memory>,
    map_limit: Option<usize>,
    index_dir: Option<PathBuf>,
    verify: Option<Verify>,
    seed: Option<[u8; 16]>,
    expected: Option<[u8; 32]>,
}

impl Options {
    fn request_stage(&mut self, text: &str) {
        self.inventory = true;
        self.block_map |= text == "--block-map";
        self.journal |= matches!(text, "--plan-journal" | "--journal-map");
        self.journal_map |= text == "--journal-map";
        self.write_set |= self.journal || matches!(text, "--write-set" | "--write-map");
        self.write_map |= text == "--write-map";
        self.build_links |= self.write_set || matches!(text, "--build-links" | "--link-map");
        self.link_map |= text == "--link-map";
        self.build |= self.build_links || matches!(text, "--build-tables" | "--group-map");
        self.group_map |= text == "--group-map";
        self.assign |= self.build || matches!(text, "--plan-inodes" | "--inode-map");
        self.inode_map |= text == "--inode-map";
        self.plan |= self.assign || matches!(text, "--plan-tables" | "--table-map");
        self.table_map |= text == "--table-map";
    }
}

fn block_range<T: std::str::FromStr + PartialOrd>(
    key: &str,
    value: &str,
) -> Result<std::ops::Range<T>> {
    let err = || format!("expected {key} START..END with START < END");
    let (a, b) = value.split_once("..").ok_or_else(err)?;
    let range = a.parse().map_err(|_| err())?..b.parse().map_err(|_| err())?;
    if range.is_empty() {
        return Err(err());
    }
    Ok(range)
}

fn parse(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<Option<Options>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut opts = Options {
        grid: Some(image::Grid::V5),
        ..Options::default()
    };
    let mut mode = None;
    let mut bytes = None;
    let mut ppm = None;
    let mut uuid = None;
    let mut part = None;
    while let Some(a) = args.next() {
        if a == "--help" || a == "-h" {
            return Ok(None);
        }
        let text = a.to_str().ok_or("invalid option encoding")?;
        let (key, inline) = text
            .split_once('=')
            .map_or((text, None), |(k, v)| (k, Some(v)));
        if key != "--reserve-range" && !seen.insert(key.to_owned()) {
            return Err(format!("duplicate {key}"));
        }
        if text == "--geometry-only" {
            opts.geometry_only = true;
            continue;
        }
        if text == "--mounted-estimate" {
            opts.mounted = true;
            continue;
        }
        if text == "--estimate-memory" {
            opts.estimate = true;
            continue;
        }
        if text == "--stats" {
            opts.stats = true;
            continue;
        }
        if matches!(
            text,
            "--inventory"
                | "--block-map"
                | "--plan-tables"
                | "--table-map"
                | "--plan-inodes"
                | "--inode-map"
                | "--build-tables"
                | "--group-map"
                | "--build-links"
                | "--link-map"
                | "--write-set"
                | "--write-map"
                | "--plan-journal"
                | "--journal-map"
        ) {
            opts.request_stage(text);
            continue;
        }
        let v = inline
            .map(Into::into)
            .or_else(|| args.next())
            .ok_or_else(|| format!("missing value for {key}"))?;
        if matches!(key, "--index-cost" | "--work-dir") {
            if v.is_empty() {
                return Err(format!("empty path for {key}"));
            }
            if key == "--index-cost" {
                opts.index_cost = Some(v.into());
            } else {
                opts.work_dir = Some(v.into());
            }
            continue;
        }
        if key == "--index-dir" {
            if v.is_empty() {
                return Err("empty index directory".into());
            }
            opts.index_dir = Some(v.into());
            opts.inventory = true;
            continue;
        }
        if matches!(key, "--image" | "--device") {
            opts.image = v.into();
            continue;
        }
        let s = v.to_str().ok_or("invalid value encoding")?;
        match key {
            "--expect-uuid" => uuid = Some(s.to_owned()),
            "--expect-partuuid" => part = Some(s.to_owned()),
            "--verify-data" => mode = Some(s.to_owned()),
            "--sample-bytes" => bytes = Some(s.parse().map_err(|_| "invalid sample bytes")?),
            "--sample-ppm" => ppm = Some(s.parse().map_err(|_| "invalid sample ppm")?),
            "--manifest-seed" => opts.seed = Some(manifest::decode_hex(s)?),
            "--expect-manifest" => opts.expected = Some(manifest::decode_hex(s)?),
            "--journal-grid" => {
                opts.grid = match s {
                    "auto" => None,
                    "fifths" => Some(image::Grid::Fifths),
                    "quarters" => Some(image::Grid::Quarters),
                    "thirds" => Some(image::Grid::Thirds),
                    _ => {
                        return Err("expected journal grid fifths, quarters, thirds or auto".into());
                    }
                }
            }
            "--bootstrap-journal" if s == "auto" => opts.bootstrap = Some(Capacity::Auto),
            "--bootstrap-journal" => {
                opts.bootstrap = Some(Capacity::Manual(
                    s.parse().map_err(|_| "invalid bootstrap capacity")?,
                ))
            }
            "--scratch-blocks" if s == "auto" => opts.auto_scratch = true,
            "--scratch-blocks" => {
                opts.scratch = Some(s.parse().map_err(|_| "invalid scratch size")?)
            }
            "--reserve-range" => opts.ranges.push(block_range(key, s)?),
            "--journal-tail" => opts.tail = Some(block_range(key, s)?),
            "--ipg" => {
                for item in s.split(',') {
                    let p = item.parse().map_err(|_| format!("invalid ipg {item}"))?;
                    if !opts.ipgs.contains(&p) {
                        opts.ipgs.push(p);
                    }
                }
            }
            "--target-blocks" => opts.target = Some(s.parse().map_err(|_| "invalid target size")?),
            "--min-free-inodes" => opts.reserve = s.parse().map_err(|_| "invalid inode reserve")?,
            "--memory-gib" => opts.memory = Some(Memory::gib(s)?),
            "--map-memory-mib" => {
                let mib: usize = s.parse().map_err(|_| "invalid map budget")?;
                opts.map_limit = Some(
                    mib.checked_mul(1 << 20)
                        .filter(|n| *n > 0)
                        .ok_or("invalid map budget")?,
                );
            }
            "--inode-policy" => {
                opts.full = match s {
                    "hybrid" => false,
                    "full" => true,
                    _ => return Err("unknown inode policy".into()),
                }
            }
            _ => return Err(format!("unknown option {key}")),
        }
    }
    if seen.contains("--device") {
        if seen.contains("--image") || opts.image.as_os_str().is_empty() {
            return Err("choose one nonempty --device or --image".into());
        }
        opts.device = Some(device::Selection::new(
            uuid.as_deref().ok_or("--device requires --expect-uuid")?,
            part,
        )?);
        seen.retain(|k| !matches!(k.as_str(), "--expect-uuid" | "--expect-partuuid"));
        seen.remove("--device");
        seen.insert("--image".to_owned());
    } else if uuid.is_some() || part.is_some() {
        return Err("device identity requires --device".into());
    }
    if opts.index_cost.is_some() {
        if seen
            .iter()
            .any(|k| !matches!(k.as_str(), "--index-cost" | "--memory-gib"))
        {
            return Err("--index-cost accepts only a report path and --memory-gib".into());
        }
        return Ok(Some(opts));
    }
    if opts.work_dir.is_some() {
        if opts.image.as_os_str().is_empty()
            || opts.target == Some(0)
            || seen.iter().any(|k| {
                !matches!(
                    k.as_str(),
                    "--image"
                        | "--work-dir"
                        | "--mounted-estimate"
                        | "--geometry-only"
                        | "--ipg"
                        | "--target-blocks"
                        | "--memory-gib"
                        | "--stats"
                )
            })
        {
            return Err(
                "--work-dir requires a source and accepts only archive report options".into(),
            );
        }
        if opts.mounted && (opts.device.is_none() || opts.geometry_only || opts.memory.is_some()) {
            return Err("--mounted-estimate requires --device and excludes --geometry-only and --memory-gib".into());
        }
        if opts.ipgs.is_empty() {
            opts.ipgs = vec![512, 896];
        }
        for &p in &opts.ipgs {
            geometry::check_ipg(p)?;
        }
        opts.target.get_or_insert(150_397_018_868);
        opts.stats = true;
        return Ok(Some(opts));
    }
    if opts.geometry_only {
        return Err("--geometry-only requires --work-dir".into());
    }
    if opts.mounted {
        if opts.device.is_none()
            || opts.ipgs.is_empty()
            || seen.iter().any(|k| {
                !matches!(
                    k.as_str(),
                    "--image" | "--mounted-estimate" | "--ipg" | "--target-blocks" | "--stats"
                )
            })
        {
            return Err("--mounted-estimate requires --device and --ipg, optional --target-blocks and --stats only".into());
        }
        for &p in &opts.ipgs {
            geometry::check_ipg(p)?;
        }
        return Ok(Some(opts));
    }
    if opts.estimate {
        for &p in &opts.ipgs {
            geometry::check_ipg(p)?;
        }
        if opts.image.as_os_str().is_empty()
            || !opts.ranges.is_empty()
            || seen.iter().any(|key| {
                !matches!(
                    key.as_str(),
                    "--image"
                        | "--estimate-memory"
                        | "--ipg"
                        | "--memory-gib"
                        | "--map-memory-mib"
                        | "--inventory"
                        | "--index-dir"
                        | "--stats"
                )
            })
        {
            return Err("--estimate-memory requires --image and accepts only IPG, memory, inventory and stats options".into());
        }
        return Ok(Some(opts));
    }
    if let Some(capacity) = opts.bootstrap {
        let auto = matches!(capacity, Capacity::Auto);
        let valid = match capacity {
            Capacity::Manual(d) => d > 0 && opts.scratch.unwrap_or(0) >= 2,
            Capacity::Auto => opts.ipgs.len() == 1 && opts.scratch.is_none(),
        };
        if !valid
            || opts.image.as_os_str().is_empty()
            || opts
                .map_limit
                .is_some_and(|n| n > journal::bootstrap::MAX_MAP_MIB << 20)
            || seen.iter().any(|k| match k.as_str() {
                "--image" | "--bootstrap-journal" | "--scratch-blocks" | "--map-memory-mib" => {
                    false
                }
                "--ipg" | "--inode-policy" => !auto,
                _ => true,
            })
        {
            return Err("bootstrap requires --image and either D >= 1 with numeric S >= 2 or auto with one --ipg, optional --map-memory-mib 1..64 and --reserve-range".into());
        }
        // Auto bootstrap computes both capacities before external sorting.
        opts.auto_scratch = false;
        return Ok(Some(opts));
    }
    if let Some(name) = mode {
        opts.verify = Some(Verify::parse(&name, bytes, ppm)?);
        opts.inventory = true;
        if opts.expected.is_some() && opts.seed.is_none() {
            return Err("--expect-manifest requires --manifest-seed".into());
        }
    } else if bytes.is_some() || ppm.is_some() || opts.seed.is_some() || opts.expected.is_some() {
        return Err("manifest options require --verify-data".into());
    }
    if !opts.journal
        && (opts.auto_scratch
            || opts.scratch.is_some()
            || opts.tail.is_some()
            || seen.contains("--journal-grid"))
    {
        return Err(
            "--scratch-blocks, --journal-tail and --journal-grid require --plan-journal or --journal-map".into(),
        );
    }
    if opts.auto_scratch && opts.index_dir.is_none() {
        return Err("--scratch-blocks=auto requires --index-dir".into());
    }
    if !opts.ranges.is_empty() && !opts.plan {
        return Err("--reserve-range requires table or inode planning".into());
    }
    if opts.memory.is_some() && !opts.inventory {
        return Err("--memory-gib requires inventory mode".into());
    }
    if opts.map_limit.is_some() && !opts.inventory {
        return Err("--map-memory-mib requires inventory mode".into());
    }
    if opts.image.as_os_str().is_empty()
        || (opts.device.is_none() && !opts.inventory && !opts.full && opts.ipgs.is_empty())
    {
        return Err("specify --image and --ipg (optional for full or inventory)".into());
    }
    Ok(Some(opts))
}

fn configure_memory(opts: &mut Options) -> Result<()> {
    if opts.inventory || opts.estimate {
        let (target, source) = match opts.memory {
            Some(value) => (value, "explicit"),
            None => (Memory::automatic()?, "half_memtotal"),
        };
        opts.memory = Some(target);
        let mut limit = target.indexes(opts.map_limit);
        if opts.index_dir.is_some() && !opts.estimate {
            limit = limit.min(64 << 20);
        }
        opts.map_limit = Some(limit);
        if opts.stats {
            output::stats(format_args!(
                "memory_source={source} memory_target_bytes={} index_limit_bytes={limit}",
                target.bytes
            ))?;
        }
    }
    Ok(())
}

fn run(opts: Options) -> Result<()> {
    let started = std::time::Instant::now();
    if opts.mounted {
        return mounted::run(&opts, started);
    }
    let path = &opts.image;
    if let Some(selection) = &opts.device {
        let (file, claim) = selection.open(path, false)?;
        let check = || {
            claim.check(&file)?;
            claim.check_uuid(&file)
        };
        run_open(opts, &file, claim.len(), &check, started)?;
        return check();
    }
    let before = fs::metadata(path).map_err(|e| e.to_string())?;
    if !before.is_file() {
        return Err("only regular image files are supported".into());
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    let identity = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    let check = || -> Result<()> {
        let now = file.metadata().map_err(|e| e.to_string())?;
        if !now.is_file() || identity(&before) != identity(&now) {
            return Err("image changed during analysis".into());
        }
        Ok(())
    };
    check()?;
    run_open(opts, &file, before.len(), &check, started)
}

fn run_open(
    mut opts: Options,
    file: &File,
    len: u64,
    check: &impl Fn() -> Result<()>,
    started: std::time::Instant,
) -> Result<()> {
    configure_memory(&mut opts)?;
    if !opts.auto_scratch {
        return analyze(opts, file, len, check, started).map(|_| ());
    }
    let dir = ffi::index_dir(opts.index_dir.as_ref().unwrap())?;
    if opts.verify.is_some() && opts.seed.is_none() {
        opts.seed = Some(manifest::seed()?);
    }
    let pending = journal::budget::settle(|size, pass| {
        check()?;
        let mut next = opts.clone();
        next.scratch = Some(size);
        let begin = std::time::Instant::now();
        let (result, pending) =
            output::stage(&dir, size == 0, || analyze(next, file, len, check, begin))?;
        check()?;
        let estimate = result
            .ok_or("missing scratch estimate")?
            .map_err(|reason| format!("automatic scratch unavailable: {reason}"))?;
        if opts.stats {
            output::stats(format_args!(
                "scratch_pass={pass} requested_blocks={size} scratch_bound_blocks={} merge_points={} sort_pages_bound={} saved_pages={} elapsed_ms={}",
                estimate.blocks,
                estimate.points,
                estimate.peak,
                estimate.saved,
                begin.elapsed().as_millis()
            ))?;
        }
        Ok((estimate.blocks, pending))
    })?;
    check()?;
    pending.publish()
}

fn analyze(
    opts: Options,
    file: &File,
    len: u64,
    check: &impl Fn() -> Result<()>,
    started: std::time::Instant,
) -> Result<Option<journal::budget::Assessment>> {
    let probes = image::discover(
        file,
        journal::Probes::new(len / BLOCK, opts.grid).positions(),
    )?;
    analyze_scanned(opts, file, len, check, started, probes)
}

// Offline analysis always goes through image::discover above. The test-only
// PLANNING reader supplies its own verified journal scan on the same fd.
fn analyze_scanned(
    mut opts: Options,
    file: &File,
    len: u64,
    check: &impl Fn() -> Result<()>,
    started: std::time::Instant,
    probes: u64,
) -> Result<Option<journal::budget::Assessment>> {
    let h = image::Header::read(file, len)?;
    // Device capacity can end in a partial filesystem block. Keep the
    // actual size in reports but never offer those sectors to the journal.
    let journal_len = if opts.device.is_some() {
        len - len % BLOCK
    } else {
        len
    };
    if let Some(capacity) = opts.bootstrap {
        let request = match capacity {
            Capacity::Manual(d) => journal::bootstrap::Request::Manual(d, opts.scratch.unwrap()),
            Capacity::Auto => journal::bootstrap::Request::Auto {
                run_limit: usize::MAX,
                ipg: opts.ipgs[0],
                full: opts.full,
            },
        };
        let reservation = journal::bootstrap::select(
            file,
            journal_len,
            &h,
            request,
            opts.map_limit
                .unwrap_or(journal::bootstrap::DEFAULT_MAP_MIB << 20),
            opts.ranges,
        )?;
        check()?;
        reservation.report()?;
        check()?;
        return Ok(None);
    }
    if h.stable && opts.full {
        return Err("stable_inodes forbids full reorganization".into());
    }
    let target = opts.target.unwrap_or(h.blocks);
    if target < h.blocks {
        return Err("target smaller than current filesystem".into());
    }
    let m = geometry::groups(target, h.bpg);
    if opts.ipgs.is_empty() {
        opts.ipgs.push(h.ipg);
    }
    let mut choices = Vec::new();
    for &p in &opts.ipgs {
        if geometry::check_ipg(p).is_ok() {
            choices.push(Candidate::new(p, h.groups, m));
        }
    }
    if choices.is_empty() {
        return Err("no valid ipg, require multiples of 16 in 16..32768".into());
    }
    let mut handle = ffi::Fs::open(file, h.blocks, h.groups, h.ipg)?;
    let mut owners = if let Some(dir) = &opts.index_dir {
        Some(inventory::Inventory::external(
            h.blocks,
            opts.map_limit,
            dir,
            (opts.stats || opts.auto_scratch) && opts.write_set,
        )?)
    } else {
        opts.inventory
            .then(|| inventory::Inventory::new(h.blocks, opts.map_limit))
    };
    if opts.estimate {
        let (estimate, summary) = inventory::estimate::Estimate::scan(
            &mut handle,
            &h,
            opts.map_limit.unwrap(),
            owners,
            &mut choices,
        )?;
        let io = handle.bytes_read();
        drop(handle);
        check()?;
        estimate.report(
            &h,
            &summary,
            &choices,
            opts.memory.unwrap().bytes,
            opts.stats,
        )?;
        if opts.stats {
            scan_stats(started, &summary, &h, probes, io)?;
        }
        check()?;
        return Ok(None);
    }
    output::plan_phase("plan_scan")?;
    let summary = scan::scan(&mut handle, &h, &mut choices, owners.as_mut())?;
    output::plan_phase("plan_inventory")?;
    let mut verified = owners
        .map(|m| m.finish(&mut handle, &h, opts.assign))
        .transpose()?;
    let manifest = if let Some(verify) = opts.verify {
        check()?;
        let seed = match opts.seed {
            Some(v) => v,
            None => manifest::seed()?,
        };
        let report = verified
            .as_mut()
            .ok_or("missing inventory")?
            .source_manifest(file, verify, seed)?;
        check()?;
        Some(report)
    } else {
        None
    };
    let mut journal = if opts.journal {
        Some(journal::Request::new(
            journal_len,
            h.blocks,
            opts.scratch.unwrap_or(0),
            opts.tail,
            opts.ranges.clone(),
            opts.journal_map,
        )?)
    } else {
        None
    };
    output::plan_phase("plan_space")?;
    let space = match &verified {
        Some(map) if opts.plan => Some(placement::Space::from_checked(
            map,
            &h,
            &mut handle,
            opts.ranges,
        )?),
        _ => None,
    };
    if let (Some(request), Some(map)) = (&mut journal, &verified) {
        request.select(map, opts.grid)?;
    }
    let io = if opts.stats {
        handle.bytes_read()
    } else {
        None
    };
    let source = if opts.build {
        Some(inventory::mapping::projection::Source::new(
            file,
            &h,
            &handle,
            verified.as_ref().ok_or("missing projection inventory")?,
            inventory::mapping::projection::Reports {
                stats: opts.stats,
                groups: opts.group_map,
                links: opts.build_links.then_some(opts.link_map),
                writes: opts.write_set.then_some(opts.write_map),
            },
            journal,
        )?)
    } else {
        None
    };
    drop(handle);
    check()?;
    let s = summary;
    output::plan_phase("plan_indexes")?;
    let mut planner = match &verified {
        Some(map) if opts.assign => Some(inventory::mapping::Planner::new(
            map,
            &h,
            s.used,
            opts.full,
            opts.inode_map,
        )?),
        _ => None,
    };
    if opts.stats
        && let Some(space_bytes) = space.as_ref().and_then(placement::Space::ram_bytes)
    {
        let mapping_bytes = planner
            .as_ref()
            .map_or(0, inventory::mapping::Planner::ram_bytes);
        output::stats(format_args!(
            "planner_resident=ram space_bytes={space_bytes} mapping_bytes={mapping_bytes}"
        ))?;
    }
    if let Some(planner) = &mut planner {
        planner.projection = source;
    }
    let n = u64::from(h.groups);
    let old = n * u64::from(h.ipg);
    let policy = if opts.full { "full" } else { "hybrid" };
    let stage = if opts.journal {
        "journal-placement"
    } else if opts.write_set {
        "write-set"
    } else if opts.build_links {
        "virtual-links"
    } else if opts.build {
        "virtual-tables"
    } else if planner.is_some() {
        "inode-mapping"
    } else if space.is_some() {
        "table-placement"
    } else if manifest.is_some() {
        "manifest"
    } else if verified.is_some() {
        "inventory"
    } else {
        "inode-bitmap"
    };
    reportln!("stage={stage} policy={policy} read_only=yes journal_probes={probes}")?;
    if let Some(report) = manifest {
        check()?;
        report.report(opts.expected)?;
    }
    if let Some(request) = planner
        .as_ref()
        .and_then(|p| p.projection.as_ref())
        .and_then(|s| s.journal.as_ref())
    {
        request.describe()?;
    }
    reportln!(
        "image_bytes={len} blocks={} tail_bytes={} block_size=4096 inode_size=256",
        h.blocks,
        len - h.blocks * BLOCK
    )?;
    reportln!(
        "flags={:x?} first_meta_bg={} flex={} bpg={} groups={n} last_group_blocks={}",
        h.flags,
        h.first_meta,
        h.flex,
        h.bpg,
        (h.blocks - 1) % u64::from(h.bpg) + 1
    )?;
    reportln!(
        "original_ipg={} inodes={old} used={} free_inodes={} free_blocks={} table_blocks={} uninit_groups={}",
        h.ipg,
        s.used,
        h.free_inodes,
        h.free_blocks,
        old / 16,
        s.uninit
    )?;
    reportln!(
        "max_inode={} H={} reason={} orphan_file={} lost_found={}",
        s.high,
        s.pin,
        s.reason,
        h.orphan,
        h.lpf
    )?;
    let mut histogram = io::BufWriter::new(output::stdout()?);
    write!(histogram, "groups_by_used_inodes").map_err(output::error)?;
    for (used, num) in s.histogram.iter().enumerate() {
        if *num != 0 {
            write!(histogram, " {used}={num}").map_err(output::error)?;
        }
    }
    writeln!(histogram).map_err(output::error)?;
    histogram.flush().map_err(output::error)?;
    reportln!(
        "target_blocks={target} target_groups={m} min_free_inodes={}",
        opts.reserve
    )?;
    if let Some(planner) = &planner {
        planner.baseline()?;
    }
    for p in opts.ipgs {
        if let Err(msg) = geometry::check_ipg(p) {
            reportln!("ipg={p} invalid={msg}")?;
            if opts.journal {
                reportln!("recommendation=none ipg={p} reason=invalid_ipg")?;
            }
            continue;
        }
        let c = choices
            .iter()
            .find(|c| c.p == p)
            .expect("validated density");
        let delta = i128::from(c.limit / 16) - i128::from(old / 16);
        let capacity = c.fits(s.used, opts.reserve);
        let pinned = s.pin <= c.limit;
        let growth = c.future <= u128::from(MAX);
        let slots = c.limit - (s.used - c.above);
        reportln!(
            "ipg={p} limit={} free_after={} capacity_ok={capacity} pins_ok={pinned} target_inodes={} target_counter_ok={growth}",
            c.limit,
            i128::from(c.limit) - i128::from(s.used),
            c.future
        )?;
        reportln!(
            "  inode_checks_ok={} target_free_after={} ipg_table_blocks={}",
            capacity && pinned && growth,
            c.future as i128 - i128::from(s.used),
            p / 16
        )?;
        reportln!(
            "  above_limit={} changed_coords={} unchanged_coords={} slots={} new_numbers={} crowded_groups={}",
            c.above,
            s.used - c.above - c.same,
            c.same,
            slots,
            c.limit.saturating_sub(old),
            c.crowded
        )?;
        reportln!(
            "  table_blocks={} delta_blocks={delta} delta_bytes={} net_space_ok={} separate_space_ok={}",
            c.limit / 16,
            delta * 4096,
            delta <= i128::from(h.free_blocks),
            c.limit / 16 <= h.free_blocks
        )?;
        if opts.full && planner.is_none() {
            reportln!("  baseline=hybrid additional_moves=unknown total_moves=unknown")?;
        }
        if let (Some(space), Some(map)) = (&space, &verified) {
            if capacity && pinned {
                let comparison =
                    space.report(c, map, h.orphan, s.used, opts.table_map, planner.as_ref())?;
                if opts.journal {
                    check()?;
                    comparison.report(p, growth)?;
                }
            } else {
                reportln!("placement=skipped ipg={p} capacity_ok={capacity} pins_ok={pinned}")?;
                if opts.journal {
                    let reason = if !capacity {
                        "inode_capacity"
                    } else {
                        "pinned_inode"
                    };
                    reportln!("recommendation=none ipg={p} reason={reason}")?;
                }
            }
        }
    }
    output::plan_phase("plan_finish")?;
    if opts.build {
        check()?;
    }
    let mut skipped = String::new();
    if space.is_none() {
        skipped.push_str("placement=unknown ");
    }
    if !opts.write_set {
        skipped.push_str("write_set=unknown ");
    }
    if !opts.journal {
        skipped.push_str("journal_space=unknown ");
    }
    reportln!("{skipped}resize_feasibility=unknown")?;
    let virtual_reads = planner
        .as_ref()
        .and_then(|p| p.projection.as_ref())
        .map(|s| s.reads());
    // Closing temporary files folds their traffic into the workspace totals.
    drop(planner);
    drop(space);
    if let Some(map) = &verified {
        map.report(opts.block_map)?;
        if opts.index_dir.is_some() {
            check()?;
        }
    }
    if opts.stats {
        if let Some(reads) = virtual_reads {
            output::stats(format_args!(
                "virtual_read_blocks={reads} virtual_read_bytes={}",
                reads * BLOCK
            ))?;
        }
        if let Some(map) = &verified {
            map.index_stats(opts.scratch.unwrap_or(0))?;
        }
        scan_stats(started, &s, &h, probes, io)?;
    }
    Ok(verified
        .as_ref()
        .and_then(inventory::Checked::scratch_estimate))
}

fn scan_stats(
    started: std::time::Instant,
    s: &scan::Summary,
    h: &image::Header,
    probes: u64,
    io: Option<u64>,
) -> Result<()> {
    let rss = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmHWM:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        });
    let metric = |v: Option<u64>| v.map_or_else(|| "unknown".to_owned(), |v| v.to_string());
    output::stats(format_args!(
        "elapsed_ms={} peak_rss_kib={} range_index_bytes={} histogram_bytes={} bitmap_passes=1 bitmap_blocks={} probe_bytes={} superblock_bytes=1024 libext2fs_read_bytes={}",
        started.elapsed().as_millis(),
        metric(rss),
        s.range_bytes,
        s.histogram.capacity() * size_of::<u32>(),
        h.groups - s.uninit,
        probes * 8192,
        metric(io)
    ))?;
    Ok(())
}

#[cfg(feature = "converter")]
pub use journal::converter_main;

pub fn analyzer_main() -> ExitCode {
    if device::block_output() {
        return ExitCode::FAILURE;
    }
    let version_only =
        env::args_os().len() == 2 && env::args_os().nth(1).is_some_and(|v| v == "--version");
    let result = if version_only {
        reportln!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
    } else {
        match parse(env::args_os().skip(1)) {
            Ok(None) => reportln!("{USAGE}"),
            Ok(Some(mut opts)) => {
                if let Some(path) = opts.index_cost.take() {
                    archive::index_cost(&path, opts.memory)
                } else if let Some(dir) = opts.work_dir.take() {
                    archive::report(&dir, opts)
                } else {
                    run(opts)
                }
            }
            Err(e) => {
                let _ = writeln!(io::stderr().lock(), "{e}\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr().lock(), "analysis failed: {e}");
            ExitCode::FAILURE
        }
    }
}
