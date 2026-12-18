// SPDX-License-Identifier: GPL-2.0-only
//! Full preparation on the linked tree shared with the v5 measurements.
use super::*;

#[cfg(e4gr_v6)]
mod packet;

fn path(file: &File) -> String {
    format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd())
}

fn duplicate(size: u64) -> Result<File> {
    let file = Image::blank(size)?;
    tool(&file, "cp", &["--sparse=always", "/tmp/live.img"]);
    assert_eq!(file.metadata().unwrap().len(), size);
    Ok(file)
}

fn inspect(file: &File, pairs: Option<&File>) {
    let mut command = Command::new("python3");
    command.args([
        "-I",
        "-B",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/journal-v6-populated.py"),
        "inspect",
        &path(file),
    ]);
    if let Some(map) = pairs {
        command.arg(path(map));
    }
    assert!(command.status().unwrap().success());
}

fn move_map(plan: &reader::Prepared, h: &Header) -> Result<File> {
    write_pairs(plan.pairs(), h.moves)
}

fn write_pairs(pairs: impl Iterator<Item = (u32, u32)>, count: u64) -> Result<File> {
    use std::io::{BufWriter, Write};
    let map = Image::blank(0)?;
    {
        let mut out = BufWriter::new(&map);
        for (old, new) in pairs {
            out.write_all(&old.to_le_bytes()).unwrap();
            out.write_all(&new.to_le_bytes()).unwrap();
        }
        out.flush().unwrap();
    }
    assert_eq!(map.metadata().unwrap().len(), count * 8);
    Ok(map)
}

// Run the v6 planner twice and materialize only the projected filesystem.
// A full journal with both copies would exceed the private tmpfs.
#[cfg(e4gr_v6)]
#[test]
#[ignore = "requires tests/journal-v6.sh --high-inodes in tmpfs"]
fn high_inodes() -> Result<()> {
    use crate::sample::feed as sink;
    use std::{cell::Cell, rc::Rc, sync::Arc};

    let target = std::env::var("E4GR_TARGET").unwrap().parse().unwrap();
    assert!(matches!(target, 896 | 512));
    let source = File::open("/tmp/live.img").unwrap();
    let (mut h, mut params) = template(&source, target, 1, false)?;
    assert_eq!(h.blocks, 68_719_443_968);
    assert_eq!(h.ipg[0], 2048);
    h.batch = 4096;
    h.seed = params.seed;
    h.verify = Verify::default();
    params.verify = h.verify;
    let memory = Some(crate::Memory::gib("32")?);
    let outline = crate::memory::with_target(memory, || feed::Outline::read(&source, &h, &params))?;
    outline.size(&mut h);
    let moves = if target == 896 { 6 } else { 8 };
    let map = write_pairs(outline.pairs.iter().copied(), moves)?;
    println!(
        "high_plan target={target} writes={} undo={} pairs={:?}",
        h.streams[3].cap, h.streams[4].cap, outline.pairs
    );

    let copy = duplicate(h.bytes)?;
    let out = copy.try_clone().unwrap();
    let count = Rc::new(Cell::new(0u64));
    let sent = Rc::clone(&count);
    let mut expected = outline.rows.into_iter();
    let send: sink::SendPage = Box::new(move |block, protected, page| {
        let row = (block, protected, crate::ffi::try_sha256(page)?);
        require(
            expected.next() == Some(row),
            "high inode projection changed",
        )?;
        out.write_all_at(page, block * BLOCK)
            .map_err(|e| e.to_string())?;
        sent.set(sent.get() + 1);
        Ok(())
    });
    let replay = sink::Replay {
        pairs: Arc::new(outline.pairs),
        assignment: outline.assignment,
    };
    let pairs = Arc::clone(&replay.pairs);
    let (_, actual, assignment) = crate::memory::with_target(memory, || {
        sink::run(Some(send), Some(replay), || project(&source, &h, &params))
    })?;
    assert_eq!(actual, *pairs);
    assert!(
        assignment == outline.assignment,
        "planner assignment changed"
    );
    assert_eq!(count.get(), h.streams[3].cap);
    reader::execute::check_fs(&copy)?;
    assert!(
        Command::new("python3")
            .args([
                "-I",
                "-B",
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/journal-v6-high.py"),
                &target.to_string(),
                &path(&copy),
                &path(&map)
            ])
            .status()
            .unwrap()
            .success()
    );
    Ok(())
}

fn replay(plan: &reader::Prepared, h: &Header) -> Result<()> {
    let map = move_map(plan, h)?;
    let copy = duplicate(h.bytes)?;
    let mut page = [0; 4096];
    let mut counts = [0u64; 2];
    for i in 0..h.packets {
        let data = plan.packet(i)?;
        for (n, old) in data.undo_targets.into_iter().zip(data.undo) {
            copy.read_exact_at(&mut page, n * BLOCK).unwrap();
            require(page == old, "UNDO not from original tree")?;
        }
        for (n, new) in data.targets.into_iter().zip(data.redo) {
            copy.write_all_at(&new, n * BLOCK).unwrap();
            counts[0] += 1;
        }
    }
    inspect(&copy, Some(&map));
    for i in (0..h.packets).rev() {
        let data = plan.packet(i)?;
        for (n, old) in data.undo_targets.into_iter().zip(data.undo) {
            copy.write_all_at(&old, n * BLOCK).unwrap();
            copy.read_exact_at(&mut page, n * BLOCK).unwrap();
            require(page == old, "UNDO readback mismatch")?;
            counts[1] += 1;
        }
    }
    assert_eq!(counts, [h.writes, h.undo]);
    inspect(&copy, None);
    Ok(())
}

#[cfg(e4gr_v6)]
#[test]
#[ignore = "requires tests/journal-v6.sh --cycle, --mixed, --high-recovery, --high-eio or --packet-eio"]
fn device_cycle() -> Result<()> {
    let budget = if std::env::var_os("E4GR_MIXED_IPG").is_some() {
        "32"
    } else {
        "16"
    };
    crate::memory::with_target(Some(crate::Memory::gib(budget)?), run_cycle)
}

#[cfg(e4gr_v6)]
fn fault_pairs(
    image: &mut Image,
    fixed: &Fixed,
    ready: Header,
    bad: usize,
    eio: bool,
) -> Result<Header> {
    use crate::journal::v6::body::fail;
    use reader::execute::{Action, Event};
    let store = Store { image, fixed };
    let last = ready.moves - 1;
    let page = last / 504;
    let offset = 68 + (last % 504) as usize * 8;
    let blocks = [
        store.span(&ready, 1, page)?.0,
        store.span(&ready, 5, page)?.0,
    ];
    assert_ne!(blocks[0], blocks[1]);
    let mut original = [0; 4096];
    let mut peer = [0; 4096];
    image
        .file
        .read_exact_at(&mut original, blocks[0] * BLOCK)
        .unwrap();
    image
        .file
        .read_exact_at(&mut peer, blocks[1] * BLOCK)
        .unwrap();
    assert!(original == peer);
    assert_eq!(&original[..8], b"E4GRMOV6");
    let mut damaged = original;
    damaged[offset] ^= 1;
    let write = |image: &Image, block: u64, data: &Page| {
        image.file.write_all_at(data, block * BLOCK).unwrap();
        image.file.sync_data().unwrap();
    };
    // Both bad copies must stop the executor before any write, including
    // control pages. Restore just one in the fixture and repeat the command.
    let reason = if eio {
        fail(image, &blocks);
        format!("journal EIO at {}", blocks[1])
    } else {
        for block in blocks {
            write(image, block, &damaged);
        }
        "no complete authenticated index".to_owned()
    };
    let digest = || tool(&image.file, "sha256sum", &[]);
    let before = digest();
    assert_eq!(
        image
            .execute(&ready, Action::StopVerified, |_, _| Ok(()))
            .unwrap_err(),
        reason
    );
    image.confirm(&ready)?;
    assert_eq!(digest(), before);
    if !eio {
        write(image, blocks[1 - bad], &original);
        return Ok(ready);
    }

    let failed = blocks[bad];
    let spare = ready.fixed[4][0];
    fail(image, &[failed]);
    // The device pause policy stops after admission, before the first target.
    let mut reports = 0;
    let relocated = image.execute(&ready, Action::Device { apply: false }, |h, event| {
        if let Event::Relocated { .. } = event {
            assert_eq!(
                event,
                Event::Relocated {
                    object: 2,
                    copy: bad,
                    logical: page,
                    peer: blocks[1 - bad],
                    original: failed,
                    failed,
                    spare,
                }
            );
            image.confirm(h)?;
            reports += 1;
        }
        Ok(())
    })?;
    assert_eq!(reports, 1);
    assert_eq!(relocated.phase, Phase::Prepared);
    assert_eq!(relocated.replacements, [failed]);
    assert_eq!(relocated.plan, ready.plan);
    assert!(image.exact_page(spare)? == original);
    Ok(relocated)
}

#[cfg(e4gr_v6)]
fn interrupted_apply(
    image: Image,
    ready: &Header,
    damaged_copy: Option<usize>,
    eio: bool,
    rollback: bool,
) -> Result<(Image, Header)> {
    use reader::execute::{Action, Event};
    // Lose the process after writing a packet, before publishing progress.
    let mut degraded = false;
    let stopped = image.execute(ready, Action::StopVerified, |_, e| {
        degraded |= e == Event::Degraded;
        require(e != Event::Synced, "simulated interruption")
    });
    assert_eq!(stopped.unwrap_err(), "simulated interruption");
    assert_eq!(degraded, damaged_copy.is_some() && !eio);
    let (mut image, selected) = image.reopen()?;
    if eio {
        crate::journal::v6::body::fail(&mut image, &ready.replacements);
    }
    assert_eq!(selected.header.phase, Phase::Applying);
    assert_eq!(selected.header.applied, 0);
    let mut warned_again = false;
    let mut mappings = Vec::new();
    let verified = image.execute(&selected.header, Action::StopVerified, |_, e| {
        warned_again |= e == Event::Degraded;
        if let Event::Mapping {
            original,
            spare,
            active: true,
        } = e
        {
            mappings.push((original, spare));
        }
        Ok(())
    })?;
    assert_eq!(warned_again, damaged_copy.is_some() && !eio);
    if eio {
        assert_eq!(mappings, [(ready.replacements[0], ready.fixed[4][0])]);
        assert_eq!(verified.replacements, ready.replacements);
    }
    if let Some(bad) = damaged_copy {
        let target = ready.ipg[1];
        let mandatory = ready.moves;
        println!(
            "pairs_recovered target={target} damaged_copy={bad} rollback={rollback} moves={mandatory}"
        );
    }
    assert_eq!(verified.phase, Phase::Verified);
    Ok((image, verified))
}

#[cfg(e4gr_v6)]
fn run_cycle() -> Result<()> {
    use crate::journal::v6::{boundary, device, slots::Access};
    use reader::execute::{Action, Event};
    let branches: u64 = std::env::var("E4GR_BRANCHES").unwrap().parse().unwrap();
    assert!(matches!(branches, 2 | 8 | 64));
    let mixed = std::env::var("E4GR_MIXED_IPG").ok();
    let damaged_copy = std::env::var("E4GR_DAMAGED_PAIRS").ok().map(|s| {
        let copy = s.parse::<usize>().unwrap();
        assert!(mixed.is_some() && copy < 2);
        copy
    });
    let eio = std::env::var_os("E4GR_PAIRS_EIO").is_some();
    assert!(!eio || damaged_copy.is_some());
    let packet_copy = std::env::var("E4GR_PACKET_EIO").ok().map(|s| {
        let copy = s.parse::<usize>().unwrap();
        assert!(mixed.is_some() && damaged_copy.is_none() && copy < 2);
        copy
    });
    let (size, target, mandatory) = match mixed.as_deref() {
        Some("896") => (122240 * BLOCK, 896, 8193),
        Some("512") => (122240 * BLOCK, 512, 16385),
        Some(_) => panic!("unknown mixed target"),
        None => (
            (branches * 32 + 16) * 32768 * BLOCK,
            512,
            branches / 2 * 16385,
        ),
    };
    for rollback in [true, false] {
        let file = duplicate(size)?;
        let ro = File::open(path(&file)).unwrap();
        let geo = image::Header::read(&ro, size)?;
        if mixed.is_some() {
            assert_eq!((geo.first_meta, geo.bpg, geo.groups), (1, 1536, 80));
        }
        let (mut h, params) = template(&ro, target, 1, false)?;
        h.batch = 4096;
        h.verify = params.verify;
        h.seed = params.seed;
        let (preview, layout, projected) =
            device::admit(&ro, &geo, h.clone(), params.clone(), true)?.unwrap();
        Image::check_init(&preview, &ro, &Access::Anonymous)?;
        if mixed.is_some() {
            assert!(preview.fixed[0][1] >= 16);
            assert!(layout.runs.len() > 3000);
        }
        let digest = projected.digest()?;
        drop(projected);
        let (init, fixed, outline) = device::admit(&file, &geo, h, params, false)?.unwrap();
        assert_eq!(preview, init);
        assert_eq!(layout, fixed);
        assert_eq!(digest, outline.digest()?);
        let expected = damaged_copy.map(|bad| (bad, outline.pairs.clone()));
        let mut image = Image::initialize(&init, file, Audit::Ext4)?;
        image.install(&init, &fixed)?;
        let planning = image.start_planning(&init)?;
        let mut ready = outline.prepare(&image, &planning, |_, _| Ok(()))?;
        assert_eq!(ready.moves, mandatory);
        assert_eq!(
            (ready.writes, ready.undo),
            (init.streams[3].cap, init.streams[4].cap)
        );
        assert!(ready.packets > 1);
        let map = if let Some((bad, pairs)) = expected {
            ready = fault_pairs(&mut image, &fixed, ready, bad, eio)?;
            let plan = reader::Prepared::open(&ro, Audit::Ext4)?;
            assert_eq!(plan.health.index, [if eio { 3 } else { 1 << (1 - bad) }, 3]);
            assert!(plan.pairs().eq(pairs));
            move_map(&plan, &ready)?
        } else {
            move_map(&reader::Prepared::open(&ro, Audit::Ext4)?, &ready)?
        };
        let (image, active) = if let Some(bad) = packet_copy {
            packet::recover(image, &fixed, &ready, &map, bad, rollback)?
        } else {
            interrupted_apply(image, &ready, damaged_copy, eio, rollback)?
        };
        if active.phase == Phase::Verified {
            inspect(&ro, Some(&map));
        }
        let action = if rollback && active.phase == Phase::Verified {
            Action::Rollback
        } else {
            Action::Resume
        };
        let (image, current) = if eio || packet_copy.is_some() {
            let old = active.replacements[0];
            let spare = ready.fixed[4][0];
            let reason = format!("cleanup held at {old}:");
            let error = image.execute(&active, action, |_, _| Ok(())).unwrap_err();
            assert!(error.starts_with(&reason), "{error}");
            let (mut opened, selected) = image.reopen()?;
            let held = selected.header;
            opened.confirm(&held)?;
            assert_eq!(held.phase, Phase::EraseBody);
            assert_eq!(held.erased, 0);
            assert_eq!(held.outcome, if rollback { 2 } else { 1 });
            assert_eq!(held.replacements, active.replacements);
            crate::journal::v6::body::fail(&mut opened, &[old]);
            let retry = opened
                .execute(&held, Action::Resume, |_, _| Ok(()))
                .unwrap_err();
            assert!(retry.starts_with(&reason), "{retry}");
            opened.confirm(&held)?;
            let active_spare = held.physical(old);
            assert!(opened.exact_page(active_spare)? != [0; 4096]);
            let (mut opened, held) = if packet_copy.is_some() {
                packet::retired_spare(opened, &held, spare)?
            } else {
                (opened, held)
            };
            opened.reads.inject = None;
            println!(
                "eio_held target={target} damaged_copy={} rollback={rollback} old={old} spare={active_spare}",
                damaged_copy.or(packet_copy).unwrap()
            );
            (opened, held)
        } else if mixed.is_some() {
            // Interrupt the erasure of the fragmented body *after* the
            // decision. Only the same outcome may survive reopening.
            let mut chunks = 0;
            let result = image.execute(&active, action, |_, e| {
                if matches!(e, Event::Erasing(_)) {
                    chunks += 1;
                }
                require(chunks < 100, "interrupted erasure")
            });
            assert_eq!(result.unwrap_err(), "interrupted erasure");
            let (opened, selected) = image.reopen()?;
            assert_eq!(selected.header.phase, Phase::EraseBody);
            assert_eq!(selected.header.erased, 0);
            assert_eq!(selected.header.outcome, if rollback { 2 } else { 1 });
            (opened, selected.header)
        } else {
            (image, active)
        };
        let mut receipt = None;
        let last = image.execute(
            &current,
            if mixed.is_some() {
                Action::Resume
            } else {
                action
            },
            |_, e| {
                if let Event::Receipt(r) = e {
                    receipt = Some(r.clone());
                }
                Ok(())
            },
        )?;
        let outcome = if rollback { 2 } else { 1 };
        assert_eq!(last.outcome, outcome);
        for (i, &old) in current.replacements.iter().enumerate() {
            assert!(image.exact_page(old)? == [0; 4096]);
            assert!(image.exact_page(ready.fixed[4][0] + i as u64)? == [0; 4096]);
        }
        let status = boundary::check(
            &ro,
            init.operation,
            init.command,
            init.binding,
            receipt.as_ref(),
            None,
        )?;
        if packet_copy.is_some() {
            // Reopening in ERASE_FIXED loses MAP. Check the actual compact
            // receipt, then independently verify all runs using the lab's
            // original map and the same RELEASE header.
            assert_eq!(status, boundary::Status::FinishFixedOnly(outcome));
            let full = boundary::Receipt::new(&last, &fixed)?;
            assert!(receipt.as_ref().unwrap().0[0] == full.0[0]);
            let complete = boundary::check(
                &ro,
                init.operation,
                init.command,
                init.binding,
                Some(&full),
                None,
            )?;
            assert_eq!(complete, boundary::Status::Finish(outcome));
        } else {
            assert_eq!(status, boundary::Status::Finish(outcome));
        }
        inspect(&ro, (!rollback).then_some(&map));
        if mixed.is_some() && !rollback {
            for groups in [96, 192] {
                image.file.set_len(groups * 1536 * BLOCK).unwrap();
                tool(&image.file, "resize2fs", &[]);
                inspect(&ro, Some(&map));
                println!("growth ipg={target} groups={groups}");
            }
        }
        println!(
            "cycle_v6 rollback={rollback} moves={} writes={} undo={} packets={} status={status:?}",
            ready.moves, ready.writes, ready.undo, ready.packets
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh --populated in tmpfs"]
fn linked() -> Result<()> {
    let reuse = match std::env::var("E4GR_ASSIGNMENT").unwrap().as_str() {
        "reuse" => true,
        "recompute" => false,
        _ => panic!("unknown assignment mode"),
    };
    let branches: u64 = std::env::var("E4GR_BRANCHES").unwrap().parse().unwrap();
    assert!(matches!(branches, 2 | 8 | 64));
    let full = match std::env::var("E4GR_POLICY").unwrap().as_str() {
        "hybrid" => false,
        "full" => true,
        _ => panic!("unknown policy"),
    };
    let size = (branches * 32 + 16) * 32768 * BLOCK;
    let file = duplicate(size)?;
    let start = Instant::now();
    let (mut h, params) = template(&file, 512, 1, full)?;
    assert_eq!(h.ipg, [2048, 512]);
    assert_eq!(h.bytes, size);
    h.batch = 256;
    let outline = feed::Outline::read(&file, &h, &params)?;
    outline.size(&mut h);
    let sized = Instant::now();

    let fixed = reserve(&mut h, params)?;
    let mut init = fixed.bind(h)?;
    init.source = outline.source(&file, &init, &fixed)?;
    let init = fixed.bind(init)?;
    let image = Image::initialize(&init, file, Audit::Ext4)?;
    image.install(&init, &fixed)?;
    let planning = image.start_planning(&init)?;
    let mut audit = None;
    reader::stream::WALKS.take();
    let second = Instant::now();
    let ready = outline.prepare_mode(&image, &planning, reuse, |step, _| {
        if step == Step::Audit {
            assert!(audit.replace(Instant::now()).is_none());
        }
        Ok(())
    })?;
    let prepared = Instant::now();
    let audit = audit.ok_or("missing audit")?;
    let (walks, views_ns) = reader::stream::WALKS.take();
    assert_eq!(walks, 1);
    assert_eq!(ready.phase, Phase::Prepared);
    let mandatory = branches / 2 * 16385;
    assert!(ready.moves >= mandatory && (full || ready.moves == mandatory));
    assert!(ready.writes >= branches * 64 && ready.packets > 1);
    let readonly = File::open(path(&image.file)).unwrap();
    let reopened = Instant::now();
    let plan = reader::Prepared::open(&readonly, Audit::Ext4)?;
    let end = Instant::now();
    assert_eq!(reader::stream::WALKS.take().0, 1);
    assert_eq!(plan.health.fixed, [3, 3]);
    assert_eq!(plan.health.index, [3, 3]);
    assert_eq!(plan.health.damaged, [[0; 2]; 2]);
    assert!(plan.health.missing_slot.is_none());
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let peak: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    inspect(&readonly, None);
    replay(&plan, &ready)?;
    let hex = |hash: Hash| {
        hash.iter().fold(String::new(), |mut s, byte| {
            use std::fmt::Write;
            write!(s, "{byte:02x}").unwrap();
            s
        })
    };
    println!(
        "linked_v6 {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
        ready.moves,
        ready.writes,
        ready.undo,
        ready.packets,
        peak,
        (sized - start).as_nanos(),
        (second - sized).as_nanos(),
        (audit - second).as_nanos(),
        views_ns,
        (prepared - audit).as_nanos() - views_ns,
        (prepared - start).as_nanos(),
        (end - reopened).as_nanos(),
        hex(ready.checkpoint),
        hex(ready.plan),
    );
    Ok(())
}

fn reserve(h: &mut Header, params: Params) -> Result<Fixed> {
    let size = h.bytes;
    // Only proposals for populate-live.c's geometry. Skip the grid and the
    // start of each flex group. Verify the whole reservation before INIT.
    let step = image::GRID_STEP;
    let mut grid = image::Grid::Fifths
        .positions(h.blocks)
        .skip((size >> 30) as usize * 2 - 2);
    h.slots = [grid.next().unwrap(), grid.next().unwrap()];
    let mut base = h.blocks - step;
    let mut next = base + 70_000;
    layout(h, params, |n| {
        require(n <= 130_000, "lab run too long")?;
        if next + n > base + 200_000 {
            base = base.checked_sub(step).ok_or("lab reservation exhausted")?;
            next = base + 70_000;
        }
        let first = next;
        next += n;
        Ok(first)
    })
}

#[test]
#[ignore = "requires tests/journal-v6.sh --indexes in tmpfs"]
fn index_recovery() -> Result<()> {
    for full in [false, true] {
        check_indexes(full)?;
    }
    Ok(())
}

fn check_indexes(full: bool) -> Result<()> {
    use indexes::{Stop, prepare_indexes};
    let size = 34 << 30;
    let file = duplicate(size)?;
    let (mut h, mut params) = template(&file, 512, 1, full)?;
    h.batch = 256;
    // Independent in-memory planner, identical reservation and packet order.
    let reference = feed::Outline::read(&file, &h, &params)?;
    assert!(reference.pairs.len() >= 65540);
    reference.size(&mut h);
    params.sort_mib = 1;
    params.run_limit = 1024;
    params.scratch = 24000;
    params.saved = 100000;
    h.streams[0].cap = 2 + params.scratch + params.saved;
    let fixed = reserve(&mut h, params)?;
    h.source = reference.source(&file, &h, &fixed)?;
    let init = fixed.bind(h)?;
    let start = |file| -> Result<(Image, Header)> {
        let image = Image::initialize(&init, file, Audit::Ext4)?;
        image.install(&init, &fixed)?;
        let h = image.start_planning(&init)?;
        Ok((image, h))
    };
    let (image, mut h) = start(file)?;
    let attempt = |h: &Header, stop| {
        prepare_indexes(&image, h, stop, |header, p| {
            project_with_memory(&image.file, header, p, p.sort_mib as usize)
        })
    };
    let cut = |h: &Header, stop| -> Result<Header> {
        assert_eq!(attempt(h, stop).unwrap_err(), "index cut");
        Ok(image.select()?.header)
    };
    h = cut(&h, Stop::AfterSeal(3))?;
    let base = fixed.runs[0].physical;
    let damage = |x: u64| {
        let offset = (base + x) * BLOCK + 42;
        let mut b = [0];
        image.file.read_exact_at(&mut b, offset).unwrap();
        b[0] ^= 1;
        image.file.write_all_at(&b, offset).unwrap();
    };
    let z = 2 + fixed.params.scratch;
    let directory = fixed.params.run_limit.div_ceil(32);
    damage(z + 2 * directory);
    h = cut(&h, Stop::Restart)?;
    assert_eq!((h.epoch, h.checkpoint), (2, ZERO));
    h = cut(&h, Stop::AfterSeal(2))?;
    damage(z); // active directory, not the payload
    h = cut(&h, Stop::Restart)?;
    assert_eq!((h.epoch, h.checkpoint), (3, ZERO));
    let seq = h.seq;
    h = cut(&h, Stop::AfterSeal(10))?;
    assert_eq!(h.seq, seq + 10);
    let changed = prepare_indexes(&image, &h, Stop::Never, |header, p| {
        project_with_memory(&image.file, header, p, p.sort_mib as usize + 1)
    });
    assert_eq!(changed.unwrap_err(), "different external sort input");
    assert_eq!(image.select()?.header, h);
    damage(2); // disposable T is not a dependency
    h = cut(&h, Stop::BeforeSeal(15))?;
    assert_eq!(h.seq, seq + 14);
    h = cut(&h, Stop::AfterMerge(2))?;
    assert!(h.seq > seq + 14);
    let through_merge = h.seq - seq;
    image.store((h.seq % 2) as usize, &[0; 4096])?;
    assert!(image.select()?.missing.is_some());
    h = cut(&h, Stop::Build(Step::Checked))?;
    assert_eq!(h.built, 0);
    h = cut(&h, Stop::Build(Step::Audit))?;
    assert!(h.built > 1);
    let (ready, stats) = attempt(&h, Stop::Never)?;
    assert!(stats.restored > 15 && stats.levels >= 2, "{stats:?}");
    assert_eq!(stats.created, 0);
    for tag in [
        *b"SPAN", *b"REFS", *b"BODY", *b"WALK", *b"PAIR", *b"EDIT", *b"WRUN",
    ] {
        assert!(stats.tags.contains(&tag), "{stats:?}");
    }
    assert_eq!(ready.phase, Phase::Prepared);
    let (control, initial) = start(duplicate(size)?)?;
    let baseline = reference.prepare(&control, &initial, |_, _| Ok(()))?;
    assert_eq!(
        [ready.source, ready.target],
        [baseline.source, baseline.target]
    );
    assert_eq!(ready.plan, baseline.plan);
    for r in fixed.runs.iter().filter(|r| r.stream != 0) {
        let mut a = [0; 4096];
        let mut b = [0; 4096];
        for n in r.physical..r.physical + r.len {
            image.file.read_exact_at(&mut a, n * BLOCK).unwrap();
            control.file.read_exact_at(&mut b, n * BLOCK).unwrap();
            assert!(a == b, "different plan block {n}");
        }
    }
    drop(control);
    let readonly = File::open(path(&image.file)).unwrap();
    let plan = reader::Prepared::open(&readonly, Audit::Ext4)?;
    inspect(&readonly, None);
    replay(&plan, &ready)?;
    let tags: Vec<_> = stats
        .tags
        .iter()
        .map(|tag| std::str::from_utf8(tag).unwrap())
        .collect();
    println!(
        "indexes_v6 full={full} through_merge={through_merge} saved_pages={} restored={} created={} levels={} tags={} moves={} writes={} packets={}",
        stats.saved_pages,
        stats.restored,
        stats.created,
        stats.levels,
        tags.join(","),
        ready.moves,
        ready.writes,
        ready.packets
    );
    Ok(())
}
