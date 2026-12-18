// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[cfg(e4gr_v6)]
#[test]
#[ignore = "requires tests/journal-v6.sh --recovery-memory"]
fn recovery_memory_admission() -> Result<()> {
    use crate::journal::v6::device;
    let file = File::open("/tmp/source.img").unwrap();
    let geo = image::Header::read(&file, file.metadata().unwrap().len())?;
    for dry_run in [true, false] {
        let (mut h, params) = template(&file, 64, 1, false)?;
        h.batch = 4096;
        h.verify = params.verify;
        h.seed = params.seed;
        let result = device::admit(&file, &geo, h, params, dry_run);
        if std::env::var_os("E4GR_EXPECT_SHORT").is_some() {
            let e = result.err().expect("admission should fail");
            assert!(
                e.contains("insufficient recovery memory before INIT")
                    && e.contains("shortfall_bytes=1,"),
                "{e}"
            );
        } else {
            assert!(result?.is_some());
        }
    }
    Ok(())
}

#[cfg(e4gr_v6)]
#[test]
#[ignore = "requires tests/journal-v6.sh --geometry in tmpfs"]
fn archive_geometry() -> Result<()> {
    use crate::journal::v6::{boundary::Receipt, device, slots::Access};
    const GROUPS: u32 = 2_097_151;
    const FIRST: u32 = 15_368;
    const BPG: u64 = 32_768;
    let target = std::env::var("E4GR_TARGET").unwrap().parse().unwrap();
    assert!(matches!(target, 896 | 512));
    let ro = File::open("/proc/self/fd/0").unwrap();
    Access::Anonymous.check(&ro)?;
    let geo = image::Header::read(&ro, ro.metadata().unwrap().len())?;
    assert_eq!(geo.flags, [0x2c, 0x2d2, 0x46b]); // clean, no RECOVER
    assert_eq!((geo.groups, geo.first_meta, geo.flex), (GROUPS, FIRST, 16));
    assert_eq!((geo.bpg, geo.ipg), (BPG as u32, 2048));
    assert_eq!(geo.blocks, u64::from(GROUPS) * BPG);
    assert_eq!(geo.free_inodes, GROUPS * 2048 - 11);
    let (mut h, mut params) = template(&ro, target, 1, false)?;
    h.batch = 4096;
    h.verify = Verify::default();
    params.verify = h.verify;
    params.pauses = 1;
    h.seed = params.seed;
    let (init, fixed, outline) =
        crate::memory::with_target(Some(crate::Memory::gib("32")?), || {
            device::admit(&ro, &geo, h, params, true)
        })?
        .unwrap();
    Image::check_init(&init, &ro, &Access::Anonymous)?;
    let receipt = Receipt::new(&init, &fixed)?;
    assert!(outline.pairs.is_empty());

    // Every descriptor changes its free inode count. Derive all copies from
    // sparse_super powers and physical group numbers, independently of libext2fs.
    let mut supers = BTreeSet::from([0, 1]);
    for base in [3, 5, 7] {
        let mut g = base;
        while g < GROUPS {
            supers.insert(g);
            g *= base;
        }
    }
    assert_eq!(supers.len(), 31);
    let mut required = BTreeSet::new();
    for &g in &supers {
        let start = u64::from(g) * BPG;
        required.insert(start);
        if g < FIRST * 64 {
            required.extend(start + 1..=start + u64::from(FIRST));
        }
    }
    assert_eq!(required.len(), 31 + 29 * 15_368);
    for g in FIRST * 64..GROUPS {
        if matches!(g % 64, 0 | 1 | 63) {
            required.insert(u64::from(g) * BPG + u64::from(supers.contains(&g)));
        }
    }
    let count = required.len();
    assert_eq!(count, 31 + 29 * 15_368 + 52_199);
    for &(block, protected, _) in &outline.rows {
        assert!(block < geo.blocks);
        if required.remove(&block) {
            assert!(protected, "missing UNDO for block {block}");
        }
    }
    assert!(
        required.is_empty(),
        "missing write at {:?}",
        required.first()
    );
    println!(
        "archive_v6 target={target} protected_super_gdt={count} receipt_pages={}",
        receipt.0.len()
    );
    Ok(())
}

#[test]
#[ignore = "run with an address space limit via tests/journal-v6.sh"]
fn one_gib() -> Result<()> {
    exercise(1, 896, 20_000, false)
}

#[test]
#[ignore = "run with an address space limit via tests/journal-v6.sh"]
fn redo_exceeds_address_space() -> Result<()> {
    exercise(4, 32768, 330_000, false)
}

#[test]
#[ignore = "run with an address space limit via tests/journal-v6.sh"]
fn indexed_redo_exceeds_address_space() -> Result<()> {
    exercise(4, 32768, 330_000, true)
}

fn exercise(gib: u32, ipg: u32, mut next: u64, indexed: bool) -> Result<()> {
    let size = u64::from(gib) << 30;
    let file = Image::blank(size)?;
    tool(
        &file,
        "mkfs.ext4",
        &[
            "-q",
            "-b",
            "4096",
            "-I",
            "256",
            "-g",
            "32768",
            "-N",
            &(4096 * gib).to_string(),
            "-O",
            "meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed",
        ],
    );
    tool(&file, "debugfs", &["-w", "-R", "write /tmp/payload /data"]);
    assert_eq!(
        tool(&file, "debugfs", &["-R", "cat /data"]),
        "v6 ext4 payload\n"
    );
    let (mut h, mut params) = template(&file, ipg, 3, false)?;
    if gib > 1 {
        h.batch = 256;
    }
    let outline = feed::Outline::read(&file, &h, &params)?;
    outline.size(&mut h);
    if indexed {
        params.sort_mib = 1;
        params.scratch = 2048;
        params.saved = 4096;
        h.streams[0].cap = 2 + params.scratch + params.saved;
    }
    assert_eq!(h.ipg, [512, u64::from(ipg)]);
    assert_eq!(h.blocks * BLOCK, size);
    assert!(snapshot(&file, h.blocks, Vec::new()).is_err());
    // Propose one contiguous region in a free gap of this fixture.
    // Check source allocation and all planned destinations before INIT.
    let mut grid = image::Grid::Fifths.positions(h.blocks);
    h.slots = [grid.next().unwrap(), grid.next().unwrap()];
    let fixed = layout(&mut h, params, |n| {
        let first = next;
        next += n;
        Ok(first)
    })?;
    let mut init = fixed.bind(h)?;
    init.source = outline.source(&file, &init, &fixed)?;
    let init = fixed.bind(init)?;
    let image = Image::initialize(&init, file, Audit::Ext4)?;
    image.install(&init, &fixed)?;
    let planning = image.start_planning(&init)?;
    SNAPSHOT_NS.set(0);
    let ready = if indexed {
        use indexes::{Stop, prepare_indexes};
        drop(outline);
        let attempt = |h: &Header, stop| {
            prepare_indexes(&image, h, stop, |header, p| {
                project_with_memory(&image.file, header, p, p.sort_mib as usize)
            })
        };
        reader::stream::WALKS.take();
        assert_eq!(
            attempt(&planning, Stop::Build(Step::Sealed)).unwrap_err(),
            "index cut"
        );
        let cut = image.select()?.header;
        assert_eq!(cut.phase, Phase::Planning);
        assert_eq!(cut.writes, cut.batch);
        assert_eq!(reader::stream::WALKS.take().0, 0);
        let (ready, stats) = attempt(&cut, Stop::Never)?;
        assert!(stats.restored > 0 && stats.created == 0);
        assert_eq!(reader::stream::WALKS.take().0, 1);
        ready
    } else {
        outline.prepare(&image, &planning, |_, _| Ok(()))?
    };
    assert_eq!(ready.phase, Phase::Prepared);
    assert!(ready.writes > ready.undo && ready.packets > 1);
    if gib > 1 {
        assert!(ready.writes * BLOCK > 192 << 20);
    }
    let readonly = File::open(format!("/proc/self/fd/{}", image.file.as_raw_fd())).unwrap();
    let plan = reader::Prepared::open(&readonly, Audit::Ext4)?;
    assert_eq!(plan.health.damaged, [[0; 2]; 2]);
    assert_eq!(plan.packet(ready.packets - 1)?.targets, [0]);
    assert_eq!(SNAPSHOT_NS.get(), 0);
    assert!(
        matches!(reader::Prepared::open(&readonly,Audit::Snapshot),Err(e) if e == "ext4 lab budget")
    );
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let peak = status.lines().find(|s| s.starts_with("VmHWM:")).unwrap();
    println!(
        "stream_ext4 bytes={size} indexed={indexed} writes={} undo={} packets={} {peak}",
        ready.writes, ready.undo, ready.packets
    );
    assert!(tool(&readonly, "e2fsck", &["-fn"]).contains("Pass 5:"));
    if indexed {
        use reader::execute::{Action, Event};
        drop(plan);
        let cut = image.execute(&ready, Action::Resume, |s, e| {
            if s.applied == 128 && e == Event::Synced {
                return Err("cut apply".into());
            }
            Ok(())
        });
        assert_eq!(cut.unwrap_err(), "cut apply");
        let (session, selected) = Image::from_snapshot(&image.file, Audit::Ext4)?;
        assert_eq!(
            (selected.header.phase, selected.header.applied),
            (Phase::Applying, 128)
        );
        let cut = session.execute(&selected.header, Action::Resume, |s, e| {
            if s.phase == Phase::EraseBody && s.erased == CHUNK && e == Event::Published {
                return Err("cut erase".into());
            }
            Ok(())
        });
        assert_eq!(cut.unwrap_err(), "cut erase");
        drop(session);
        let (session, selected) = Image::from_snapshot(&image.file, Audit::Ext4)?;
        assert_eq!(selected.header.erased, CHUNK);
        let mut cursors = vec![CHUNK];
        let result = session.execute(&selected.header, Action::Resume, |s, e| {
            if s.phase == Phase::EraseBody && e == Event::Published {
                cursors.push(s.erased);
            }
            Ok(())
        })?;
        assert_eq!(cursors, [CHUNK, 2 * CHUNK, ready.authorized()]);
        assert_eq!((result.phase, result.outcome), (Phase::Release, 1));
        assert_eq!(image::Header::read(&readonly, size)?.ipg, ipg);
        assert_eq!(
            tool(&readonly, "debugfs", &["-R", "cat /data"]),
            "v6 ext4 payload\n"
        );
        assert!(tool(&readonly, "e2fsck", &["-fn"]).contains("Pass 5:"));
        assert!(Image::from_snapshot(&image.file, Audit::Ext4).is_err());
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let peak = status.lines().find(|s| s.starts_with("VmHWM:")).unwrap();
        println!("execute_ext4 bytes={size} cursors={cursors:?} {peak}");
    }
    Ok(())
}
