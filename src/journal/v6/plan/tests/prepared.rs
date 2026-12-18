// SPDX-License-Identifier: GPL-2.0-only
use super::*;

fn open_synthetic(file: &std::fs::File) -> Result<Prepared> {
    Prepared::open(file, Audit::Synthetic)
}

// D1 is beyond the 32-bit block range. The last two records are on
// opposite sides of the reader's 64-page chunk boundary.
const BASE: [u64; 2] = [200, (1 << 32) + 1000];
const LAST: u32 = 4_294_965_248;
const HIGH: [(u64, u32, u32); 2] = [(896, 1_879_047_296, 14321), (512, 1_073_741_312, 8177)];

struct HighPlan {
    image: Image,
    ready: Header,
    expected: Vec<(u32, u32)>,
}

fn high_plan(ipg: u64, limit: u32, alias: u32) -> Result<HighPlan> {
    let (mut h, mut fixed) = fixture();
    h.blocks = 68_719_443_968;
    h.bytes = h.blocks * BLOCK;
    h.slots = [183500, 281804];
    h.ipg = [2048, ipg];
    fixed.params.bpg = 32768;
    fixed.params.full = false;
    h.streams[1].cap = 65;
    for (stream, base) in [1, 5].into_iter().zip(BASE) {
        let run = fixed.runs.iter_mut().find(|r| r.stream == stream).unwrap();
        run.physical = base;
        run.len = h.streams[1].cap;
    }
    let mut expected: Vec<_> = (0..32_252).map(|i| (limit + 1 + i, 65536 + i)).collect();
    expected.extend([
        (0x7fff_ffff, limit - 1),
        (0x8000_0000, limit),
        (LAST - 2047, alias + 17),
        (LAST - 1, alias + 16),
        (LAST, alias),
    ]);
    let (image, init) = fixed.begin(h)?;
    let planning = image.start_planning(&init)?;
    let ready = prepare(
        &image,
        &planning,
        TARGET,
        expected.iter().copied().map(Ok),
        changes(),
        |_, _| Ok(()),
    )?;
    assert_eq!((ready.moves, ready.streams[1].sealed), (32_257, 65));
    // No projection or X checkpoint is available to the read-only opener.
    for block in 100..132 {
        image.file.write_all_at(&[0; 4096], block * BLOCK).unwrap();
    }
    image.file.sync_data().unwrap();
    Ok(HighPlan {
        image,
        ready,
        expected,
    })
}

#[test]
#[ignore = "requires a 256 TiB sparse file via tests/journal-v6.sh --high-recovery"]
fn high_pair_recovery() -> Result<()> {
    use std::{fs::File, os::fd::AsRawFd};
    for (ipg, limit, alias) in HIGH {
        let HighPlan {
            image,
            ready,
            expected,
        } = high_plan(ipg, limit, alias)?;
        let ro = File::open(format!("/proc/self/fd/{}", image.file.as_raw_fd())).unwrap();
        let check = |mask| -> Result<()> {
            let plan = open_synthetic(&ro)?;
            assert_eq!(plan.health.index, [mask, 3]);
            assert!(plan.pairs().eq(expected.iter().copied()));
            assert_eq!(plan.packet(ready.packets - 1)?.targets, [0]);
            Ok(())
        };
        check(3)?;
        // Both corruptions yield sorted, in-range, unique pairs. Only the
        // authenticated chain distinguishes either stream from the real map.
        let flip = |copy: usize, last: bool| {
            let (page, offset, from, to) = if last {
                (64, 68, alias, alias + 1)
            } else {
                (63, 4088, LAST - 1, LAST - 2)
            };
            let block = BASE[copy] + page;
            let data = read(&image, block);
            assert_eq!(&data[..8], b"E4GRMOV6");
            let word = &data[offset..offset + 4];
            let old = u32::from_le_bytes(word.try_into().unwrap());
            assert!(old == from || old == to);
            let new = if old == from { to } else { from };
            image
                .file
                .write_all_at(&new.to_le_bytes(), block * BLOCK + offset as u64)
                .unwrap();
            image.file.sync_data().unwrap();
            assert_eq!(&read(&image, block)[offset..offset + 4], &new.to_le_bytes());
        };
        let applying = ready.successor(Phase::Applying)?;
        for last in [false, true] {
            flip(0, last);
            check(2)?;
            for peer in [last, !last] {
                flip(1, peer);
                assert_eq!(
                    open_synthetic(&ro).err().as_deref(),
                    Some("no complete authenticated index")
                );
                assert_eq!(
                    image.publish(&applying).unwrap_err(),
                    "no complete authenticated index"
                );
                image.confirm(&ready)?;
                flip(1, peer);
            }
            flip(0, last);
            flip(1, last);
            check(1)?;
            flip(1, last);
        }
        check(3)?;
        flip(0, true);
        image.publish(&applying)?;
        image.confirm(&applying)?;
        println!("recovery_v6 ipg={ipg} pairs={} pages=65", expected.len());
    }
    Ok(())
}

#[test]
#[ignore = "requires a 256 TiB sparse file via tests/journal-v6.sh --high-eio"]
fn high_pair_eio() -> Result<()> {
    use crate::journal::v6::body::fail;
    use reader::execute::{Event, admit_synthetic};
    for (ipg, limit, alias) in HIGH {
        for copy in 0..2 {
            let HighPlan {
                mut image,
                ready,
                expected,
            } = high_plan(ipg, limit, alias)?;
            let [a, b] = [63, 64].map(|n| BASE[copy] + n);
            let peer = BASE[1 - copy] + 63;
            let spare = ready.fixed[4][0];
            let pages = [read(&image, peer), read(&image, peer + 1)];
            assert_eq!(&pages[1][64..68], &LAST.to_le_bytes());
            // Different unreadable pages on opposite sides do not make
            // one authenticated PAIRS stream, even when both peers read.
            fail(&mut image, &[a, peer + 1]);
            assert_eq!(
                admit_synthetic(&image, |_, _| Ok(())).unwrap_err(),
                "both whole copies have EIO"
            );
            image.confirm(&ready)?;
            for x in spare..spare + 2 {
                assert!(read(&image, x) == [0; 4096]);
            }

            fail(&mut image, &[a, b]);
            for event in [Event::SpareSynced, Event::SpareFirstSlot] {
                let cut = admit_synthetic(&image, |_, e| require(e != event, "cut"));
                assert_eq!(cut.unwrap_err(), "cut");
                assert!(read(&image, spare) == pages[0]);
                assert!(read(&image, spare + 1) == pages[1]);
                let selected = image.select()?;
                if event == Event::SpareSynced {
                    image.confirm(&ready)?;
                } else {
                    assert!(selected.missing.is_some());
                    assert_eq!(selected.header.replacements, [a]);
                }
            }
            let mut events = Vec::new();
            let repaired = admit_synthetic(&image, |_, e| {
                match e {
                    Event::Mapping {
                        original,
                        spare,
                        active: true,
                    } => events.push((original, spare)),
                    Event::Relocated {
                        object: 2,
                        copy: side,
                        logical: 64,
                        peer: from,
                        original,
                        failed,
                        spare,
                    } => {
                        assert_eq!((side, from, failed), (copy, peer + 1, b));
                        events.push((original, spare));
                    }
                    _ => {}
                }
                Ok(())
            })?;
            assert_eq!(events, [(a, spare), (b, spare + 1)]);
            image.confirm(&repaired)?;
            assert_eq!(repaired.replacements, [a, b]);
            assert_eq!(repaired.plan, ready.plan);

            // The second spare now fails too. Redirect the original again,
            // never a spare-to-spare chain. Then poison all retired pages.
            fail(&mut image, &[a, b, spare + 1]);
            let mut retried = false;
            let again = admit_synthetic(&image, |_, e| {
                if let Event::Relocated {
                    object,
                    copy: side,
                    logical,
                    peer: from,
                    original,
                    failed,
                    spare: new,
                } = e
                {
                    assert_eq!((object, side, logical, from), (2, copy, 64, peer + 1));
                    assert_eq!((original, failed, new), (b, spare + 1, spare + 2));
                    retried = true;
                }
                Ok(())
            })?;
            assert!(retried);
            image.confirm(&again)?;
            assert_eq!(again.replacements, [a, b, b]);
            assert!(read(&image, spare + 2) == pages[1]);
            for x in [a, b, spare + 1] {
                image.file.write_all_at(&[0; 4096], x * BLOCK).unwrap();
            }
            image.file.sync_data().unwrap();
            let plan = open_synthetic(&image.file)?;
            assert_eq!(plan.health.index, [3, 3]);
            assert!(plan.pairs().eq(expected));
            println!(
                "eio_v6 ipg={ipg} copy={copy} pairs={} spares=3",
                again.moves
            );
        }
    }
    Ok(())
}

fn ready() -> Result<(Image, Header)> {
    let (image, h) = start()?;
    let h = run(&image, &h)?;
    Ok((image, h))
}

fn check_plan(plan: &Prepared) -> Result<()> {
    let pairs: Vec<_> = plan.pairs().collect();
    assert_eq!(pairs.len(), 505);
    for (i, (a, b)) in pairs.into_iter().enumerate() {
        assert_eq!((a, b), (11 + i as u32, 2000 + i as u32));
    }
    for (packet, range) in [(67..131), (3..67), (1..3), (0..1)].into_iter().enumerate() {
        let data = plan.packet(packet as u64)?;
        assert_eq!(data.targets, range.clone().map(block).collect::<Vec<_>>());
        assert_eq!(data.redo.len(), data.targets.len());
        for (i, new) in range.clone().zip(&data.redo) {
            assert_eq!(*new, [21 + i as u8; 4096]);
        }
        let old = range.filter(|i| i % 3 != 1);
        assert_eq!(
            data.undo_targets,
            old.clone().map(block).collect::<Vec<_>>()
        );
        assert_eq!(data.undo.len(), data.undo_targets.len());
        for (i, before) in old.zip(&data.undo) {
            assert_eq!(*before, [1 + i as u8; 4096]);
        }
    }
    assert!(plan.packet(4).is_err());
    assert!(plan.packet(u64::MAX).is_err());
    Ok(())
}

#[test]
fn restart_without_x() -> Result<()> {
    use std::{
        fs::File,
        os::fd::{AsFd, AsRawFd},
        process::{Command, Stdio},
    };
    const CHILD: &str = "E4GR_V6_PREPARED_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
        let plan = open_synthetic(&File::from(fd))?;
        assert_eq!(
            plan.health,
            reader::Health {
                missing_slot: None,
                fixed: [3, 3],
                index: [3, 3],
                damaged: [[0; 2]; 2]
            }
        );
        check_plan(&plan)?;
        println!("verified 505 moves, 131 targets, 87 protected");
        return Ok(());
    }
    let (image, _) = ready()?;
    for x in 100..132 {
        if x < 102 {
            assert_eq!(&read(&image, x)[..8], b"E4GRBLD6");
        }
        image.file.write_all_at(&[0; 4096], x * BLOCK).unwrap();
    }
    image.file.sync_data().unwrap();
    // The child gets only a read-only descriptor, no prior state or paths.
    let input = File::open(format!("/proc/self/fd/{}", image.file.as_raw_fd())).unwrap();
    let name = module_path!().split_once("::").unwrap().1;
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("{name}::restart_without_x"),
            "--nocapture",
        ])
        .env(CHILD, "1")
        .stdin(Stdio::from(input))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success() && stdout.contains("verified 505 moves, 131 targets, 87 protected"),
        "{stdout} {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

#[test]
fn separate_index_and_per_block_redundancy() -> Result<()> {
    let (image, _) = ready()?;
    // Lose PAIRS0, ROWS1, MAP1, PARAMS0 and different blocks of each payload.
    for x in [200, 1105, 7, 11, 400, 1201, 900, 1401] {
        damage(&image, x);
    }
    let plan = open_synthetic(&image.file)?;
    assert_eq!(plan.health.index, [2, 1]);
    assert_eq!(plan.health.fixed, [1, 2]);
    assert_eq!(plan.health.damaged, [[1, 1], [1, 1]]);
    check_plan(&plan)?;
    assert_eq!(plan.packet(0)?.damaged, [[1, 1], [1, 1]]);
    // New reads must authenticate the data even after successful opening.
    damage(&image, 1200);
    assert!(plan.packet(0).is_err());
    assert!(open_synthetic(&image.file).is_err());
    Ok(())
}

#[test]
fn never_splice_index_pages_or_use_stale_source() -> Result<()> {
    for (a, b) in [(200, 1001), (302, 1101), (400, 1200), (900, 1400)] {
        let (image, h) = ready()?;
        damage(&image, a);
        damage(&image, b);
        assert!(open_synthetic(&image.file).is_err());
        assert!(image.publish(&h.successor(Phase::Applying)?).is_err());
        assert_eq!(image.select()?.header, h);
    }
    let (image, h) = ready()?;
    damage(&image, 2067); // free
    check_plan(&open_synthetic(&image.file)?)?;
    damage(&image, 2068); // protected
    assert!(
        matches!(open_synthetic(&image.file),Err(e) if e=="protected source differs from UNDO")
    );
    assert!(image.publish(&h.successor(Phase::Applying)?).is_err());
    assert_eq!(image.select()?.header, h);
    Ok(())
}

#[test]
fn incomplete_headers_cannot_bypass_validation() -> Result<()> {
    let (image, h) = start()?;
    assert!(open_synthetic(&image.file).is_err());
    let h = run(&image, &h)?;
    let slot = (h.seq % 2) as usize;
    image.store(slot, &[0; 4096])?;
    let pending = open_synthetic(&image.file)?;
    assert_eq!(pending.health.missing_slot, Some(slot));
    assert!(pending.packet(0).is_err());
    damage(&image, 400);
    damage(&image, 1200);
    assert!(image.repair(&h).is_err());
    assert_eq!(image.load(slot)?, [0; 4096]);
    damage(&image, 400);
    image.repair(&h)?;
    let valid = open_synthetic(&image.file)?;
    check_plan(&valid)?;
    image.publish(&h.successor(Phase::Applying)?)?;
    assert!(valid.packet(0).is_err());
    assert!(open_synthetic(&image.file).is_err());
    Ok(())
}

#[test]
fn first_prepared_still_needs_two_copies() -> Result<()> {
    for x in [200, 1101, 400, 1400] {
        let (image, h) = start()?;
        let result = prepare(&image, &h, TARGET, pairs(), changes(), |step, _| {
            if step == Step::Audit {
                damage(&image, x);
            }
            Ok(())
        });
        assert_eq!(result.unwrap_err(), "incomplete plan redundancy");
        assert_eq!(image.select()?.header.phase, Phase::Planning);
    }
    Ok(())
}

// Recompute the chains after changing both copies. A checksum failure alone
// must not make a semantic rejection test pass.
fn forge(image: &Image, h: &Header, block: u64, offset: usize, value: u32) -> Result<()> {
    let mut page = read(image, block);
    let bytes = value.to_le_bytes();
    assert_ne!(page[offset..offset + 4], bytes);
    page[offset..offset + 4].copy_from_slice(&bytes);
    for x in [block, block + 800] {
        image.file.write_all_at(&page, x * BLOCK).unwrap();
    }
    let mut prefix = Prefix {
        lengths: [2, 6, 131, 87],
        moves: 505,
        packets: 4,
        built: 5,
        roots: [ZERO; 2],
    };
    for (i, start) in [200, 300].into_iter().enumerate() {
        for j in 0..prefix.lengths[i] {
            prefix.roots[i] = codec::link(h, i, j, prefix.roots[i], &read(image, start + j))?;
        }
    }
    let mut altered = h.clone();
    altered.plan = prefix.root(h, h.target)?;
    assert_ne!(altered.plan, h.plan);
    let slot = (h.seq % 2) as usize;
    image.store(slot, &altered.encode()?)?;
    image.store(slot + 2, &altered.encode()?)?;
    assert_eq!(image.select()?.header, altered);
    Ok(())
}

#[test]
fn rehashed_invalid_records_are_rejected_before_payload_use() -> Result<()> {
    let page = "invalid index page header or padding";
    let target = "invalid target, ordering or REDO ordinal";
    for (block, offset, value, expected) in [
        (200, 8, 0, page),
        (201, 28, 504, page),
        (201, 72, 1, page),
        (200, 64, 10, "invalid inode move"),
        (201, 68, 2000, "duplicate inode destination"),
        (300, 24, 3, page),
        (301, 28, 42, page),
        (302, 40, 65, page),
        (305, 4088, 1, page),
        (300, 64, 400, target),
        (300, 64, 2068, target),
        (300, 72, 4, target),
        (305, 64, 4000, target),
        (305, 64, 32000, target),
        (305, 88, 1, "invalid target class or primary position"),
        (300, 92, 2, "unknown ROWS flags"),
        (300, 128, 1, "invalid free target"),
        (300, 64 + 96 + 16, 1, "invalid UNDO rank"),
        (304, 64 + 96, 2067, "duplicate target across packets"),
    ] {
        let (image, h) = ready()?;
        forge(&image, &h, block, offset, value)?;
        // A corrupted payload must not hide the earlier structural error.
        damage(&image, 400);
        damage(&image, 1200);
        let err = open_synthetic(&image.file)
            .err()
            .expect("forged index accepted");
        assert_eq!(err, expected, "block {block} byte {offset}");
    }
    Ok(())
}

#[test]
fn exact_packet_boundaries_and_sparse_undo() -> Result<()> {
    for (batch, count, primary) in [
        (1, 1, true),
        (1, 2, false),
        (42, 42, false),
        (42, 43, true),
        (43, 44, false),
        (64, 64, true),
        (64, 65, false),
        (64, 66, true),
    ] {
        let (mut h, fixed) = fixture();
        h.batch = batch;
        let (image, init) = fixed.begin(h)?;
        let planning = image.start_planning(&init)?;
        let first = u64::from(!primary);
        let changes = (first..first + count).map(|i| {
            let mut entry = change(i);
            entry.protected = i == 0;
            Ok(entry)
        });
        let h = prepare(
            &image,
            &planning,
            TARGET,
            std::iter::empty(),
            changes,
            |_, _| Ok(()),
        )?;
        let plan = open_synthetic(&image.file)?;
        assert_eq!(plan.pairs().count(), 0);
        let mut addresses = Vec::new();
        for i in 0..h.packets {
            let packet = plan.packet(i)?;
            let final_packet = i == h.packets - 1;
            assert_eq!(packet.undo.len(), usize::from(primary && final_packet));
            if final_packet {
                assert_eq!(packet.targets.len(), 1);
            }
            addresses.extend(packet.targets);
        }
        let mut expected: Vec<_> = (1..first + count).map(block).collect();
        if primary {
            expected.push(0);
        }
        assert_eq!(addresses, expected);
    }
    Ok(())
}

#[test]
fn reopen_with_relocated_pages_and_new_binding() -> Result<()> {
    let (image, mut h) = ready()?;
    let stale = open_synthetic(&image.file)?;
    for block in [201, 1101, 1208, 904] {
        let mut next = h.successor(Phase::Prepared)?;
        let spare = h.fixed[4][0] + h.replacements.len() as u64;
        next.replacements.push(block);
        assert!(image.publish(&next).is_err());
        image
            .file
            .write_all_at(&read(&image, block), spare * BLOCK)
            .unwrap();
        image.file.sync_data().unwrap();
        image.publish(&next)?;
        damage(&image, block);
        h = next;
    }
    let mut rebind = h.successor(Phase::Prepared)?;
    rebind.binding_seq = rebind.seq;
    rebind.binding_kind = 1;
    rebind.binding = [77; 32];
    rebind.parent = rebind.previous;
    rebind.command = [78; 16];
    image.publish(&rebind)?;
    assert!(stale.packet(0).is_err());
    let opened = open_synthetic(&image.file)?;
    assert_eq!(opened.health.index, [3, 3]);
    assert_eq!(opened.health.damaged, [[0; 2]; 2]);
    check_plan(&opened)
}
