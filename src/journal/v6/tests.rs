// SPDX-License-Identifier: GPL-2.0-only
use super::{Phase::*, slots::Image, *};

pub(super) fn init() -> Header {
    Header {
        seq: 1,
        phase: Init,
        outcome: 0,
        operation: [b'o'; 16],
        command: [b'o'; 16],
        binding_seq: 1,
        binding_kind: 0,
        parent: ZERO,
        verify: crate::inventory::manifest::Verify::new(2, 10000).unwrap(),
        seed: std::array::from_fn(|i| i as u8),
        uuid: [b'u'; 16],
        offset: 1048576,
        bytes: 32768 * BLOCK + 512,
        blocks: 32000,
        slots: [6553, 26214],
        ipg: [1024, 896],
        batch: 64,
        fixed: [[2, 3], [7, 3], [11, 1], [13, 1], [16, 4]],
        binding: [1; 32],
        map: [2; 32],
        params: [3; 32],
        source: [4; 32],
        target: ZERO,
        plan: ZERO,
        previous: ZERO,
        checkpoint: ZERO,
        streams: [32, 2, 6, 200, 100].map(|cap| Stream {
            cap,
            ..Stream::default()
        }),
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
        started: 1700000000123456789,
        published: 1700000000123456789,
        creator: [0, 32, 1],
        writer: [0, 32, 1],
        creator_hash: [5; 32],
        writer_hash: [5; 32],
        replacements: vec![],
    }
}

fn history() -> Vec<Header> {
    let mut steps = vec![init()];
    let mut add = |phase, edit: fn(&mut Header)| {
        let mut h = steps.last().unwrap().successor(phase).unwrap();
        edit(&mut h);
        steps.push(h);
    };
    add(Planning, |h| {
        h.epoch = 1;
        h.streams[0].high = 32
    });
    add(Planning, |h| {
        for s in &mut h.streams[1..] {
            s.high = s.cap
        }
    });
    add(Planning, |h| {
        h.checkpoint = [7; 32];
        h.moves = 505;
        h.streams[1].sealed = 2;
        h.built = 1
    });
    for _ in 0..3 {
        add(Planning, |h| {
            let (w, u, rows) = [(64, 40, 2), (66, 41, 3), (67, 42, 4)][h.packets as usize];
            h.packets += 1;
            h.built += 1;
            h.checkpoint = [7 + h.packets as u8; 32];
            h.streams[2].sealed = rows;
            h.writes = w;
            h.undo = u;
            h.streams[3].sealed = w;
            h.streams[4].sealed = u;
        });
    }
    add(Prepared, |h| {
        h.target = [11; 32];
        h.plan = [12; 32]
    });
    add(Applying, |_| {});
    add(Applying, |h| h.applied += 1);
    add(Rollback, |h| h.frontier = 2);
    add(Rollback, |h| h.replacements.push(1025));
    add(Rollback, |h| h.restored += 1);
    add(Rollback, |h| h.restored += 1);
    add(RolledBack, |_| {});
    add(EraseBody, |_| {});
    add(EraseBody, |h| h.erased = 648);
    add(EraseFixed, |_| {});
    add(Release, |_| {});
    steps
}

#[test]
fn reference_pages_and_image() -> Result<()> {
    use std::os::unix::fs::FileExt;
    let output = std::process::Command::new("python3")
        .args([
            "-I",
            "-B",
            "-c",
            include_str!("../../../tests/journal-v6-reference.py"),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let steps = history();
    assert_eq!(output.stdout.len(), steps.len() * 4096);
    let image = Image::new(&steps[0])?;
    for (h, raw) in steps.iter().zip(output.stdout.chunks_exact(4096)) {
        let p: &Page = raw.try_into().unwrap();
        assert_eq!(Header::decode(p)?, *h);
        assert_eq!(&h.encode()?, p);
        if h.seq > 1 {
            image.publish_slots(h)?;
        }
        let i = (h.seq % 2) as usize;
        assert_eq!(image.load(i)?, *p);
        assert_eq!(image.load(i + 2)?, *p);
    }
    // Check actual offsets without using the prototype's slot arithmetic.
    // The odd slots hold seq 19, the even slots still hold seq 18.
    let mut buf = [0; 4096];
    for block in 0..32768 {
        image.file.read_exact_at(&mut buf, block * 4096).unwrap();
        match block {
            6553 | 26214 => assert_eq!(buf, output.stdout[17 * 4096..18 * 4096]),
            6554 | 26215 => assert_eq!(buf, output.stdout[18 * 4096..19 * 4096]),
            _ => assert_eq!(buf, [0; 4096], "unexpected write at block {block}"),
        }
    }
    let mut tail = [1; 512];
    image.file.read_exact_at(&mut tail, 32768 * 4096).unwrap();
    assert_eq!(tail, [0; 512]);
    assert_eq!(image.file.metadata().unwrap().len(), 32768 * 4096 + 512);
    Ok(())
}

#[test]
fn interruption_plus_one_damaged_slot() -> Result<()> {
    let steps = history();
    let image = Image::new(&steps[0])?;
    let mut cases = 0;
    for w in steps.windows(3) {
        let [old, current, next] = w else {
            unreachable!()
        };
        let i = (next.seq % 2) as usize;
        let new = next.encode()?;
        let mut torn = old.encode()?;
        torn[..706].copy_from_slice(&new[..706]);
        assert_ne!(torn[END..], codec::digest(&torn)?);
        // Before A, inside A, after A, inside B, after B.
        for progress in 0..5 {
            let mut base = [current.encode()?; 4];
            base[i] = match progress {
                0 => old.encode()?,
                1 => torn,
                _ => new,
            };
            base[i + 2] = match progress {
                0..=2 => old.encode()?,
                3 => torn,
                _ => new,
            };
            for bad in 0..=4 {
                let mut pages = base;
                if bad < 4 {
                    pages[bad][END] ^= 1;
                }
                for (slot, p) in pages.iter().enumerate() {
                    image.store(slot, p)?;
                }
                let selected = image.select()?;
                let expected = if progress == 4 || (progress >= 2 && bad != i) {
                    next
                } else {
                    current
                };
                assert_eq!(&selected.header, expected);
                let intact = expected.encode()?;
                assert_eq!(
                    selected.missing.is_some(),
                    pages.iter().filter(|p| **p == intact).count() == 1
                );
                if selected.missing.is_some() {
                    assert!(
                        image
                            .publish_slots(&expected.successor(Cancelled)?)
                            .is_err()
                    );
                    image.repair_slots(expected)?;
                }
                assert!(image.select()?.missing.is_none());
                assert_eq!(&image.select()?.header, expected);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 425);
    Ok(())
}

#[test]
fn conflicts_and_stale_decisions() -> Result<()> {
    let steps = history();
    let image = Image::new(&steps[0])?;
    for h in &steps[1..=9] {
        image.publish_slots(h)?;
    }
    let mut h = steps[9].clone();
    for _ in 0..2 {
        h = h.successor(Applying)?;
        h.applied += 1;
        image.publish_slots(&h)?;
    }
    h = h.successor(Verified)?;
    image.publish_slots(&h)?;
    let mut rollback = h.successor(Rollback)?;
    rollback.frontier = h.packets;
    rollback.follows(&h)?;
    let commit = h.successor(Committed)?;
    let i = (commit.seq % 2) as usize;
    image.store(i, &commit.encode()?)?;
    assert!(image.publish_slots(&rollback).is_err());
    assert!(image.repair_slots(&h).is_err());
    image.store(i + 2, &rollback.encode()?)?;
    assert!(image.select().is_err());
    assert!(image.repair_slots(&commit).is_err());
    image.store(i + 2, &[0; 4096])?;
    image.repair_slots(&commit)?;
    assert!(image.publish_slots(&rollback).is_err());
    image.publish_slots(&commit.successor(EraseBody)?)?;
    Ok(())
}

#[test]
fn restart_cancel_and_rebind() -> Result<()> {
    let steps = history();
    let image = Image::new(&steps[0])?;
    let cancelled = steps[0].successor(Cancelled)?;
    image.publish_slots(&cancelled)?;
    image.publish_slots(&cancelled.successor(EraseFixed)?)?;
    let image = Image::new(&steps[0])?;
    for h in &steps[1..=5] {
        image.publish_slots(h)?;
    }
    let mut restart = steps[2].clone();
    restart.seq = 7;
    restart.previous = codec::digest(&steps[5].encode()?)?;
    restart.epoch += 1;
    let mut shrunk = restart.clone();
    shrunk.streams[4].high = 0;
    assert!(image.publish_slots(&shrunk).is_err());
    image.publish_slots(&restart)?;
    let mut rebind = restart.successor(Planning)?;
    rebind.command = [22; 16];
    rebind.binding = [23; 32];
    rebind.binding_kind = 1;
    rebind.binding_seq = rebind.seq;
    rebind.parent = rebind.previous;
    image.publish_slots(&rebind)?;
    assert!(image.publish_slots(&restart.successor(Cancelled)?).is_err());
    let cancelled = rebind.successor(Cancelled)?;
    image.publish_slots(&cancelled)?;
    assert!(
        image
            .publish_slots(&cancelled.successor(EraseFixed)?)
            .is_err()
    );
    let body = cancelled.successor(EraseBody)?;
    image.publish_slots(&body)?;
    let mut skip = body.successor(EraseBody)?;
    skip.erased = 32;
    assert!(image.publish_slots(&skip).is_err());
    skip.erased = 648;
    image.publish_slots(&skip)?;
    image.publish_slots(&skip.successor(EraseFixed)?)?;
    Ok(())
}

#[test]
fn reject_checksum_and_rehashed_invalid_fields() -> Result<()> {
    let steps = history();
    let page = steps[11].encode()?;
    for i in 0..page.len() {
        let mut p = page;
        p[i] ^= 1;
        assert!(Header::decode(&p).is_err(), "byte {i}");
    }
    for (offset, value) in [
        (0, 1),
        (10, 1),
        (12, 1),
        (24, 99),
        (28, 4),
        (104, 0),
        (120, 1),
        (136, 0),
        (160, 2),
        (208, u64::MAX),
        (488, 0),
        (520, 3),
        (600, 70),
        (632, 4),
        (640, 3),
        (648, 1),
        (656, 1),
        (664, 1),
        (680, 257),
        (688, 3),
        (824, 16),
        (832, 1),
        (2872, 0),
        (2880, 3),
        (2888, 1),
        (2920, 256),
        (2928, 0),
        (2952, 1),
        (4063, 1),
    ] {
        let mut p = page;
        let len = match offset {
            10 => 2,
            12 | 24 | 28 => 4,
            4063 => 1,
            _ => 8,
        };
        p[offset..offset + len].copy_from_slice(&value.to_le_bytes()[..len]);
        assert_ne!(p, page);
        let hash = codec::digest(&p)?;
        p[END..].copy_from_slice(&hash);
        assert!(Header::decode(&p).is_err(), "rehashed mutation {offset}");
    }
    Ok(())
}

#[test]
fn cleanup_uses_both_grants_after_restart() -> Result<()> {
    let mut start = init();
    start.bytes = BLOCK * 262144;
    start.slots = [52428, 209715];
    start.streams[3].cap = 70000;
    let image = Image::new(&start)?;
    let mut planning = start.successor(Planning)?;
    planning.epoch = 1;
    planning.streams[0].high = 32;
    image.publish_slots(&planning)?;
    let mut grant = planning.successor(Planning)?;
    grant.streams[3].high = 65536;
    image.publish_slots(&grant)?;
    let mut restart = grant.successor(Planning)?;
    restart.epoch = 2;
    image.publish_slots(&restart)?;
    let cancel = restart.successor(Cancelled)?;
    image.publish_slots(&cancel)?;
    let mut body = cancel.successor(EraseBody)?;
    image.publish_slots(&body)?;
    // No data sealed, both 65536-page prefixes and X still count.
    for erased in [65536, 131072, 131104] {
        assert!(image.publish_slots(&body.successor(EraseFixed)?).is_err());
        let mut skip = body.successor(EraseBody)?;
        skip.erased = 131104;
        if erased < 131104 {
            assert!(image.publish_slots(&skip).is_err());
        }
        body = body.successor(EraseBody)?;
        body.erased = erased;
        image.publish_slots(&body)?;
    }
    image.publish_slots(&body.successor(EraseFixed)?)?;
    Ok(())
}

#[test]
fn invalid_history_never_falls_back() -> Result<()> {
    let steps = history();
    let image = Image::new(&steps[0])?;
    for h in &steps[1..=8] {
        image.publish_slots(h)?;
    }
    for edit in [0, 1, 2, 3] {
        let mut bad = steps[9].clone();
        match edit {
            0 => bad.previous = [90; 32],
            1 => bad.params = [92; 32],
            2 => bad.applied = 2,
            _ => bad.seq += 2,
        }
        image.store(0, &bad.encode()?)?;
        assert!(image.select().is_err());
        assert!(image.publish_slots(&steps[9]).is_err());
        assert_eq!(image.load(0)?, bad.encode()?);
    }
    image.store(0, &steps[8].encode()?)?;
    assert!(image.select().is_err());
    let mut foreign = steps[9].encode()?;
    foreign[7] = b'5';
    image.store(0, &foreign)?;
    assert!(image.select().is_err());
    for i in 0..4 {
        image.store(i, &[0; 4096])?;
    }
    assert!(image.select().is_err());
    Ok(())
}

#[test]
fn grid_boundaries_and_numeric_limits() -> Result<()> {
    use crate::image::{GRID_STEP, Grid};
    for volume in [
        4,
        5,
        7,
        80,
        GRID_STEP,
        GRID_STEP * 2 + 3,
        GRID_STEP * 3 + 31,
    ] {
        let grid: Vec<_> = Grid::Fifths.positions(volume).collect();
        for start in [0, volume - 1].into_iter().chain(
            grid.iter()
                .flat_map(|&x| [x - 1, x, x + 1, (x + 2).min(volume - 1)]),
        ) {
            for len in [1, 2, 5, GRID_STEP, volume] {
                let end = volume.min(start + len);
                assert_eq!(
                    state::grid_hits(volume, start, end),
                    grid.iter().any(|&x| x < end && x + 2 > start)
                );
            }
        }
    }
    let mut h = init();
    h.offset = u64::MAX - 4095;
    assert!(h.encode().is_err());
    let mut h = history()[8].clone();
    h.seq = u64::MAX;
    assert!(h.successor(Applying).is_err());
    h.streams[2].cap = u64::MAX;
    assert!(h.encode().is_err());
    Ok(())
}

#[test]
fn first_grant_and_copy_require_complete_pair() -> Result<()> {
    let steps = history();
    let image = Image::new(&steps[0])?;
    let mut early = steps[1].clone();
    early.checkpoint = [9; 32];
    assert!(image.publish_slots(&early).is_err());
    image.store(0, &steps[1].encode()?)?;
    assert!(image.publish_slots(&steps[2]).is_err());
    image.repair_slots(&steps[1])?;
    image.publish_slots(&steps[2])?;
    let mut copy = steps[2].successor(Planning)?;
    copy.binding_seq = copy.seq;
    copy.parent = copy.previous;
    copy.command = [42; 16];
    copy.binding = [43; 32];
    copy.offset += BLOCK;
    copy.binding_kind = 1;
    assert!(image.publish_slots(&copy).is_err());
    copy.binding_kind = 2;
    image.publish_slots(&copy)?;
    let mut point = copy.successor(Planning)?;
    point.checkpoint = [44; 32];
    image.publish_slots(&point)?;
    let mut mixed = point.successor(Planning)?;
    mixed.command = [45; 16];
    mixed.parent = mixed.previous;
    mixed.binding_seq = mixed.seq;
    mixed.replacements.push(100);
    assert!(image.publish_slots(&mixed).is_err());
    Ok(())
}
