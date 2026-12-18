// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::{image::GRID_STEP, inventory::manifest::Verify, journal::v6::tests::init};

pub(in crate::journal::v6) fn fixture() -> (Header, Fixed) {
    let mut h = init();
    h.fixed = [[2, 2], [7, 2], [11, 2], [13, 2], [16, 4]];
    let mut runs = Vec::new();
    let mut add = |stream, logical, physical, len| {
        runs.push(Run {
            stream,
            logical,
            physical,
            len,
        })
    };
    add(0, 0, 100, 32);
    add(1, 0, 200, 2);
    add(2, 0, 300, 6);
    for i in 0..124 {
        add(3, i, 400 + 2 * i, 1);
    }
    add(3, 124, 800, 76);
    add(4, 0, 900, 100);
    add(5, 0, 1000, 2);
    add(6, 0, 1100, 6);
    add(7, 0, 1200, 200);
    add(8, 0, 1400, 100);
    let params = Params {
        bpg: 8192,
        strategy: 1,
        full: true,
        stable: false,
        pauses: 3,
        verify: Verify::new(2, 10000).unwrap(),
        seed: std::array::from_fn(|i| i as u8),
        sort_mib: 64,
        run_limit: 128,
        scratch: 10,
        saved: 20,
        excluded: (4000..4322).step_by(2).map(|x| x..x + 1).collect(),
    };
    (h, Fixed { runs, params })
}

fn read(image: &Image, block: u64) -> Page {
    let mut page = [0u8; 4096];
    image.file.read_exact_at(&mut page, block * BLOCK).unwrap();
    page
}

fn damage(image: &Image, block: u64) {
    let mut page = read(image, block);
    page[67] ^= 1;
    image.file.write_all_at(&page, block * BLOCK).unwrap();
}

#[test]
fn map_and_passport_match_independent_vectors() -> Result<()> {
    let output = std::process::Command::new("python3")
        .args([
            "-I",
            "-B",
            "-c",
            include_str!("../../../../tests/journal-v6-fixed.py"),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let raw = output.stdout;
    assert_eq!(raw.len(), 4 * 4096 + 64);
    let (h, fixed) = fixture();
    let h = fixed.bind(h)?;
    assert_eq!(h.map, raw[16384..16416]);
    assert_eq!(h.params, raw[16416..]);
    let image = Image::new(&h)?;
    image.install(&h, &fixed)?;
    for (i, start) in [2, 7, 11, 13].into_iter().enumerate() {
        for j in 0..2 {
            let offset = (2 * (i / 2) + j) * 4096;
            assert_eq!(read(&image, start + j as u64), raw[offset..offset + 4096]);
        }
    }
    let planning = image.start_planning(&h)?;
    let (_, selected, loaded) = image.recover_fixed()?;
    assert_eq!(selected.header, planning);
    let loaded = loaded.unwrap();
    assert_eq!(loaded.copies, [3, 3]);
    assert_eq!(loaded.fixed, fixed);
    Ok(())
}

#[test]
fn incomplete_init_and_independent_whole_copies() -> Result<()> {
    let (h, fixed) = fixture();
    let h = fixed.bind(h)?;
    let image = Image::new(&h)?;
    assert!(image.recover_fixed()?.2.is_none());
    assert!(image.start_planning(&h).is_err());
    let mut other = fixed.clone();
    other.params.pauses = 1;
    assert!(image.install(&h, &other).is_err());
    assert_eq!(read(&image, 2), [0; 4096]);
    image.install(&h, &fixed)?;
    damage(&image, 7);
    assert!(image.start_planning(&h).is_err());
    assert_eq!(image.select()?.header, h);
    image.install(&h, &fixed)?;
    image.start_planning(&h)?;
    assert!(image.install(&h, &fixed).is_err());
    damage(&image, 2);
    damage(&image, 14);
    let loaded = image.recover_fixed()?.2.unwrap();
    assert_eq!(loaded.copies, [2, 1]);
    assert_eq!(loaded.fixed, fixed);
    // Both copies have all pages between them. Neither chain is complete.
    damage(&image, 8);
    assert!(image.recover_fixed().is_err());
    Ok(())
}

#[test]
fn layout_errors_and_unknown_parameters_fail_even_with_fresh_hashes() -> Result<()> {
    let (h, fixed) = fixture();
    let h = fixed.bind(h)?;
    for i in 0..15 {
        let mut bad = fixed.clone();
        let last = bad.runs.last_mut().unwrap();
        match i {
            0 => last.physical = 1300, // other stream
            1 => last.physical = 200,  // opposite copy
            2 => last.physical = 6500, // control grid
            3 => last.physical = 11,   // passport
            4 => last.physical = 16,   // spares
            5 => last.physical = 3950, // exclusions
            6 => last.physical = u64::MAX,
            7 => last.logical = 1,
            8 => last.len = 99,
            9 => last.stream = 9,
            10 => bad.params.excluded[1] = 4001..4002,
            11 => bad.params.excluded[0] = 2..3,
            12 => bad.params.stable = true,
            13 => bad.params.saved = u64::MAX,
            _ => bad.params.verify.argument = 1_000_001,
        }
        assert!(bad.bind(h.clone()).is_err(), "mutation {i}");
    }
    // Bypass the encoder, recompute roots and publish structurally valid
    // headers. A matching digest alone must not authorize PLANNING.
    for (kind, offset) in [
        (0, 16),
        (0, 32),
        (0, 64 + 8),
        (0, 64 + 16),
        (0, 4096 + 48),
        (1, 64),
        (1, 68),
        (1, 104),
        (1, 136),
        (1, 4096 + 100),
    ] {
        let mut pages = fixed.pages(&h)?;
        pages[kind][offset / 4096][offset % 4096] ^= 1;
        let mut forged = h.clone();
        forged.map = root(&h, MAP, &pages[0])?;
        forged.params = root(&h, PARAMS, &pages[1])?;
        let image = Image::new(&forged)?;
        for (i, [start, _]) in h.fixed[..4].iter().enumerate() {
            for (j, page) in pages[i / 2].iter().enumerate() {
                image
                    .file
                    .write_all_at(page, (start + j as u64) * BLOCK)
                    .unwrap();
            }
        }
        // Moving X from 100 to 101 still leaves a valid physical layout.
        // Moving its logical beginning to 1 instead must be rejected.
        if (kind, offset) == (0, 80) {
            image.start_planning(&forged)?;
            assert_eq!(
                image.recover_fixed()?.2.unwrap().fixed.runs[0].physical,
                101
            );
            continue;
        }
        assert!(
            image.start_planning(&forged).is_err(),
            "object {kind} offset {offset}"
        );
        assert_eq!(image.select()?.header, forged);
    }
    Ok(())
}

#[test]
fn redirected_fixed_page_and_unauthorized_replacement() -> Result<()> {
    let (h, fixed) = fixture();
    let h = fixed.bind(h)?;
    let image = Image::new(&h)?;
    image.install(&h, &fixed)?;
    let planning = image.start_planning(&h)?;
    let mut next = planning.successor(Phase::Planning)?;
    next.replacements.push(2);
    assert!(image.publish(&next).is_err());
    image
        .file
        .write_all_at(&read(&image, 2), 16 * BLOCK)
        .unwrap();
    damage(&image, 2);
    image.publish(&next)?;
    assert_eq!(image.recover_fixed()?.2.unwrap().copies, [3, 3]);
    let mut forged = next.successor(Phase::Planning)?;
    forged.replacements.push(400); // REDO0 has H=0
    assert!(image.publish(&forged).is_err());
    assert_eq!(image.select()?.header, next);
    image.publish_slots(&forged)?;
    assert!(image.recover_fixed().is_err());
    Ok(())
}

#[test]
fn discovery_across_windows_from_second_slot_only() -> Result<()> {
    let (mut h, fixed) = fixture();
    // Short first window then two full GiB. A and B are in distinct windows.
    h.bytes += 2 * GRID_STEP * BLOCK;
    h.slots[1] = 32768 + 52428;
    let h = fixed.bind(h)?;
    let image = Image::new(&h)?;
    image.install(&h, &fixed)?;
    let planning = image.start_planning(&h)?;
    let mut point = planning.successor(Phase::Planning)?;
    point.checkpoint = [77; 32];
    image.publish(&point)?;
    for slot in [0, 1, 2] {
        image.store(slot, &[0; 4096])?;
    }
    let (session, selected, loaded) = image.recover_fixed()?;
    assert_eq!(selected.header, point);
    assert_eq!(selected.missing, Some(1));
    assert_eq!(loaded.unwrap().fixed, fixed);
    session.repair(&point)?;
    assert_eq!(read(&session, 6554), point.encode()?);
    // A foreign signature in the very last second slot must prevent opening.
    let last = 32768 + GRID_STEP + 209715 + 1;
    for magic in [b"E4GRJNL5", b"E4GRJNL6"] {
        session.file.write_all_at(magic, last * BLOCK).unwrap();
        assert!(session.recover_fixed().is_err());
        assert_eq!(read(&session, 6554), point.encode()?);
    }
    session.file.write_all_at(&[0; 8], last * BLOCK).unwrap();
    session.file.set_len(h.bytes - 1).unwrap();
    assert!(session.recover_fixed().is_err());
    Ok(())
}

#[test]
fn dependency_checks_before_repair_and_after_erasure() -> Result<()> {
    let (h, fixed) = fixture();
    let (image, init) = fixed.begin(h.clone())?;
    let planning = image.start_planning(&init)?;
    image.store(2, &[0; 4096])?;
    damage(&image, 11);
    damage(&image, 14);
    assert!(image.recover_fixed().is_err());
    assert!(image.repair(&planning).is_err());
    assert_eq!(image.load(2)?, [0; 4096]);

    // Once ERASE_FIXED is durable, even fully erased maps are expected.
    let (image, init) = fixed.begin(h)?;
    let planning = image.start_planning(&init)?;
    let cancel = planning.successor(Phase::Cancelled)?;
    image.publish(&cancel)?;
    let body = cancel.successor(Phase::EraseBody)?;
    image.publish(&body)?;
    let mut done = body.successor(Phase::EraseBody)?;
    done.erased = 32;
    image.publish(&done)?;
    let erase = done.successor(Phase::EraseFixed)?;
    image.publish(&erase)?;
    for [start, len] in erase.fixed {
        for block in start..start + len {
            image.file.write_all_at(&[0; 4096], block * BLOCK).unwrap();
        }
    }
    let (opened, selected, objects) = image.recover_fixed()?;
    assert_eq!(selected.header, erase);
    assert!(objects.is_none());
    opened.publish(&erase.successor(Phase::Release)?)?;
    Ok(())
}

#[test]
fn all_sample_modes_and_no_exclusions_fit_one_page() -> Result<()> {
    let (mut h, mut fixed) = fixture();
    fixed.params.excluded.clear();
    fixed.params.full = false;
    fixed.params.stable = true;
    h.fixed[2][1] = 1;
    h.fixed[3][1] = 1;
    for (mode, arg) in [(0, 0), (1, 4096), (2, 1_000_000), (3, 0)] {
        fixed.params.verify = Verify::new(mode, arg)?;
        let (image, init) = fixed.begin(h.clone())?;
        let planning = image.start_planning(&init)?;
        assert_eq!(image.recover_fixed()?.2.unwrap().fixed, fixed);
        let mut grant = planning.successor(Phase::Planning)?;
        grant.streams[1].high = 2;
        image.publish(&grant)?;
        let mut moved = grant.successor(Phase::Planning)?;
        moved.moves = 1;
        moved.streams[1].sealed = 1;
        moved.checkpoint = [55; 32];
        moved.built = 1;
        moved.follows(&grant)?;
        assert!(image.publish(&moved).is_err());
        assert_eq!(image.select()?.header, grant);
    }
    Ok(())
}
