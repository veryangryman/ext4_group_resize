// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use reader::Prepared;
mod prepared;
use crate::journal::v6::fixed::tests::fixture;
use std::os::unix::fs::FileExt;

const TARGET: Hash = [90; 32];

fn start() -> Result<(Image, Header)> {
    let (h, fixed) = fixture();
    let (image, init) = fixed.begin(h)?;
    let planning = image.start_planning(&init)?;
    for i in 0..=130 {
        image
            .file
            .write_all_at(&[i as u8 + 1; 4096], block(i) * BLOCK)
            .unwrap();
    }
    Ok((image, planning))
}

fn block(i: u64) -> u64 {
    if i == 0 { 0 } else { 2000 + i }
}

fn change(i: u64) -> Change {
    Change {
        block: block(i),
        page: Box::new([21 + i as u8; 4096]),
        protected: i % 3 != 1,
    }
}

fn pairs() -> impl Iterator<Item = Result<(u32, u32)>> {
    (0..505).map(|i| Ok((11 + i, 2000 + i)))
}
fn changes() -> impl Iterator<Item = Result<Change>> {
    (0..=130).rev().map(|i| Ok(change(i)))
}

fn run(image: &Image, h: &Header) -> Result<Header> {
    prepare(image, h, TARGET, pairs(), changes(), |_, _| Ok(()))
}

fn read(image: &Image, x: u64) -> Page {
    let mut buf = [0; 4096];
    image.file.read_exact_at(&mut buf, x * BLOCK).unwrap();
    buf
}

fn damage(image: &Image, x: u64) {
    let mut p = read(image, x);
    p[37] ^= 1;
    image.file.write_all_at(&p, x * BLOCK).unwrap();
}

fn stop(image: &Image, h: &Header, step: Step, built: u64) -> Result<Header> {
    let result = prepare(image, h, TARGET, pairs(), changes(), |s, h| {
        require(s != step || h.built != built, "cut")
    });
    assert_eq!(result.unwrap_err(), "cut");
    Ok(image.select()?.header)
}

#[test]
fn python_vectors_and_write_footprint() -> Result<()> {
    let (image, h) = start()?;
    let mut events = Vec::new();
    let ready = prepare(&image, &h, TARGET, pairs(), changes(), |s, h| {
        events.push((s, h.built));
        Ok(())
    })?;
    let mut expected = Vec::new();
    for i in 0..5 {
        if i <= 1 {
            expected.push((Step::Grant, i));
        }
        for step in [Step::Copy(0), Step::Copy(1), Step::Synced, Step::Checked] {
            expected.push((step, i));
        }
        expected.push((Step::Sealed, i + 1));
    }
    expected.push((Step::Audit, 5));
    assert_eq!(events, expected);
    assert_eq!(ready.phase, Phase::Prepared);
    assert_eq!(image.recover_fixed()?.1.header, ready);
    assert_eq!(ready.streams.map(|s| s.sealed), [0, 2, 6, 131, 87]);
    assert_eq!(ready.streams.map(|s| s.high), [32, 2, 6, 200, 100]);
    let hex = |hash: Hash| hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let result = std::process::Command::new("python3")
        .args([
            "-I",
            "-B",
            "-c",
            include_str!("../../../../tests/journal-v6-plan.py"),
        ])
        .args([hex(h.map), hex(h.params)])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let bytes = result.stdout;
    assert_eq!(bytes.len(), 228 * 4096 + 64);
    let mut verified = HashSet::new();
    // Physical addresses obtained directly from the independent fixture.
    for (i, (a, b)) in (200..202)
        .chain(300..306)
        .chain((400..648).step_by(2))
        .chain(800..807)
        .chain(900..987)
        .zip(
            (1000..1002)
                .chain(1100..1106)
                .chain(1200..1331)
                .chain(1400..1487),
        )
        .enumerate()
    {
        for x in [a, b] {
            assert_eq!(
                read(&image, x),
                bytes[i * 4096..(i + 1) * 4096],
                "block {x}"
            );
            assert!(verified.insert(x));
        }
    }
    assert_eq!(verified.len(), 452);
    for (i, x) in [100, 101].into_iter().enumerate() {
        assert_eq!(read(&image, x), bytes[(226 + i) * 4096..(227 + i) * 4096]);
    }
    assert_eq!(ready.checkpoint, bytes[228 * 4096..228 * 4096 + 32]);
    assert_eq!(ready.plan, bytes[228 * 4096 + 32..]);
    for x in 0..32768 {
        if verified.contains(&x)
            || matches!(
                x,
                2 | 3 | 7 | 8 | 11..=14 | 100 | 101 | 6553 | 6554 | 26214 | 26215
            )
        {
            continue;
        }
        let fill = match x {
            0 => 1,
            2001..=2130 => (x - 2000) as u8 + 1,
            _ => 0,
        };
        assert_eq!(read(&image, x), [fill; 4096], "stray write at {x}");
    }
    Ok(())
}

#[test]
fn restart_only_appends_unsealed_packets() -> Result<()> {
    let (base, init) = start()?;
    let ready = run(&base, &init)?;
    for (step, built) in [
        (Step::Grant, 0),
        (Step::Copy(0), 0),
        (Step::Copy(1), 1),
        (Step::Synced, 2),
        (Step::Checked, 3),
        (Step::Sealed, 4),
        (Step::Audit, 5),
    ] {
        let (image, h) = start()?;
        let cut = stop(&image, &h, step, built)?;
        assert_eq!(cut.built, built);
        assert_eq!(cut.phase, Phase::Planning);
        let mut copies = 0;
        let result = prepare(&image, &cut, TARGET, pairs(), changes(), |step, h| {
            if matches!(step, Step::Copy(_)) {
                assert!(h.built >= built);
                copies += 1;
            }
            Ok(())
        })?;
        assert_eq!(copies, 2 * (5 - built));
        assert_eq!(result, ready);
    }
    Ok(())
}

#[test]
fn failed_readback_and_changed_sealed_data_do_not_advance() -> Result<()> {
    for address in [300, 1100, 400, 1200, 900, 1400, 100] {
        let (image, h) = start()?;
        let result = prepare(&image, &h, TARGET, pairs(), changes(), |step, h| {
            if step == Step::Synced && h.built == 1 {
                damage(&image, address);
            }
            Ok(())
        });
        assert_eq!(result.unwrap_err(), "journal packet readback mismatch");
        let cut = image.select()?.header;
        assert_eq!(cut.built, 1);
        assert_eq!(cut.writes, 0);
        run(&image, &cut)?;
    }
    for address in [200, 1001, 300, 1101, 400, 1200, 900, 1400, 100] {
        let (image, h) = start()?;
        let cut = stop(&image, &h, Step::Sealed, 2)?;
        damage(&image, address);
        let bad = read(&image, address);
        assert!(run(&image, &cut).is_err());
        assert_eq!(image.select()?.header, cut);
        assert_eq!(read(&image, address), bad);
    }
    Ok(())
}

#[test]
fn final_audit_rejects_same_damage_in_both_copies() -> Result<()> {
    for (a, b) in [(200, 1000), (300, 1100), (400, 1200), (900, 1400)] {
        let (image, h) = start()?;
        let result = prepare(&image, &h, TARGET, pairs(), changes(), |step, _| {
            if step == Step::Audit {
                damage(&image, a);
                damage(&image, b);
            }
            Ok(())
        });
        assert!(result.is_err());
        let state = image.select()?.header;
        assert_eq!(state.phase, Phase::Planning);
        assert_eq!(state.built, 5);
    }
    Ok(())
}

#[test]
fn invalid_input_or_stale_state_never_grants_first_packet() -> Result<()> {
    let (image, h) = start()?;
    for block in [2, 100, 200, 400, 1499, 4000, 4320, 6553, 32000, u64::MAX] {
        let mut entry = change(30);
        entry.block = block;
        assert!(
            prepare(
                &image,
                &h,
                TARGET,
                std::iter::empty(),
                std::iter::once(Ok(entry)),
                |_, _| Ok(())
            )
            .is_err()
        );
        assert_eq!(image.select()?.header, h);
    }
    for bad in [
        [(11, 12), (11, 14)],
        [(11, 12), (13, 12)],
        [(11, 11), (13, 12)],
        [(11, 12), (13, 4000)],
    ] {
        assert!(
            prepare(
                &image,
                &h,
                TARGET,
                bad.into_iter().map(Ok),
                std::iter::empty(),
                |_, _| Ok(())
            )
            .is_err()
        );
        assert_eq!(image.select()?.header, h);
    }
    let cut = stop(&image, &h, Step::Grant, 0)?;
    assert!(run(&image, &h).is_err());
    assert_eq!(image.select()?.header, cut);
    assert_eq!(read(&image, 200), [0; 4096]);
    Ok(())
}

#[test]
fn grant_loss_and_relocation_inside_contiguous_run() -> Result<()> {
    let (image, h) = start()?;
    let interrupted = prepare(&image, &h, TARGET, pairs(), changes(), |step, h| {
        if step == Step::Grant {
            image.store(2 + (h.seq % 2) as usize, &[0; 4096])?;
        }
        Ok(())
    });
    assert!(interrupted.is_err());
    let cut = image.select()?.header;
    assert!(run(&image, &cut).is_err());
    assert_eq!(read(&image, 200), [0; 4096]);
    image.repair(&cut)?;
    let granted = stop(&image, &cut, Step::Grant, 1)?;
    let mut redirected = granted.successor(Phase::Planning)?;
    redirected.replacements.push(1202);
    image.publish(&redirected)?;
    let ready = run(&image, &redirected)?;
    assert_eq!(ready.phase, Phase::Prepared);
    assert_eq!(read(&image, 1201), read(&image, 402));
    assert_eq!(read(&image, 1202), [0; 4096]);
    assert_eq!(read(&image, 16), [90; 4096]); // third row, source id 69
    assert_eq!(read(&image, 1203), read(&image, 406));
    Ok(())
}

#[test]
fn full_width_packet_without_superblock_or_undo() -> Result<()> {
    use crate::journal::v6::fixed::Run;
    let (mut h, mut fixed) = fixture();
    h.bytes = 262144 * BLOCK;
    h.blocks = 262144;
    h.slots = [52428, 209715];
    h.batch = 4096;
    h.fixed[0][1] = 1;
    h.fixed[1][1] = 1;
    h.streams = [32, 0, 4097, 65537, 0].map(|cap| Stream {
        cap,
        ..Stream::default()
    });
    fixed.runs = [
        (0, 100, 32),
        (2, 10000, 4097),
        (3, 55000, 65537),
        (6, 15000, 4097),
        (7, 125000, 65537),
    ]
    .map(|(stream, physical, len)| Run {
        stream,
        logical: 0,
        physical,
        len,
    })
    .to_vec();
    let (image, init) = fixed.begin(h)?;
    let planning = image.start_planning(&init)?;
    let changes = (0..4097).rev().map(|i| {
        Ok(Change {
            block: 240000 + i,
            protected: false,
            page: Box::new([1 + (i % 251) as u8; 4096]),
        })
    });
    let mut grants = 0;
    let ready = prepare(
        &image,
        &planning,
        TARGET,
        std::iter::empty(),
        changes,
        |step, h| {
            if step == Step::Grant {
                grants += 1;
                assert_eq!(h.streams.map(|s| s.high), [32, 0, 4096, 65536, 0]);
            }
            Ok(())
        },
    )?;
    assert_eq!(grants, 1);
    assert_eq!((ready.packets, ready.writes, ready.undo), (2, 4097, 0));
    assert_eq!(ready.streams[2].sealed, 99);
    for x in [55000, 125000] {
        assert_eq!(read(&image, x), [2; 4096]);
        assert_eq!(read(&image, x + 4096), [1; 4096]);
        assert_eq!(read(&image, x + 4097), [0; 4096]);
        assert_eq!(read(&image, x + 65536), [0; 4096]);
    }
    Ok(())
}

#[test]
fn truncated_or_different_projection_stops_before_append() -> Result<()> {
    let (image, h) = start()?;
    let cut = stop(&image, &h, Step::Sealed, 2)?;
    assert!(
        prepare(
            &image,
            &cut,
            TARGET,
            pairs(),
            std::iter::empty(),
            |_, _| Ok(())
        )
        .is_err()
    );
    assert!(prepare(&image, &cut, [23; 32], pairs(), changes(), |_, _| Ok(())).is_err());
    let duplicate = changes().chain(std::iter::once(Ok(change(99))));
    assert!(prepare(&image, &cut, TARGET, pairs(), duplicate, |_, _| Ok(())).is_err());
    assert_eq!(image.select()?.header.built, 3);
    assert_eq!(read(&image, 1200 + 128), [0; 4096]);
    Ok(())
}

#[test]
fn empty_full_and_no_capacity_do_not_write_body() -> Result<()> {
    let (mut h, mut fixed) = fixture();
    fixed.params.strategy = 0;
    h.ipg[1] = h.ipg[0];
    let (image, init) = fixed.begin(h.clone())?;
    let planning = image.start_planning(&init)?;
    let cancelled = prepare(
        &image,
        &planning,
        TARGET,
        std::iter::empty(),
        std::iter::empty(),
        |_, _| Ok(()),
    )?;
    assert_eq!(cancelled.phase, Phase::Cancelled);
    assert_eq!(cancelled.authorized(), 32);
    assert_eq!(read(&image, 101), [0; 4096]);
    h.streams[1].cap = 1;
    for r in &mut fixed.runs {
        if r.stream == 1 || r.stream == 5 {
            r.len = 1;
        }
    }
    let (image, init) = fixed.begin(h)?;
    let planning = image.start_planning(&init)?;
    assert_eq!(
        run(&image, &planning).unwrap_err(),
        "packet exceeds reservation"
    );
    assert_eq!(image.select()?.header, planning);
    assert_eq!(read(&image, 200), [0; 4096]);
    Ok(())
}

#[test]
fn exclusion_end_is_usable_and_zero_is_always_last() -> Result<()> {
    let (image, h) = start()?;
    let mut free = change(1);
    free.block = 4001;
    let ready = prepare(
        &image,
        &h,
        TARGET,
        std::iter::empty(),
        [change(0), free, change(3)].into_iter().map(Ok),
        |_, _| Ok(()),
    )?;
    assert_eq!((ready.writes, ready.undo, ready.packets), (3, 2, 2));
    assert_eq!(read(&image, 400), [24; 4096]);
    assert_eq!(read(&image, 402), [22; 4096]);
    assert_eq!(read(&image, 404), [21; 4096]);
    Ok(())
}

#[test]
fn store_enforces_grant_and_preserves_sealed_prefix() -> Result<()> {
    let (image, h) = start()?;
    let loaded = image.recover_fixed()?.2.unwrap();
    let store = Store {
        image: &image,
        fixed: &loaded.fixed,
    };
    let mut packet = Packet::default();
    packet.pages[0].push([99; 4096]);
    assert!(store.copy(&h, 0, [0; 4], &packet, true).is_err());
    assert_eq!(read(&image, 200), [0; 4096]);
    let cut = stop(&image, &h, Step::Sealed, 1)?;
    let saved = read(&image, 200);
    assert_ne!(saved, [0; 4096]);
    assert!(store.copy(&cut, 0, [0; 4], &packet, true).is_err());
    assert_eq!(read(&image, 200), saved);
    assert!(store.checkpoint(&cut, 1, &[0; 4096], true).is_err());
    run(&image, &cut)?;
    Ok(())
}
