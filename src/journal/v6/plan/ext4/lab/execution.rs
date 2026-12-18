// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::journal::v6::boundary::{self, Status};
use reader::execute::{Action, Event};
mod faults;

fn fixture(ipg: u32, strategy: u64, full: bool) -> Result<(Job, Image, Header)> {
    let mut job = Job::new(ipg, strategy, full)?;
    job.h.batch = 4;
    capacity(
        &mut job.h,
        job.projection.writes.iter().map(|r| r.1),
        job.projection.pairs.len(),
    );
    job.fixed = place(&mut job.h, job.fixed.params, &job.evidence)?;
    let (image, planning) = job.start()?;
    let ready = job.prepare(&image, &planning)?;
    assert!(ready.packets >= 4);
    Ok((job, image, ready))
}

fn reopen(image: &Image) -> Result<(Image, Header)> {
    let (opened, selected) = Image::from_snapshot(&image.file, Audit::Ext4)?;
    Ok((opened, selected.header))
}

fn cut(
    image: &Image,
    h: &Header,
    action: Action,
    mut stop: impl FnMut(&Header, Event<'_>) -> bool,
) -> Result<Header> {
    let result = image.execute(h, action, |s, e| {
        if stop(s, e) {
            Err("test interruption".into())
        } else {
            Ok(())
        }
    });
    assert_eq!(result.unwrap_err(), "test interruption");
    Ok(image.select()?.header)
}

// Compare every byte outside J with the independent planner or original.
// Free targets may retain REDO on rollback. Journal spans of this fixture
// are exact, with no extra capacity or exclusions.
fn check(job: &Job, file: &File, h: &Header) -> Result<()> {
    let actual = snapshot(file, h.blocks, vec![])?;
    let mut reference = job.disk.clone();
    let mut free = HashSet::new();
    for (addr, protected, after) in &job.projection.writes {
        if h.outcome == 1 {
            reference[*addr] = **after;
        } else if !*protected && h.outcome == 2 {
            free.insert(*addr);
        }
    }
    for range in reserved(h, &job.fixed) {
        for x in range {
            reference[x as usize] = [0; 4096];
        }
    }
    for (i, (a, b)) in actual.iter().zip(&reference).enumerate() {
        assert!(free.contains(&i) || a == b, "unexpected block {i}");
    }
    assert!(Image::from_snapshot(file, Audit::Ext4).is_err());
    check_files(file);
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn torn_apply_and_rollback_windows() -> Result<()> {
    let (job, image, h) = fixture(64, 1, false)?;
    let plan = reader::Prepared::open(&image.file, Audit::Ext4)?;
    let packets = (0..4).map(|i| plan.packet(i)).collect::<Result<Vec<_>>>()?;
    assert!(packets.iter().all(|d| !d.undo_targets.is_empty()));
    let torn = |addr: u64| {
        image
            .file
            .write_all_at(&[0xaa; 512], addr * BLOCK + 512)
            .unwrap()
    };
    let applied = cut(&image, &h, Action::Resume, |s, e| {
        s.applied == 2 && matches!(e, Event::Written(_))
    })?;
    assert_eq!((applied.phase, applied.applied), (Phase::Applying, 2));
    torn(packets[2].undo_targets[0]);
    let (session, expected) = reopen(&image)?;
    let rolling = cut(&session, &expected, Action::Rollback, |s, e| {
        matches!(e, Event::Written(_)) && s.restored == 0
    })?;
    assert_eq!(
        (rolling.phase, rolling.frontier, rolling.restored),
        (Phase::Rollback, 3, 0)
    );
    torn(packets[0].undo_targets[0]);
    let (session, expected) = reopen(&image)?;
    // Corrupt the applied packet between the two torn windows, then
    // the untouched protected packet beyond the frozen frontier.
    for packet in [&packets[1], &packets[3]] {
        let addr = packet.undo_targets[0];
        let mut good = [0; 4096];
        image.file.read_exact_at(&mut good, addr * BLOCK).unwrap();
        torn(addr);
        let before = snapshot(&image.file, h.blocks, vec![])?;
        let failure = session
            .execute(&expected, Action::Resume, |_, _| Ok(()))
            .unwrap_err();
        assert!(failure.contains("differs from"), "{failure}");
        assert!(snapshot(&image.file, h.blocks, vec![])? == before);
        image.file.write_all_at(&good, addr * BLOCK).unwrap();
    }
    let mut restored = Vec::new();
    let result = session.execute(&expected, Action::Resume, |s, e| {
        if matches!(e, Event::Checked) {
            restored.push(s.restored);
        }
        Ok(())
    })?;
    assert_eq!(restored, [0, 1, 2]);
    assert_eq!(result.outcome, 2);
    check(&job, &session.file, &result)
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn restart_apply_growth_full_and_last_superblock() -> Result<()> {
    for (ipg, strategy, full) in [(896, 3, false), (512, 0, true)] {
        let (job, image, h) = fixture(ipg, strategy, full)?;
        let plan = reader::Prepared::open(&image.file, Audit::Ext4)?;
        let data = plan.packet(1)?;
        let last = plan.packet(h.packets - 1)?;
        let final_addr = if full {
            assert!(job.projection.writes.iter().all(|r| r.0 != 0));
            job.projection.writes.last().unwrap().0 as u64
        } else {
            assert!(job.projection.writes.iter().any(|r| r.0 == 0));
            0
        };
        assert_eq!(last.targets, [final_addr]);
        let current = cut(&image, &h, Action::Resume, |s, e| {
            s.applied == 1 && e == Event::Checked
        })?;
        assert!(image.execute(&h, Action::Resume, |_, _| Ok(())).is_err());
        // Even after readback, the unconfirmed packet is replayed.
        for &x in &data.targets {
            image.file.write_all_at(&[0x66; 4096], x * BLOCK).unwrap();
        }
        let (session, observed) = reopen(&image)?;
        assert_eq!(observed, current);
        let tail = cut(&session, &observed, Action::Resume, |s, e| {
            s.applied == h.packets - 1 && e == Event::Synced
        })?;
        assert_eq!(tail.applied, h.packets - 1);
        image
            .file
            .write_all_at(&[0x77; 4096], final_addr * BLOCK)
            .unwrap();
        let (session, observed) = reopen(&image)?;
        let mut writes = Vec::new();
        let finished = session.execute(&observed, Action::Resume, |_, e| {
            if let Event::Written(addr) = e {
                writes.push(addr);
            }
            Ok(())
        })?;
        assert_eq!(writes, [final_addr]);
        assert_eq!(finished.outcome, 1);
        check(&job, &image.file, &finished)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn interrupted_cleanup_without_mirror() -> Result<()> {
    let (job, image, h) = fixture(64, 1, false)?;
    let decision = cut(&image, &h, Action::Resume, |s, e| {
        s.phase == Phase::Committed && e == Event::Published
    })?;
    assert!(
        image
            .execute(&decision, Action::Rollback, |_, _| Ok(()))
            .is_err()
    );
    let (session, observed) = reopen(&image)?;
    let partial = cut(&session, &observed, Action::Resume, |s, e| {
        s.phase == Phase::EraseBody && matches!(e, Event::Erasing(_))
    })?;
    assert_eq!(partial.erased, 0);
    let (session, observed) = reopen(&image)?;
    let body = cut(&session, &observed, Action::Resume, |s, e| {
        s.phase == Phase::EraseBody && s.erased > 0 && e == Event::Published
    })?;
    assert_eq!(body.erased, h.authorized());
    let x = job.fixed.runs[0].physical;
    image.file.write_all_at(&[1], x * BLOCK).unwrap();
    let (session, observed) = reopen(&image)?;
    let failure = session
        .execute(&observed, Action::Resume, |_, _| Ok(()))
        .unwrap_err();
    assert!(failure.contains("erase readback"), "{failure}");
    session.confirm(&body)?;
    image.file.write_all_at(&[0], x * BLOCK).unwrap();
    let partial = cut(&session, &body, Action::Resume, |s, e| {
        s.phase == Phase::EraseFixed && matches!(e, Event::Erasing(_))
    })?;
    assert_eq!(partial.phase, Phase::EraseFixed);
    // All object copies lost. Do not pass MAP, PARAMS, a receipt or mirror.
    for [start, n] in h.fixed {
        image
            .file
            .write_all_at(&vec![0; (n * BLOCK) as usize], start * BLOCK)
            .unwrap();
    }
    let (session, observed) = reopen(&image)?;
    let actual = snapshot(&image.file, h.blocks, vec![])?;
    let payload = actual
        .iter()
        .position(|p| p.starts_with(b"v6 ext4 payload"))
        .unwrap();
    image
        .file
        .write_all_at(&[1], payload as u64 * BLOCK)
        .unwrap();
    let failure = session
        .execute(&observed, Action::Resume, |_, _| Ok(()))
        .unwrap_err();
    assert!(failure.contains("manifest"), "{failure}");
    session.confirm(&partial)?;
    image
        .file
        .write_all_at(&actual[payload], payload as u64 * BLOCK)
        .unwrap();
    let mut receipt = None;
    let result = session.execute(&observed, Action::Resume, |_, e| {
        if let Event::Receipt(r) = e {
            receipt = Some(r.clone());
        }
        Ok(())
    })?;
    assert_eq!(
        boundary::check(
            &image.file,
            h.operation,
            h.command,
            h.binding,
            receipt.as_ref(),
            None
        )?,
        Status::FinishFixedOnly(1)
    );
    check(&job, &image.file, &result)
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn degraded_copy_readback_and_empty_undo() -> Result<()> {
    let (job, image, h) = fixture(896, 3, false)?;
    let plan = reader::Prepared::open(&image.file, Audit::Ext4)?;
    let mut empty = Vec::new();
    for i in 0..h.packets {
        if plan.packet(i)?.undo.is_empty() {
            empty.push(i);
        }
    }
    assert!(!empty.is_empty());
    let target = plan.packet(0)?.targets[0];
    let mut degraded = false;
    let mut corrupt = true;
    let d0 = job
        .fixed
        .runs
        .iter()
        .find(|r| r.stream == 3)
        .unwrap()
        .physical;
    let d1 = job
        .fixed
        .runs
        .iter()
        .find(|r| r.stream == 7)
        .unwrap()
        .physical;
    let mut good = [0; 4096];
    image.file.read_exact_at(&mut good, d0 * BLOCK).unwrap();
    let mut bad = good;
    bad[0] ^= 1;
    for x in [d0, d1] {
        image.file.write_all_at(&bad, x * BLOCK).unwrap();
    }
    let before = snapshot(&image.file, h.blocks, vec![])?;
    assert!(image.execute(&h, Action::Resume, |_, _| Ok(())).is_err());
    assert!(snapshot(&image.file, h.blocks, vec![])? == before);
    image.file.write_all_at(&good, d1 * BLOCK).unwrap();
    let failure = image
        .execute(&h, Action::Resume, |_, e| {
            if e == Event::Degraded {
                degraded = true;
            }
            if e == Event::Synced && corrupt {
                image.file.write_all_at(&bad, target * BLOCK).unwrap();
                corrupt = false;
            }
            Ok(())
        })
        .unwrap_err();
    assert!(degraded && !corrupt);
    assert_eq!(failure, "packet readback mismatch");
    let (session, observed) = reopen(&image)?;
    assert_eq!((observed.phase, observed.applied), (Phase::Applying, 0));
    // A single valid slot cannot authorize writing the packet. Both
    // copies of the plan must not be lost even during slot repair.
    let slot = (observed.seq % 2) as usize;
    session.store(slot, &[0; 4096])?;
    image.file.write_all_at(&bad, d1 * BLOCK).unwrap();
    assert!(
        session
            .execute(&observed, Action::Resume, |_, _| Ok(()))
            .is_err()
    );
    assert_eq!(session.select()?.missing, Some(slot));
    image.file.write_all_at(&good, d1 * BLOCK).unwrap();
    let verified = session.execute(&observed, Action::StopVerified, |s, e| {
        if matches!(e, Event::Written(_)) {
            session.confirm(s)?;
        }
        Ok(())
    })?;
    let mut skipped = Vec::new();
    let result = session.execute(&verified, Action::Rollback, |s, e| {
        if s.phase == Phase::Rollback && empty.contains(&s.restored) {
            assert!(!matches!(e, Event::Synced | Event::Written(_)));
            if e == Event::Checked {
                skipped.push(s.restored);
            }
        }
        Ok(())
    })?;
    assert_eq!(empty, skipped);
    check(&job, &session.file, &result)
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn cancellation_obeys_high_water_marks() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (image, h) = job.start()?;
    let outside = job.fixed.runs[1].physical;
    image
        .file
        .write_all_at(&[0xac; 4096], outside * BLOCK)
        .unwrap();
    let x = job.fixed.runs[0].physical;
    image.file.write_all_at(&[0xbc; 4096], x * BLOCK).unwrap();
    assert!(image.execute(&h, Action::Resume, |_, _| Ok(())).is_err());
    let finished = image.execute(&h, Action::Rollback, |_, event| {
        assert!(!matches!(event, Event::Written(_)));
        Ok(())
    })?;
    assert_eq!(finished.outcome, 3);
    let actual = snapshot(&image.file, h.blocks, vec![])?;
    assert!(actual[outside as usize] == [0xac; 4096]);
    assert!(actual[x as usize] == [0; 4096]);
    for (block, _, _) in &job.projection.writes {
        assert!(actual[*block] == job.disk[*block]);
    }
    check_files(&image.file);
    // Cancel before either MAP has been written. No stream was granted.
    let init = job.fixed.bind(job.h.clone())?;
    let initial = Image::seeded(&init, &job.disk)?;
    initial.file.write_all_at(&[0xcc; 4096], x * BLOCK).unwrap();
    let end = initial.execute(&init, Action::Rollback, |_, _| Ok(()))?;
    assert_eq!((end.outcome, end.authorized()), (3, 0));
    assert!(snapshot(&initial.file, h.blocks, vec![])?[x as usize] == [0xcc; 4096]);
    // Cancel after PREPARED without applying even one packet.
    let (image, planning) = job.start()?;
    let prepared = job.prepare(&image, &planning)?;
    let end = image.execute(&prepared, Action::Rollback, |_, event| {
        assert!(!matches!(event, Event::Written(_)));
        Ok(())
    })?;
    assert_eq!(end.outcome, 3);
    check(&job, &image.file, &end)?;
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn fresh_process_after_each_cut() -> Result<()> {
    const TEST: &str = "journal::v6::plan::ext4::lab::execution::fresh_process_after_each_cut";
    const KEY: &str = "E4GR_EXECUTOR_TEST_CHILD";
    if let Ok(step) = std::env::var(KEY) {
        // stdin is the parent's unlinked, writable test file. No path or
        // journal state is passed to the worker, only the requested cut.
        let file = File::options()
            .read(true)
            .write(true)
            .open("/proc/self/fd/0")
            .unwrap();
        let (image, selected) = Image::from_snapshot(&file, Audit::Ext4)?;
        let action = if step == "undo" {
            Action::Rollback
        } else {
            Action::Resume
        };
        let result = image.execute(&selected.header, action, |s, event| {
            let stop = match step.as_str() {
                "apply" => s.applied == 2 && matches!(event, Event::Written(_)),
                "undo" => s.phase == Phase::Rollback && event == Event::Synced,
                "fixed" => s.phase == Phase::EraseFixed && matches!(event, Event::Erasing(_)),
                "release" => event == Event::Removed((s.seq % 2) as usize),
                "finish" => false,
                _ => panic!("unexpected test mode"),
            };
            if stop {
                std::process::exit(71);
            }
            Ok(())
        })?;
        assert_eq!(step, "finish");
        assert_eq!(result.outcome, 2);
        std::process::exit(72);
    }
    let (job, image, _) = fixture(64, 1, false)?;
    let run = |name: &str, code| {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", TEST, "--nocapture"])
            .env(KEY, name)
            .stdin(image.file.try_clone().unwrap())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{name}: {output:?}");
    };
    for (name, phase) in [
        ("apply", Phase::Applying),
        ("undo", Phase::Rollback),
        ("fixed", Phase::EraseFixed),
        ("release", Phase::Release),
    ] {
        run(name, 71);
        assert_eq!(image.select()?.header.phase, phase);
    }
    let last = image.select()?;
    assert!(last.missing.is_some());
    run("finish", 72);
    check(&job, &image.file, &last.header)
}
