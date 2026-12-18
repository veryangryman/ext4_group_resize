// SPDX-License-Identifier: GPL-2.0-only
//! Inject errors below logical address translation. The image, spares,
// sync, slots, readback and external mirror are real files inside tmpfs.
use super::*;
use crate::journal::v6::body::fail;
use std::{
    fs, io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

fn address(job: &Job, stream: u64) -> u64 {
    job.fixed
        .runs
        .iter()
        .find(|r| r.stream == stream)
        .unwrap()
        .physical
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn growth_relocates_distinct_redo_and_undo_ranks() -> Result<()> {
    for rollback in [false, true] {
        let (job, mut image, ready) = fixture(896, 3, false)?;
        assert_eq!(ready.ipg, [512, 896]);
        assert!(ready.writes > ready.undo);
        let primary =
            reader::Prepared::open(&image.file, Audit::Ext4)?.packet(ready.packets - 1)?;
        assert_eq!(primary.targets, [0]);
        assert_eq!(primary.undo_targets, [0]);
        let (start, action) = if rollback {
            (
                image.execute(&ready, Action::StopVerified, |_, _| Ok(()))?,
                Action::Rollback,
            )
        } else {
            (ready.clone(), Action::Resume)
        };
        let tail = cut(&image, &start, action, |h, e| {
            let done = if rollback { h.restored } else { h.applied };
            e == Event::Published && done == h.packets - 1
        })?;
        assert_eq!(
            tail.phase,
            if rollback {
                Phase::Rollback
            } else {
                Phase::Applying
            }
        );
        // Opposite copies of the same target. UNDO skips free destinations,
        // so its logical address must not be inferred from the REDO ordinal.
        let copies = [usize::from(rollback), usize::from(!rollback)];
        let ranks = [ready.writes - 1, ready.undo - 1];
        let blocks = |side: usize| {
            [0, 1].map(|i| address(&job, 3 + i as u64 + 4 * (copies[i] ^ side) as u64) + ranks[i])
        };
        let failed = blocks(0);
        let peers = blocks(1);
        fail(&mut image, &failed);
        let mut seen = [false; 2];
        let pages = [primary.redo[0], primary.undo[0]];
        let moved = cut(&image, &tail, Action::Resume, |h, e| {
            if let Event::Relocated {
                object,
                copy,
                logical,
                peer,
                original,
                failed: x,
                spare,
            } = e
            {
                let i = object - 4;
                assert!(!seen[i]);
                assert_eq!(
                    (copy, logical, peer, original, x),
                    (copies[i], ranks[i], peers[i], failed[i], failed[i])
                );
                assert_eq!(h.physical(original), spare);
                assert!(image.exact_page(spare).unwrap() == pages[i]);
                seen[i] = true;
            }
            if let Event::Written(block) = e {
                assert_eq!(block, 0);
                assert_eq!(seen, [true, true]);
            }
            e == Event::Synced
        })?;
        assert_eq!(seen, [true, true]);
        assert_eq!(moved.replacements.len(), 2);
        assert!(image.exact_page(0)? == pages[usize::from(rollback)]);
        let (image, h) = reopen(&image)?;
        assert_eq!(h, moved);
        let result = image.execute(&h, Action::Resume, |_, _| Ok(()))?;
        assert_eq!(result.outcome, if rollback { 2 } else { 1 });
        check(&job, &image.file, &result)?;
        println!(
            "growth_eio rollback={rollback} redo={} undo={}",
            ranks[0], ranks[1]
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn new_eio_inside_packet_with_fragmented_copies() -> Result<()> {
    let mut job = Job::new(64, 1, false)?;
    job.h.batch = 4;
    capacity(
        &mut job.h,
        job.projection.writes.iter().map(|r| r.1),
        job.projection.pairs.len(),
    );
    job.fixed = place(&mut job.h, job.fixed.params, &job.evidence)?;
    // Rotate the same physical regions differently. Logical REDO page
    // five lands in distinct runs, neither at base + 5.
    let mut physical = [0; 2];
    for (i, stream) in [3, 7].into_iter().enumerate() {
        let at = job
            .fixed
            .runs
            .iter()
            .position(|r| r.stream == stream)
            .unwrap();
        let r = job.fixed.runs.remove(at);
        let split = if i == 0 { 3 } else { 9 };
        assert!(r.len > split);
        physical[i] = r.physical + (5 + r.len - split) % r.len;
        job.fixed.runs.splice(
            at..at,
            [
                Run {
                    physical: r.physical + r.len - split,
                    len: split,
                    ..r
                },
                Run {
                    logical: split,
                    len: r.len - split,
                    ..r
                },
            ],
        );
    }
    let (mut image, start) = job.start()?;
    let ready = job.prepare(&image, &start)?;
    let [failed, peer] = physical;
    let source = image.exact_page(peer)?;
    assert!(image.exact_page(failed)? == source);
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fault = armed.clone();
    image.reads.inject = Some(Arc::new(move |x, n| {
        if fault.load(Ordering::SeqCst) && (x..x + n as u64).contains(&failed) {
            return Err(io::Error::from_raw_os_error(5));
        }
        Ok(())
    }));
    let failure = image
        .execute(&ready, Action::Resume, |s, e| {
            if s.applied == 1 && e == Event::Published {
                armed.store(true, Ordering::SeqCst);
            }
            Ok(())
        })
        .unwrap_err();
    assert!(failure.contains("reopen for recovery"), "{failure}");
    let (mut session, h) = reopen(&image)?;
    assert_eq!(
        (h.phase, h.applied, h.replacements.len()),
        (Phase::Applying, 1, 0)
    );
    fail(&mut session, &[failed]);
    let mut relocated = false;
    let verified = session.execute(&h, Action::StopVerified, |s, e| {
        if let Event::Relocated {
            logical,
            failed: x,
            peer: y,
            spare,
            ..
        } = e
        {
            assert_eq!((logical, x, y, s.applied), (5, failed, peer, 1));
            assert!(session.exact_page(spare)? == source);
            relocated = true;
        }
        Ok(())
    })?;
    assert!(relocated);
    let (image, _) = reopen(&session)?;
    let result = image.execute(&verified, Action::Rollback, |_, _| Ok(()))?;
    check(&job, &image.file, &result)
}

fn unchanged(image: &Image, h: &Header, reason: &str) -> Result<()> {
    let before = snapshot(&image.file, h.blocks, vec![])?;
    let error = image.execute(h, Action::Resume, |_, _| Ok(())).unwrap_err();
    assert!(error.contains(reason), "{error}");
    assert!(snapshot(&image.file, h.blocks, vec![])? == before);
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn exact_retry_and_spare_budget() -> Result<()> {
    let (job, mut image, h) = fixture(64, 1, false)?;
    let redo = address(&job, 3);
    for (errno, count, reason) in [(5, 2, "inconsistent EIO"), (110, 1, "journal read")] {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = hits.clone();
        image.reads.inject = Some(Arc::new(move |x, _| {
            if x == redo && seen.fetch_add(1, Ordering::SeqCst) < count {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok(())
        }));
        unchanged(&image, &h, reason)?;
        assert_eq!(hits.load(Ordering::SeqCst), if errno == 5 { 3 } else { 1 });
    }
    assert_eq!(h.fixed[4][1], 4);
    fail(&mut image, &[redo, redo + 1, redo + 2, redo + 3, redo + 4]);
    unchanged(&image, &h, "capacity exhausted")?;
    fail(&mut image, &[redo, address(&job, 7)]);
    unchanged(&image, &h, "EIO")?;
    // The only readable version has the wrong digest.
    let peer = address(&job, 7);
    let good = image.exact_page(peer + 1)?;
    fail(&mut image, &[redo + 1]);
    let mut bad = good;
    bad[0] ^= 1;
    image.file.write_all_at(&bad, (peer + 1) * BLOCK).unwrap();
    unchanged(&image, &h, "corrupt payload")?;
    image.file.write_all_at(&good, (peer + 1) * BLOCK).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    image.reads.inject = Some(Arc::new(move |x, n| {
        if x == redo && hits.fetch_add(1, Ordering::SeqCst) == 0 {
            assert!(n > 1);
            return Err(io::Error::from_raw_os_error(5));
        }
        Ok(())
    }));
    let mut warnings = 0;
    let verified = image.execute(&h, Action::StopVerified, |_, e| {
        if let Event::Transient(n) = e {
            warnings += n;
        }
        Ok(())
    })?;
    assert_eq!(warnings, 1);
    assert!(verified.replacements.is_empty());
    let result = image.execute(&verified, Action::Rollback, |_, _| Ok(()))?;
    check(&job, &image.file, &result)
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn interrupted_batch_and_held_cleanup() -> Result<()> {
    let (job, mut image, h) = fixture(64, 1, false)?;
    let base = h.fixed[4][0];
    let mut bad = [
        h.fixed[0][0],
        h.fixed[3][0],
        address(&job, 2),
        address(&job, 7) + 1,
    ];
    bad.sort_unstable();
    let expected = bad.map(|x| image.exact_page(x).unwrap());
    fail(&mut image, &bad);
    let staged = cut(&image, &h, Action::Resume, |_, e| e == Event::SpareSynced)?;
    assert_eq!(staged, h);
    for (i, page) in expected.iter().enumerate() {
        assert!(image.exact_page(base + i as u64)? == *page);
    }
    let (mut image, h) = reopen(&image)?;
    fail(&mut image, &bad);
    let single = cut(&image, &h, Action::Resume, |_, e| {
        e == Event::SpareFirstSlot
    })?;
    assert_eq!(single.replacements, [bad[0]]);
    assert!(image.select()?.missing.is_some());
    let (mut image, h) = reopen(&image)?;
    fail(&mut image, &bad);
    let mut mappings = Vec::new();
    let verified = image.execute(&h, Action::StopVerified, |s, event| {
        match event {
            Event::Mapping {
                original,
                spare,
                active: true,
            } => mappings.push((original, spare)),
            Event::Relocated {
                original,
                failed,
                spare,
                ..
            } => {
                assert_eq!(original, failed);
                assert_eq!(s.phase, Phase::Prepared);
                image.confirm(s)?;
                mappings.push((original, spare));
            }
            _ => {}
        }
        Ok(())
    })?;
    assert_eq!(verified.replacements, bad);
    assert_eq!(mappings, bad.into_iter().zip(base..).collect::<Vec<_>>());
    let failure = image
        .execute(&verified, Action::Resume, |_, _| Ok(()))
        .unwrap_err();
    assert!(failure.contains("cleanup held"), "{failure}");
    let (mut image, held) = reopen(&image)?;
    image.confirm(&held)?;
    assert_eq!(
        (held.phase, held.erased, held.outcome),
        (Phase::EraseBody, 0, 1)
    );
    // Body is readable again, but original fixed addresses are still bad.
    fail(&mut image, &[h.fixed[0][0]]);
    let failure = image
        .execute(&held, Action::Resume, |_, _| Ok(()))
        .unwrap_err();
    assert!(failure.contains("cleanup held"), "{failure}");
    let (image, held) = reopen(&image)?;
    assert_eq!(held.phase, Phase::EraseFixed);
    image.confirm(&held)?;
    let result = image.execute(&held, Action::Resume, |_, _| Ok(()))?;
    check(&job, &image.file, &result)
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn spare_failure_and_single_slot_recovery() -> Result<()> {
    let (job, mut image, h) = fixture(64, 1, false)?;
    let first = h.fixed[4][0];
    let original = address(&job, 4);
    let anchor = image.exact_page(original)?;
    fail(&mut image, &[original]);
    let error = image
        .execute(&h, Action::Resume, |_, e| {
            if e == Event::SpareSynced {
                let mut corrupt = anchor;
                corrupt[0] ^= 1;
                image.file.write_all_at(&corrupt, first * BLOCK).unwrap();
            }
            Ok(())
        })
        .unwrap_err();
    assert_eq!(error, "spare readback mismatch");
    image.confirm(&h)?;
    let moved = cut(&image, &h, Action::Resume, |_, e| {
        matches!(e, Event::Relocated { .. })
    })?;
    assert_eq!(moved.physical(original), first);
    let (mut image, observed) = reopen(&image)?;
    fail(&mut image, &[original, first]);
    let next = cut(&image, &observed, Action::Resume, |_, e| {
        e == Event::SpareFirstSlot
    })?;
    assert_eq!(next.replacements, [original, original]);
    assert_eq!(next.physical(original), first + 1);
    assert!(image.exact_page(first + 1)? == anchor);
    let (mut image, observed) = reopen(&image)?;
    fail(&mut image, &[original, first]);
    let mut history = Vec::new();
    let verified = image.execute(&observed, Action::StopVerified, |_, e| {
        if let Event::Mapping { spare, active, .. } = e {
            history.push((spare, active));
        }
        Ok(())
    })?;
    assert_eq!(history, [(first, false), (first + 1, true)]);
    assert_eq!(verified.replacements, next.replacements);
    fail(&mut image, &[first]);
    let error = image
        .execute(&verified, Action::Rollback, |_, _| Ok(()))
        .unwrap_err();
    assert!(error.contains("cleanup held"), "{error}");
    let (image, last) = reopen(&image)?;
    assert_eq!((last.phase, last.outcome), (Phase::EraseFixed, 2));
    let result = image.execute(&last, Action::Resume, |_, _| Ok(()))?;
    check(&job, &image.file, &result)
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn planning_and_terminal_map_relocation() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (mut image, h) = job.start()?;
    let x = h.fixed[0][0];
    fail(&mut image, &[x]);
    let ready = feed::resume(&image)?;
    assert_eq!(ready.replacements, [x]);
    let committed = cut(&image, &ready, Action::Resume, |s, e| {
        s.phase == Phase::Committed && e == Event::Published
    })?;
    let y = h.fixed[2][0];
    fail(&mut image, &[y]);
    let moved = cut(&image, &committed, Action::Resume, |_, e| {
        matches!(e, Event::Relocated { .. })
    })?;
    assert_eq!(
        (moved.phase, moved.outcome, moved.erased),
        (Phase::EraseBody, 1, 0)
    );
    assert_eq!(moved.replacements, [x, y]);
    let (image, observed) = reopen(&image)?;
    let result = image.execute(&observed, Action::Resume, |_, _| Ok(()))?;
    check(&job, &image.file, &result)
}

fn mirrored(path: &Path) -> Result<(Job, Image, Header)> {
    let mut job = Job::new(64, 1, false)?;
    job.h.batch = 4;
    capacity(
        &mut job.h,
        job.projection.writes.iter().map(|r| r.1),
        job.projection.pairs.len(),
    );
    job.fixed = place(&mut job.h, job.fixed.params, &job.evidence)?;
    let (file, h) = backup::source_image(&job)?;
    let image = Image::begin_reported(file, &h, &job.fixed, Some(path), |_| Ok(()))?;
    image.install(&h, &job.fixed)?;
    let planning = image.start_planning(&h)?;
    let ready = job.prepare(&image, &planning)?;
    Ok((job, image, ready))
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn relocation_during_apply_and_rollback_with_mirror() -> Result<()> {
    let path = Path::new("/tmp/mixed.eio");
    let (job, mut image, h) = mirrored(path)?;
    let file = image.file.try_clone().unwrap();
    let active = cut(&image, &h, Action::Resume, |s, e| {
        s.applied == 2 && matches!(e, Event::Written(_))
    })?;
    let x = address(&job, 3) + 2;
    let peer = address(&job, 7) + 2;
    // An unrelated readable page in the same stream has a hash error.
    let saved = image.exact_page(x + 1)?;
    let mut corrupt = saved;
    corrupt[0] ^= 1;
    file.write_all_at(&corrupt, (x + 1) * BLOCK).unwrap();
    fail(&mut image, &[x]);
    let one = cut(&image, &active, Action::Resume, |_, e| {
        e == Event::SpareFirstSlot
    })?;
    assert_eq!(
        (one.phase, one.applied, one.replacements.as_slice()),
        (Phase::Applying, 2, &[x][..])
    );
    let spare = h.fixed[4][0];
    assert!(image.exact_page(spare)? == image.exact_page(peer)?);
    drop(image);
    let (image, selected) = Image::resume_mirrored(&file, path)?;
    assert!(selected.missing.is_some());
    let mut degraded = false;
    let rollback = cut(&image, &one, Action::Rollback, |s, e| {
        if e == Event::Degraded {
            degraded = true;
        }
        s.phase == Phase::Rollback && e == Event::Synced
    })?;
    assert!(degraded);
    assert_eq!(rollback.frontier, 3);
    drop(image);
    let (mut image, selected) = Image::resume_mirrored(&file, path)?;
    let y = address(&job, 8);
    fail(&mut image, &[y]);
    let moved = cut(&image, &selected.header, Action::Resume, |_, e| {
        matches!(e,Event::Relocated{
        object:5,copy:1,logical:0,peer:p,failed:f,..} if p==address(&job,4)&& f==y)
    })?;
    assert_eq!(
        (moved.phase, moved.applied, moved.restored, moved.frontier),
        (Phase::Rollback, 2, 0, 3)
    );
    drop(image);
    // The mirror now follows both redirections. Restore just the
    // unrelated corrupt page; the retired originals are not destinations.
    let report = Image::repair_mirrored(&file, &moved, path)?;
    assert_eq!((report.fixed, report.streams), (0, 1));
    let (image, selected) = Image::resume_mirrored(&file, path)?;
    let result = image.execute(&selected.header, Action::Resume, |_, _| Ok(()))?;
    assert_eq!(result.outcome, 2);
    check(&job, &file, &result)
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn mirror_repair_with_live_windows() -> Result<()> {
    for (name, phase) in [
        ("/tmp/apply.eio", Phase::Applying),
        ("/tmp/rollback.eio", Phase::Rollback),
        ("/tmp/verified.eio", Phase::Verified),
    ] {
        let path = Path::new(name);
        let (job, image, h) = mirrored(path)?;
        let file = image.file.try_clone().unwrap();
        let input = reader::Prepared::open(&file, Audit::Ext4)?;
        let first = input.packet(0)?.undo_targets[0];
        let middle = input.packet(1)?.undo_targets[0];
        let frozen = input.packet(2)?.undo_targets[0];
        let stale = fs::read(path).unwrap();
        let mut active = if phase == Phase::Verified {
            image.execute(&h, Action::StopVerified, |_, _| Ok(()))?
        } else {
            let applied = cut(&image, &h, Action::Resume, |s, e| {
                s.applied == 2 && matches!(e, Event::Written(_))
            })?;
            file.write_all_at(&[0x73; 512], frozen * BLOCK + 512)
                .unwrap();
            applied
        };
        if phase == Phase::Rollback {
            active = cut(&image, &active, Action::Rollback, |_, e| {
                matches!(e, Event::Written(_))
            })?;
            file.write_all_at(&[0x83; 512], first * BLOCK + 512)
                .unwrap();
        }
        assert_eq!(active.phase, phase);
        drop(image);
        let healthy = snapshot(&file, h.blocks, vec![])?;
        for stream in [1, 3, 4, 5, 7, 8] {
            file.write_all_at(&[0xee; 4096], address(&job, stream) * BLOCK)
                .unwrap();
        }
        for [x, _] in h.fixed[..2].iter() {
            file.write_all_at(&[0; 4096], x * BLOCK).unwrap();
        }
        let damaged = snapshot(&file, h.blocks, vec![])?;
        let current = fs::read(path).unwrap();
        fs::write(path, stale).unwrap();
        assert!(Image::repair_mirrored(&file, &active, path).is_err());
        assert!(snapshot(&file, h.blocks, vec![])? == damaged);
        fs::write(path, current).unwrap();
        file.write_all_at(&[0x49; 4096], middle * BLOCK).unwrap();
        let wrong = snapshot(&file, h.blocks, vec![])?;
        let error = Image::repair_mirrored(&file, &active, path).unwrap_err();
        assert!(error.contains("differs from REDO"), "{error}");
        assert!(snapshot(&file, h.blocks, vec![])? == wrong);
        file.write_all_at(&healthy[middle as usize], middle * BLOCK)
            .unwrap();
        let (plain, _) = Image::from_snapshot(&file, Audit::Ext4)?;
        let estimate = plain.repair_from(
            &active,
            &crate::journal::v6::mirror::Mirror::inspect(path)?,
            true,
        )?;
        assert_eq!((estimate.fixed, estimate.streams), (2, 6));
        assert!(snapshot(&file, h.blocks, vec![])? == damaged);
        let report = Image::repair_mirrored(&file, &active, path)?;
        assert_eq!(estimate, report);
        assert_eq!((report.fixed, report.streams), (2, 6));
        assert!(snapshot(&file, h.blocks, vec![])? == healthy);
        let (session, selected) = Image::resume_mirrored(&file, path)?;
        assert_eq!(selected.header, active);
        let result = session.execute(&active, Action::Resume, |_, _| Ok(()))?;
        assert_eq!(result.outcome, if phase == Phase::Rollback { 2 } else { 1 });
        check(&job, &file, &result)?;
    }
    Ok(())
}
