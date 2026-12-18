// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::journal::v6::boundary::{self, Receipt, Status};
use crate::journal::v6::mirror::Mirror;
use std::{fs, path::Path};

const FRAME: usize = 48 + 4096 + 32;

pub(super) fn source_image(job: &Job) -> Result<(File, Header)> {
    let h = job.fixed.bind(job.h.clone())?;
    job.evidence.check_space(&h, &job.fixed)?;
    let file = Image::blank(h.bytes)?;
    file.write_all_at(job.disk.as_flattened(), 0).unwrap();
    Ok((file, h))
}

fn check(
    file: &File,
    h: &Header,
    receipt: Option<&Receipt>,
    path: Option<&Path>,
) -> Result<Status> {
    boundary::check(file, h.operation, h.command, h.binding, receipt, path)
}

fn finish(
    file: &File,
    h: &Header,
    r: Option<&Receipt>,
    path: Option<&Path>,
) -> Result<(Status, Option<u64>)> {
    boundary::erase(
        file,
        &crate::journal::v6::slots::Access::Anonymous,
        boundary::Edge::Last,
        (h.operation, h.command),
        h.binding,
        r,
        path,
    )
}

fn cancel_first(
    file: &File,
    h: &Header,
    receipt: Option<&Receipt>,
    mirror: Option<&Path>,
) -> Result<(Status, Option<u64>)> {
    boundary::erase(
        file,
        &crate::journal::v6::slots::Access::Anonymous,
        boundary::Edge::First,
        (h.operation, h.command),
        h.binding,
        receipt,
        mirror,
    )
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn start_receipt_and_first_sector() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (file, h) = source_image(&job)?;
    let path = Path::new("/tmp/start.mirror");
    let mut saved = None;
    let begin = |path, report| {
        Image::begin_reported(file.try_clone().unwrap(), &h, &job.fixed, path, report)
    };
    assert!(
        begin(Some(path), |r: &Receipt| {
            saved = Some(r.clone());
            Err("stop before first slot".into())
        })
        .is_err()
    );
    let r = saved.unwrap();
    assert!(snapshot(&file, h.blocks, vec![])? == job.disk);
    assert_eq!(check(&file, &h, Some(&r), None)?, Status::Start);
    assert_eq!(check(&file, &h, None, Some(path))?, Status::Start);
    assert_eq!(check(&file, &h, Some(&r), Some(path))?, Status::Start);
    let mut bad = r.clone();
    bad.0[1][100] ^= 1;
    assert!(check(&file, &h, Some(&bad), None).is_err());
    assert!(check(&file, &h, Some(&bad), Some(path)).is_err());
    assert!(boundary::check(&file, h.operation, h.command, ZERO, Some(&r), None).is_err());
    for unavailable in [path, Path::new("/tmp/missing/path")] {
        assert!(
            Image::begin_reported(
                file.try_clone().unwrap(),
                &h,
                &job.fixed,
                Some(unavailable),
                |_| Ok(())
            )
            .is_err()
        );
        assert!(snapshot(&file, h.blocks, vec![])? == job.disk);
    }
    let lost = Path::new("/tmp/lost.mirror");
    let stopped = Image::begin_reported(
        file.try_clone().unwrap(),
        &h,
        &job.fixed,
        Some(lost),
        |_| {
            fs::rename(lost, "/tmp/lost-moved").unwrap();
            Ok(())
        },
    );
    assert!(stopped.is_err());
    assert!(snapshot(&file, h.blocks, vec![])? == job.disk);
    let pos = (h.slots[0] + 1) * BLOCK;
    let page = h.encode()?;
    file.write_all_at(&page[..512], pos).unwrap();
    assert_eq!(check(&file, &h, Some(&r), Some(path))?, Status::TornFirst);
    assert_eq!(
        finish(&file, &h, Some(&r), None).unwrap_err(),
        "finish-boundary requires RELEASE"
    );
    assert_eq!(check(&file, &h, Some(&r), None)?, Status::TornFirst);
    assert!(Image::from_snapshot(&file, Audit::Ext4).is_err());
    file.write_all_at(&page, pos).unwrap();
    assert!(check(&file, &h, Some(&r), Some(path)).is_err());
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn cancel_torn_init_with_nonzero_free_space() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (file, h) = source_image(&job)?;
    let [a, b] = h.slots;
    let first = a + 1;
    let path = Path::new("/tmp/before-init.mirror");
    let put = |x, p: &Page| file.write_all_at(p, x * BLOCK).unwrap();
    let disk = || tool(&file, "sha256sum", &[]);
    // Use distinct nonzero bytes in every old sector and adjacent slot.
    let old = std::array::from_fn(|i| 0x40 + (i / 512) as u8);
    put(first, &old);
    let others = [(a, 17), (b, 23), (b + 1, 42)];
    for (x, byte) in others {
        put(x, &[byte; 4096]);
    }
    let original = disk();
    let mut saved = None;
    let stopped =
        Image::begin_reported(file.try_clone().unwrap(), &h, &job.fixed, Some(path), |r| {
            saved = Some(r.clone());
            Err("before INIT".into())
        });
    assert_eq!(stopped.err().unwrap(), "before INIT");
    let r = saved.unwrap();
    let mirror = fs::read(path).unwrap();
    assert!(cancel_first(&file, &h, Some(&r), Some(path)).is_err());
    assert_eq!(disk(), original);
    let reject = |r: &Receipt| {
        let before = disk();
        let err = cancel_first(&file, &h, Some(r), None).unwrap_err();
        assert_eq!(disk(), before, "{err}");
        err
    };
    let init = h.encode()?;
    put(first, &init);
    assert!(reject(&r).contains("journal signature"));
    let mut partial = old;
    partial[..512].copy_from_slice(&init[..512]);
    partial[3072..3584].copy_from_slice(&init[3072..3584]);
    for i in [0, 8, 32, 480, 511] {
        let mut bad = partial;
        bad[i] ^= 1;
        put(first, &bad);
        reject(&r);
    }
    let mut no_prefix = partial;
    no_prefix[..512].fill(0);
    put(first, &no_prefix);
    assert!(reject(&r).contains("unrecognized INIT residue"));
    put(first, &partial);
    put(b + 1, &init);
    assert!(reject(&r).contains("journal signature"));
    put(b + 1, &[42; 4096]);
    let mut wrong = h.clone();
    wrong.source[0] ^= 1;
    let wrong_r = Receipt::new(&wrong, &job.fixed)?;
    let before = disk();
    assert_eq!(
        cancel_first(&file, &h, Some(&wrong_r), Some(path)).unwrap_err(),
        "boundary references differ"
    );
    assert_eq!(disk(), before);
    let mut wrong_partial = partial;
    wrong_partial[..512].copy_from_slice(&wrong.encode()?[..512]);
    put(first, &wrong_partial);
    assert_eq!(reject(&wrong_r), "boundary manifest");
    put(first, &[0; 4096]);
    let clean = disk();
    for (receipt, mirror) in [(Some(&r), None), (None, Some(path)), (Some(&r), Some(path))] {
        put(first, &partial);
        assert_eq!(check(&file, &h, receipt, mirror)?, Status::TornFirst);
        assert_eq!(
            cancel_first(&file, &h, receipt, mirror)?,
            (Status::Start, Some(first))
        );
        assert_eq!(disk(), clean);
        assert_eq!(
            cancel_first(&file, &h, receipt, mirror)?,
            (Status::Start, None)
        );
        assert_eq!(disk(), clean);
        // An arbitrary suffix, including a partially scrubbed one, is allowed.
        partial[512..].fill(if mirror.is_none() { 0x9d } else { 0 });
    }
    assert_eq!(fs::read(path).unwrap(), mirror);
    check_files(&file);
    // A matching INIT prefix alone cannot authorize erasing an allocated
    // block. Make the bitmap disagree with the receipt in this lab copy.
    put(first, &partial);
    let bitmap = || tool(&file, "debugfs", &["-R", &format!("testb {first}")]);
    assert!(bitmap().contains("not in use"));
    tool(&file, "debugfs", &["-w", "-R", &format!("setb {first}")]);
    assert!(bitmap().contains("marked in use"));
    reject(&r);
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn exact_repair_and_nonsticky_option() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (file, h) = source_image(&job)?;
    let path = Path::new("/tmp/repair.mirror");
    let image = Image::begin_reported(
        file.try_clone().unwrap(),
        &h,
        &job.fixed,
        Some(path),
        |_| Ok(()),
    )?;
    image.install(&h, &job.fixed)?;
    let planning = image.start_planning(&h)?;
    drop(image);
    let stale = fs::read(path).unwrap();
    let (plain, _) = Image::from_snapshot(&file, Audit::Ext4)?;
    let ready = job.prepare(&plain, &planning)?;
    assert!(fs::read(path).unwrap() == stale);
    {
        let m = Mirror::inspect(path)?;
        let selected = plain.select()?;
        let cmp = m.compare(Some(&selected));
        assert_eq!((cmp.relation, cmp.event), ("behind", "pair"));
        assert_eq!(cmp.pair_seq, Some(planning.seq));
        assert_eq!(*cmp.header, planning);
        assert!(plain.repair_from(&ready, &m, true).is_err());
    }
    assert!(Image::repair_mirrored(&file, &ready, path).is_err());
    let (caught, selected) = Image::resume_mirrored(&file, path)?;
    assert_eq!(selected.header, ready);
    assert!(Image::resume_mirrored(&file, path).is_err());
    drop(caught);
    let complete = fs::read(path).unwrap();
    let expected = snapshot(&file, h.blocks, vec![])?;
    for [start, _] in h.fixed[..4].iter() {
        file.write_all_at(&[7; 4096], start * BLOCK).unwrap();
    }
    for run in &job.fixed.runs {
        if run.stream > 0 {
            file.write_all_at(&[9; 4096], run.physical * BLOCK).unwrap();
        }
    }
    let damaged = snapshot(&file, h.blocks, vec![])?;
    let mut corrupt = complete.clone();
    let n = corrupt.len();
    corrupt[n - 5000] ^= 1;
    // Rewrite both envelope digests. Only the independent ROWS/version
    // check against the volume's authenticated plan can catch this.
    let mut forged = corrupt.clone();
    let sealed = ready.streams[1..]
        .iter()
        .map(|s| s.sealed as usize)
        .sum::<usize>();
    let pair = n - FRAME;
    let start = pair - FRAME - sealed * 4096;
    let digest = crate::ffi::try_sha256(&forged[start..pair - 32])?;
    forged[pair - 32..pair].copy_from_slice(&digest);
    forged[pair + 16..pair + 48].copy_from_slice(&digest);
    let digest = crate::ffi::try_sha256(&forged[pair..n - 32])?;
    forged[n - 32..].copy_from_slice(&digest);
    fs::write(path, &forged).unwrap();
    let error = Image::repair_mirrored(&file, &ready, path).unwrap_err();
    assert!(error.contains("corrupt payload"), "{error}");
    assert!(snapshot(&file, h.blocks, vec![])? == damaged);
    for invalid in [&stale[..], &complete[..n - 1], &corrupt[..]] {
        fs::write(path, invalid).unwrap();
        assert!(Image::repair_mirrored(&file, &ready, path).is_err());
        assert!(snapshot(&file, h.blocks, vec![])? == damaged);
    }
    fs::write(path, &complete).unwrap();
    {
        let m = Mirror::inspect(path)?;
        let mut selected = plain.select()?;
        assert_eq!(m.compare(None).relation, "no_header");
        assert_eq!(m.compare(Some(&selected)).relation, "exact");
        selected.missing = Some(0);
        assert_eq!(m.compare(Some(&selected)).relation, "incomplete_pair");
        selected.missing = None;
        selected.header.published += 1;
        assert_eq!(m.compare(Some(&selected)).relation, "conflict");
        selected.header.operation[0] ^= 1;
        assert_eq!(m.compare(Some(&selected)).relation, "foreign");
        selected.header = planning;
        assert_eq!(m.compare(Some(&selected)).relation, "ahead");
        let estimate = plain.repair_from(&ready, &m, true)?;
        assert_eq!((estimate.fixed, estimate.streams), (4, 8));
        assert!(snapshot(&file, h.blocks, vec![])? == damaged);
        assert!(fs::read(path).unwrap() == complete);
    }
    let fixed = Image::repair_mirrored(&file, &ready, path)?;
    assert_eq!((fixed.fixed, fixed.streams), (4, 8));
    assert!(snapshot(&file, h.blocks, vec![])? == expected);
    plain.confirm(&ready)?;
    replay(&job, &plain, ready)
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn interrupted_confirmation_and_stale_same_plan() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (file, h) = source_image(&job)?;
    let path = Path::new("/tmp/progress.mirror");
    let image = Image::begin_reported(
        file.try_clone().unwrap(),
        &h,
        &job.fixed,
        Some(path),
        |_| Ok(()),
    )?;
    image.install(&h, &job.fixed)?;
    let planning = image.start_planning(&h)?;
    let ready = job.prepare(&image, &planning)?;
    image.check_mirror(&ready)?;
    drop(image);
    let complete = fs::read(path).unwrap();
    // Crash after PLAN at each point before the confirming PAIR.
    let cut = complete.len() - FRAME;
    fs::write(path, &complete[..cut]).unwrap();
    let (plain, _) = Image::from_snapshot(&file, Audit::Ext4)?;
    let slot = (ready.seq % 2) as usize;
    // Neither PREPARED slot survived. Repeat the final PLANNING audit.
    for i in [slot, slot + 2] {
        plain.store(i, &[0; 4096])?;
    }
    let (pending, selected) = Image::resume_mirrored(&file, path)?;
    assert_eq!(selected.header.phase, Phase::Planning);
    assert!(Image::repair_mirrored(&file, &ready, path).is_err());
    assert_eq!(job.prepare(&pending, &selected.header)?, ready);
    drop(pending);
    assert!(fs::read(path).unwrap() == complete);
    fs::write(path, &complete[..cut]).unwrap();
    // Disk already paired, still no PAIR in the mirror.
    {
        let m = Mirror::inspect(path)?;
        let cmp = m.compare(Some(&plain.select()?));
        assert_eq!((cmp.relation, cmp.event), ("unconfirmed", "plan"));
        assert_eq!(cmp.header, &ready);
        assert!(cmp.pair_seq.unwrap() < ready.seq);
        assert!(plain.repair_from(&ready, &m, true).is_err());
    }
    assert!(Image::repair_mirrored(&file, &ready, path).is_err());
    drop(Image::resume_mirrored(&file, path)?);
    assert!(fs::read(path).unwrap() == complete);
    fs::write(path, &complete[..cut]).unwrap();
    // One surviving slot. Only repair of the pair may advance the mirror.
    plain.store(slot, &[0; 4096])?;
    assert!(Image::repair_mirrored(&file, &ready, path).is_err());
    let (resumed, selected) = Image::resume_mirrored(&file, path)?;
    assert_eq!(selected.missing, Some(slot));
    assert_eq!(fs::metadata(path).unwrap().len(), cut as u64);
    resumed.repair(&ready)?;
    assert!(fs::read(path).unwrap() == complete);
    // The same plan with a newer redirect is not the same header.
    let mut moved = ready.successor(Phase::Prepared)?;
    let x = job
        .fixed
        .runs
        .iter()
        .find(|r| r.stream == 3)
        .unwrap()
        .physical;
    moved.replacements.push(x);
    let mut data = [0; 4096];
    file.read_exact_at(&mut data, x * BLOCK).unwrap();
    let spare = h.fixed[4][0];
    file.write_all_at(&data, spare * BLOCK).unwrap();
    resumed.publish(&moved)?;
    drop(resumed);
    let updated = fs::read(path).unwrap();
    fs::write(path, &complete).unwrap();
    file.write_all_at(&[3; 4096], x * BLOCK).unwrap();
    file.write_all_at(&[5; 4096], spare * BLOCK).unwrap();
    assert!(Image::repair_mirrored(&file, &moved, path).is_err());
    file.read_exact_at(&mut data, spare * BLOCK).unwrap();
    assert!(data == [5; 4096]);
    fs::write(path, updated).unwrap();
    assert_eq!(Image::repair_mirrored(&file, &moved, path)?.streams, 1);
    file.read_exact_at(&mut data, x * BLOCK).unwrap();
    assert!(data == [3; 4096]);
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn cancellation_and_finish_receipt() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (file, h) = source_image(&job)?;
    let path = Path::new("/tmp/finish.mirror");
    let image = Image::begin_reported(
        file.try_clone().unwrap(),
        &h,
        &job.fixed,
        Some(path),
        |_| Ok(()),
    )?;
    image.install(&h, &job.fixed)?;
    let planning = image.start_planning(&h)?;
    fs::rename(path, "/tmp/displaced").unwrap();
    let cancelled = planning.successor(Phase::Cancelled)?;
    assert!(image.publish(&cancelled).is_err());
    image.confirm(&planning)?;
    drop(image);
    fs::rename("/tmp/displaced", path).unwrap();
    let (image, _) = Image::resume_mirrored(&file, path)?;
    image.publish(&cancelled)?;
    let body = cancelled.successor(Phase::EraseBody)?;
    image.publish(&body)?;
    // Simulate the eraser. Only X was granted in this run.
    let x = job.fixed.runs[0].physical;
    let untouched = job.fixed.runs[1].physical;
    file.write_all_at(&[7; 4096], untouched * BLOCK).unwrap();
    file.write_all_at(&[0; 8192], x * BLOCK).unwrap();
    let mut done = body.successor(Phase::EraseBody)?;
    done.erased = body.authorized();
    image.publish(&done)?;
    let fixed = done.successor(Phase::EraseFixed)?;
    image.publish(&fixed)?;
    for [addr, len] in h.fixed {
        file.write_all_at(&vec![0; (len * BLOCK) as usize], addr * BLOCK)
            .unwrap();
    }
    let release = fixed.successor(Phase::Release)?;
    image.publish(&release)?;
    assert!(
        image
            .report_release(&release, &job.fixed, |_| Ok(()))
            .is_err()
    );
    let parity = (release.seq % 2) as usize;
    for i in [0, 2] {
        image.store(i + (1 - parity), &[0; 4096])?;
    }
    let mut saved = None;
    image.report_release(&release, &job.fixed, |r| {
        saved = Some(r.clone());
        Ok(())
    })?;
    for i in [0, 2] {
        image.store(i + parity, &[0; 4096])?;
    }
    drop(image);
    let r = saved.unwrap();
    assert_eq!(check(&file, &h, Some(&r), Some(path))?, Status::Finish(3));
    for n in 1..r.0.len() {
        let truncated = Receipt(r.0[..n].to_vec());
        assert!(check(&file, &h, Some(&truncated), None).is_err());
    }
    assert_eq!(check(&file, &h, None, Some(path))?, Status::Finish(3));
    for addr in [x, h.fixed[4][0], h.slots[1]] {
        file.write_all_at(&[1], addr * BLOCK).unwrap();
        assert!(check(&file, &h, Some(&r), None).is_err());
        file.write_all_at(&[0], addr * BLOCK).unwrap();
    }
    let last = release.slots[1] + release.seq % 2;
    let compact = Receipt::compact(&release)?;
    let hash = || tool(&file, "sha256sum", &[]);
    let clean = hash();
    let put = |n, p: &Page| file.write_all_at(p, n * BLOCK).unwrap();
    let mut tail = release.encode()?;
    tail[..512].fill(0);
    let reject = |receipt: &Receipt, mirror: Option<&Path>| {
        let before = hash();
        let err = finish(&file, &release, Some(receipt), mirror).unwrap_err();
        assert_eq!(before, hash(), "{err}");
        err
    };
    put(release.slots[0] + release.seq % 2, &tail);
    assert!(reject(&r, None).contains("unexpected boundary slot"));
    put(release.slots[0] + release.seq % 2, &[0; 4096]);
    put(last, &release.encode()?);
    assert!(reject(&r, None).contains("journal signature"));
    for i in [512, 4064, 4095] {
        let mut corrupt = tail;
        corrupt[i] ^= 1;
        put(last, &corrupt);
        assert!(reject(&compact, None).contains("unrecognized RELEASE"));
    }
    put(last, &tail);
    let mut mismatched = release.clone();
    mismatched.source[0] ^= 1;
    let wrong = Receipt::compact(&mismatched)?;
    assert!(reject(&wrong, Some(path)).contains("references differ"));
    assert!(reject(&wrong, None).contains("unrecognized RELEASE"));
    let mut wrong_tail = mismatched.encode()?;
    wrong_tail[..512].fill(0);
    put(last, &wrong_tail);
    assert_eq!(reject(&wrong, None), "boundary manifest");
    // Even a matching digest and manifest cannot authorize an occupied
    // reservation. The short receipt has no external MAP to consult.
    let mut occupied = release.clone();
    let data: u64 = tool(&file, "debugfs", &["-R", "blocks /alias"])
        .trim()
        .parse()
        .unwrap();
    for block in [1, data] {
        assert!(job.evidence.occupied[block as usize]);
        occupied.fixed[2][0] = block;
        let mut occupied_tail = occupied.encode()?;
        occupied_tail[..512].fill(0);
        put(last, &occupied_tail);
        // Metadata may already be needed while reading the allocation map.
        let err = reject(&Receipt::compact(&occupied)?, None);
        assert!(
            matches!(
                err.as_str(),
                "ext4 read outside projection" | "occupied journal or exclusion"
            ),
            "{err}"
        );
    }
    put(last, &tail);
    let foreign = image::Grid::Thirds.positions(h.blocks).next().unwrap();
    let mut old = [0; 4096];
    file.read_exact_at(&mut old, foreign * BLOCK).unwrap();
    file.write_all_at(b"E4GRJNL5", foreign * BLOCK).unwrap();
    assert!(reject(&compact, None).contains("journal signature"));
    put(foreign, &old);
    for (n, reference) in [(x, &r), (h.fixed[4][0], &compact)] {
        put(n, &[1; 4096]);
        assert!(reject(reference, None).contains("boundary residue"));
        put(n, &[0; 4096]);
    }
    assert_eq!(
        finish(&file, &h, Some(&r), None)?,
        (Status::Finish(3), Some(last))
    );
    assert_eq!(clean, hash());
    put(last, &tail);
    assert_eq!(
        finish(&file, &h, None, Some(path))?,
        (Status::Finish(3), Some(last))
    );
    assert_eq!(clean, hash());
    assert_eq!(
        finish(&file, &h, Some(&compact), Some(path))?,
        (Status::Finish(3), None)
    );
    assert_eq!(clean, hash());
    Ok(())
}

#[test]
#[ignore = "requires tests/journal-v6.sh"]
fn decision_and_final_manifest() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    for (name, rollback, outcome) in [
        ("/tmp/commit.mirror", false, 1),
        ("/tmp/rollback.mirror", true, 2),
    ] {
        let path = Path::new(name);
        let (file, h) = source_image(&job)?;
        let image = Image::begin_reported(
            file.try_clone().unwrap(),
            &h,
            &job.fixed,
            Some(path),
            |_| Ok(()),
        )?;
        image.install(&h, &job.fixed)?;
        let planning = image.start_planning(&h)?;
        let ready = job.prepare(&image, &planning)?;
        use reader::execute::{Action, Event};
        let verified = image.execute(&ready, Action::StopVerified, |_, _| Ok(()))?;
        assert_eq!(verified.phase, Phase::Verified);
        drop(image);
        let (image, selected) = Image::resume_mirrored(&file, path)?;
        assert_eq!(selected.header, verified);
        let action = if rollback {
            Action::Rollback
        } else {
            Action::Resume
        };
        let result = image.execute(&verified, action, |h, event| {
            if event == Event::Removed((h.seq % 2) as usize) {
                return Err("cut last pair".into());
            }
            Ok(())
        });
        assert_eq!(result.unwrap_err(), "cut last pair");
        drop(image);
        let (image, selected) = Image::resume_mirrored(&file, path)?;
        assert!(selected.missing.is_some());
        let release = image.execute(&selected.header, Action::Resume, |_, _| Ok(()))?;
        assert_eq!(release.outcome, outcome);
        drop(image);
        assert_eq!(check(&file, &h, None, Some(path))?, Status::Finish(outcome));
        let last = release.slots[1] + release.seq % 2;
        let mut tail = release.encode()?;
        tail[..3584].fill(0);
        file.write_all_at(&tail, last * BLOCK).unwrap();
        let compact = Receipt::compact(&release)?;
        let status = if rollback {
            Status::Finish(outcome)
        } else {
            Status::FinishFixedOnly(outcome)
        };
        assert_eq!(
            finish(&file, &h, Some(&compact), rollback.then_some(path))?,
            (status, Some(last))
        );
        assert_eq!(check(&file, &h, None, Some(path))?, Status::Finish(outcome));
        check_files(&file);
        // The mirror alone must not excuse a changed filesystem.
        file.write_all_at(&[0; 4096], 0).unwrap();
        assert!(check(&file, &h, None, Some(path)).is_err());
    }
    Ok(())
}
