// SPDX-License-Identifier: GPL-2.0-only
//! Two planner passes on one private image. The planner emits table pages
//! before PAIRS, whereas the journal must seal PAIRS before any ROWS.
use super::*;
use crate::sample::feed as sink;
pub(super) use pump::Outline;
use std::sync::Arc;

pub(super) fn resume(image: &Image) -> Result<Header> {
    let expected = image.select()?.header;
    let admitted = image.execute(
        &expected,
        reader::execute::Action::RecoverPlanning,
        |_, e| {
            eprintln!("planning recovery {e:?}");
            Ok(())
        },
    )?;
    let (session, selected, loaded) = image.recover_fixed()?;
    let h = selected.header;
    require(
        h == admitted && selected.missing.is_none(),
        "expected PLANNING",
    )?;
    let fixed = loaded.ok_or("missing planning dependencies")?.fixed;
    let outline = Outline::read(&session.file, &h, &fixed.params)?;
    require(
        outline.source(&session.file, &h, &fixed)? == h.source,
        "changed source",
    )?;
    outline.prepare(&session, &h, |_, _| Ok(()))
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn streamed_planner_matches_snapshot_after_cut() -> Result<()> {
    for (ipg, strategy, full) in [(64, 1, false), (896, 3, false), (512, 0, true)] {
        let job = Job::new(ipg, strategy, full)?;
        let (image, planning) = job.start()?;
        let mut bad = Outline::read(&image.file, &planning, &job.fixed.params)?;
        bad.rows[0].2[0] ^= 1;
        assert_eq!(
            bad.prepare(&image, &planning, |_, _| Ok(())).unwrap_err(),
            "planner page changed"
        );
        let current = image.select()?.header;
        assert_eq!(current.phase, Phase::Planning);
        if current.built != 0 {
            // PAIRS already bind the damaged first-pass digest, including
            // pages which the writer has never seen.
            assert_eq!(
                resume(&image).unwrap_err(),
                "projection does not reproduce sealed prefix"
            );
            assert_eq!(image.select()?.header, current);
        }
        drop(image);
        let (image, planning) = job.start()?;
        let input = Outline::read(&image.file, &planning, &job.fixed.params)?;
        let cut = input.prepare(&image, &planning, |step, h| {
            if step == Step::Sealed && h.writes > 0 {
                Err("power cut".into())
            } else {
                Ok(())
            }
        });
        assert_eq!(cut.unwrap_err(), "power cut");
        let sealed = image.select()?.header;
        assert!(sealed.writes > 0 && sealed.writes < job.projection.writes.len() as u64);
        reader::stream::WALKS.take();
        let ready = resume(&image)?;
        assert_eq!(reader::stream::WALKS.take().0, 1);
        // A fresh two-search run must produce the same wire image,
        // including both copies and the alternating X pages.
        let (control, initial) = job.start()?;
        let recompute = Outline::read(&control.file, &initial, &job.fixed.params)?;
        let reference = recompute.prepare_mode(&control, &initial, false, |_, _| Ok(()))?;
        assert_eq!(ready, reference);
        for run in reserved(&ready, &job.fixed) {
            for n in run {
                let mut a = [0; 4096];
                let mut b = [0; 4096];
                control.file.read_exact_at(&mut a, n * BLOCK).unwrap();
                image.file.read_exact_at(&mut b, n * BLOCK).unwrap();
                assert!(a == b, "replay changed journal block {n}");
            }
        }
        drop(control);
        assert_eq!(reader::stream::WALKS.take().0, 1);
        replay(&job, &image, ready)?;
        // Replay independently opens both a snapshot and the streaming reader.
        assert_eq!(reader::stream::WALKS.take().0, 1);
    }
    Ok(())
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn replay_rejects_substitutions_before_emitting_pages() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (image, h) = job.start()?;
    let params = &job.fixed.params;
    let input = Outline::read(&image.file, &h, params)?;
    let attempt = |pairs, assignment| {
        let replay = sink::Replay {
            pairs: Arc::new(pairs),
            assignment,
        };
        let reject = Box::new(|_, _, _: &Page| panic!("emitted unchecked page"));
        sink::run(Some(reject), Some(replay), || {
            project(&image.file, &h, params)
        })
        .err()
        .expect("accepted substituted assignment")
    };
    let mut wrong = input.pairs.clone();
    let (first, rest) = wrong.split_first_mut().unwrap();
    // Still a bijection with the same mandatory moves. A range check
    // or a count alone would accept this permutation.
    std::mem::swap(&mut first.1, &mut rest[0].1);
    assert_eq!(
        attempt(wrong, input.assignment),
        "planner assignment changed"
    );
    let mut wrong = input.pairs.clone();
    wrong.push((u32::MAX, 11));
    assert_eq!(attempt(wrong, input.assignment), "unmatched replay source");
    let mut wrong = input.pairs.clone();
    wrong.swap(0, 1);
    assert_eq!(attempt(wrong, input.assignment), "invalid replay source");
    let mut wrong = input.pairs.clone();
    wrong[1].1 = wrong[0].1;
    assert_eq!(attempt(wrong, input.assignment), "duplicate target inode");
    let mut stale = input.assignment;
    stale.hybrid_score = Some(0);
    assert_eq!(
        attempt(input.pairs.clone(), stale),
        "replay policy mismatch"
    );
    image.confirm(&h)?;
    let ready = input.prepare(&image, &h, |_, _| Ok(()))?;
    assert_eq!([ready.source, ready.target], job.evidence.roots);
    Ok(())
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn late_disagreement_keeps_planning() -> Result<()> {
    let job = Job::new(512, 0, true)?;
    for fault in [
        "planner moves changed",
        "truncated planner output",
        "incomplete planning index",
        "journal packet readback mismatch",
    ] {
        let (image, h) = job.start()?;
        let mut outline = Outline::read(&image.file, &h, &job.fixed.params)?;
        match fault {
            "planner moves changed" => assert!(outline.pairs.pop().is_some()),
            "truncated planner output" => outline.rows.push(outline.rows[0]),
            _ => (),
        }
        let error = outline
            .prepare_mode(
                &image,
                &h,
                fault != "planner moves changed",
                |step, current| {
                    if step == Step::Audit {
                        let (stream, offset) = match fault {
                            "journal packet readback mismatch" => (0, current.built % 2),
                            "incomplete planning index" => (2, 0),
                            _ => panic!("planner disagreement escaped early checks"),
                        };
                        let run = job.fixed.runs.iter().find(|r| r.stream == stream).unwrap();
                        image
                            .file
                            .write_all_at(b"!", (run.physical + offset) * BLOCK)
                            .unwrap();
                    }
                    Ok(())
                },
            )
            .unwrap_err();
        assert_eq!(error, fault);
        let latest = image.select()?.header;
        assert_eq!(latest.phase, Phase::Planning);
        assert!(latest.writes > 0);
        assert_eq!(latest.plan, ZERO);
    }
    Ok(())
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn publication_requires_every_copy_and_the_original_source() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (image, planning) = job.start()?;
    let input = Outline::read(&image.file, &planning, &job.fixed.params)?;
    let digest = input.digest()?;
    let data: u64 = tool(&image.file, "debugfs", &["-R", "bmap /alias 0"])
        .trim()
        .parse()
        .unwrap();
    assert!(data != 0 && input.rows.iter().all(|r| r.0 != data));
    // Keep a single sealed input. Restore each byte after checking the
    // exact failure, so faults in earlier dependencies cannot mask later ones.
    let cut = input.prepare(&image, &planning, |step, _| {
        if step == Step::Audit {
            Err("before publication".into())
        } else {
            Ok(())
        }
    });
    assert_eq!(cut.unwrap_err(), "before publication");
    let h = image.select()?.header;
    assert_eq!(h.phase, Phase::Planning);
    assert!(h.moves > 0 && h.undo > 0);
    let store = Store {
        image: &image,
        fixed: &job.fixed,
    };
    let mut prefix = Prefix {
        lengths: std::array::from_fn(|i| h.streams[i + 1].sealed),
        moves: h.moves,
        packets: h.packets,
        built: h.built,
        ..Prefix::default()
    };
    for (i, root) in prefix.roots.iter_mut().enumerate() {
        let mut page = [0; 4096];
        for j in 0..prefix.lengths[i] {
            store.read_sealed(&h, i + 1, 0, j, std::slice::from_mut(&mut page))?;
            *root = codec::link(&h, i, j, *root, &page)?;
        }
    }
    assert_eq!(prefix.point(&h, digest)?.1, h.checkpoint);
    let attempt = |hash| {
        image
            .publish_projection(&h, Target::Projection(hash), &prefix)
            .unwrap_err()
    };
    let mut changed = digest;
    changed[0] ^= 1;
    assert_eq!(attempt(changed), "no complete authenticated index");
    assert_eq!(
        image
            .publish_projection(&h, Target::Projection(digest), &Prefix::default())
            .unwrap_err(),
        "sealed plan root mismatch"
    );
    let fault = |block: u64, reason: &str| -> Result<()> {
        let mut byte = [0];
        let offset = block * BLOCK;
        image.file.read_exact_at(&mut byte, offset).unwrap();
        image.file.write_all_at(&[byte[0] ^ 1], offset).unwrap();
        reader::stream::WALKS.take();
        assert_eq!(attempt(digest), reason, "block {block}");
        assert_eq!(reader::stream::WALKS.take().0, usize::from(block == data));
        image.confirm(&h)?;
        image.file.write_all_at(&byte, offset).unwrap();
        Ok(())
    };
    for [block, _] in &h.fixed[..4] {
        fault(*block, "need both copies")?;
    }
    for id in 1..=8 {
        let run = job.fixed.runs.iter().find(|r| r.stream == id).unwrap();
        let reason = match id {
            1 | 2 | 5 | 6 => "incomplete planning index",
            _ => "incomplete plan redundancy",
        };
        fault(run.physical + run.len - 1, reason)?;
    }
    fault(0, "protected source differs from UNDO")?;
    fault(data, "planning manifest mismatch")?;
    // Successful publication from the very same restored bytes.
    let ready = image.publish_projection(&h, Target::Projection(digest), &prefix)?;
    assert_eq!(ready.phase, Phase::Prepared);
    assert_eq!([ready.source, ready.target], job.evidence.roots);
    Ok(())
}
