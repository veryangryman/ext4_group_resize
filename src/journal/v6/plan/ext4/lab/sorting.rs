// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use sort::{Event, Input, prepare_sorted};

fn sorted_job() -> Result<Job> {
    let mut job = Job::new(64, 1, false)?;
    // One small initial run, two directory pages and two alternating roots.
    assert!((3..=512).contains(&job.projection.pairs.len()));
    let mut params = job.fixed.params;
    params.scratch = 1;
    params.saved = 2;
    job.h.streams[0].cap = 5;
    job.fixed = place(&mut job.h, params, &job.evidence)?;
    Ok(job)
}

fn run(job: &Job, image: &Image, h: &Header, stop: Option<Event>) -> Result<Header> {
    let pairs = &job.projection.pairs;
    let changes = job.projection.writes.iter().map(|(n, protected, page)| {
        Ok(Change {
            block: *n as u64,
            protected: *protected,
            page: page.clone(),
        })
    });
    prepare_sorted(
        image,
        h,
        job.evidence.roots[1],
        Input {
            len: pairs.len(),
            get: &|i| Ok(pairs[pairs.len() - 1 - i]),
        },
        changes,
        |event, _| require(Some(event) != stop, "cut"),
    )
}

fn interrupt(job: &Job, image: &Image, h: &Header, stop: Event) -> Result<Header> {
    assert_eq!(run(job, image, h, Some(stop)).unwrap_err(), "cut");
    Ok(image.select()?.header)
}

fn flip(image: &Image, block: u64) {
    let offset = block * BLOCK + 3;
    let mut byte = [0];
    image.file.read_exact_at(&mut byte, offset).unwrap();
    byte[0] ^= 1;
    image.file.write_all_at(&byte, offset).unwrap();
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn damaged_sort_restarts_only_on_verified_source_and_keeps_grants() -> Result<()> {
    let job = sorted_job()?;
    let (image, mut h) = job.start()?;
    let base = job.fixed.runs[0].physical;
    let payload = job
        .disk
        .iter()
        .position(|p| p.starts_with(b"v6 ext4 payload\n"))
        .unwrap() as u64;
    // The active sort root, its directory, the run and then the same run
    // after both PAIRS and a target packet are already committed.
    for (i, offset) in [0, 3, 2, 2].into_iter().enumerate() {
        if i == 3 {
            h = interrupt(&job, &image, &h, Event::Build(Step::Audit))?;
            assert!(h.moves > 0 && h.writes > 0 && h.built > 1);
            // The build root is not disposable on an unidentifiable error.
            let active = base + h.built % 2;
            flip(&image, active);
            assert_eq!(
                run(&job, &image, &h, None).unwrap_err(),
                "different or damaged build checkpoint"
            );
            assert_eq!(image.select()?.header, h);
            flip(&image, active);
        } else {
            h = interrupt(&job, &image, &h, Event::Sealed(1))?;
        }
        flip(&image, base + offset);
        if i == 0 {
            flip(&image, payload);
            assert_eq!(
                run(&job, &image, &h, None).unwrap_err(),
                "changed sort source"
            );
            assert_eq!(image.select()?.header, h);
            flip(&image, payload);
        }
        let next = interrupt(&job, &image, &h, Event::Restart)?;
        assert_eq!(next.seq, h.seq + 1);
        assert_eq!(next.epoch, h.epoch + 1);
        assert_eq!(next.checkpoint, ZERO);
        assert_eq!(
            [next.built, next.moves, next.packets, next.writes, next.undo],
            [0; 5]
        );
        assert_eq!(next.streams.map(|s| s.high), h.streams.map(|s| s.high));
        assert!(next.streams.iter().all(|s| s.sealed == 0));
        h = next;
    }
    let ready = run(&job, &image, &h, None)?;
    assert_eq!(ready.epoch, 5);
    let (control, initial) = job.start()?;
    assert_eq!(ready.plan, job.prepare(&control, &initial)?.plan);
    // PREPARED must no longer read any of X, even its last checkpoint.
    for offset in 0..5 {
        flip(&image, base + offset);
    }
    replay(&job, &image, ready)
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn indexed_delivery_rejects_late_changes_before_publication() -> Result<()> {
    use indexes::{Stop, prepare_indexes};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut job = Job::new(64, 1, false)?;
    let mut params = job.fixed.params;
    params.sort_mib = 1;
    params.scratch = 256;
    params.saved = 256;
    job.h.streams[0].cap = 2 + params.scratch + params.saved;
    job.fixed = place(&mut job.h, params, &job.evidence)?;
    let (image, mut h) = job.start()?;
    let dir = job.fixed.runs[0].physical + 2 + job.fixed.params.scratch;
    for error in ["planner moves changed", "index directory changed"] {
        let passes = AtomicUsize::new(0);
        reader::stream::WALKS.take();
        let failed = prepare_indexes(&image, &h, Stop::Never, |header, p| {
            let mut output = project_with_memory(&image.file, header, p, p.sort_mib as usize)?;
            assert!(output.writes.is_empty());
            if passes.fetch_add(1, Ordering::Relaxed) == 1 {
                // All pages have already been delivered. Both the completion
                // message and the directory must still be verified.
                if error == "planner moves changed" {
                    assert!(output.pairs.pop().is_some());
                } else {
                    flip(&image, dir);
                }
            }
            Ok(output)
        });
        assert_eq!(failed.unwrap_err(), error);
        assert_eq!(passes.load(Ordering::Relaxed), 2);
        assert_eq!(reader::stream::WALKS.take().0, 0);
        h = image.select()?.header;
        assert_eq!(h.phase, Phase::Planning);
        assert_eq!((h.target, h.plan), (ZERO, ZERO));
        assert!(h.built > 0 && h.moves > 0);
        if error == "index directory changed" {
            assert!(h.writes > 0);
            flip(&image, dir);
        }
    }
    let (ready, stats) = prepare_indexes(&image, &h, Stop::Never, |header, p| {
        project_with_memory(&image.file, header, p, p.sort_mib as usize)
    })?;
    assert!(stats.restored > 0 && stats.created == 0);
    assert_eq!(ready.epoch, h.epoch);
    assert_eq!(reader::stream::WALKS.take().0, 1);
    replay(&job, &image, ready)
}
