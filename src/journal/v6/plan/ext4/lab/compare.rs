// SPDX-License-Identifier: GPL-2.0-only
//! Alternate paths on fresh anonymous copies of exactly one projection.
use super::*;
use crate::journal::v5::compare::Case;

fn v6(job: &Job, mode: Audit) -> Result<[u128; 8]> {
    let (mut image, planning) = job.start()?;
    image.audit = mode;
    let readonly = File::open(format!("/proc/self/fd/{}", image.file.as_raw_fd())).unwrap();
    let mut audit = None;
    let writes = job.projection.writes.clone();
    SNAPSHOT_NS.set(0);
    let start = Instant::now();
    // Charge the work needed to derive the target manifest here as well.
    // The pre-INIT reference evidence is only an oracle for this comparison.
    let target = if mode == Audit::Ext4 {
        let roots = reader::stream::projected(&readonly, &planning, &job.fixed, &job.projection)?;
        require(roots == job.evidence.roots, "v6 streamed roots mismatch")?;
        roots[1]
    } else {
        let views = projected(&job.disk, &job.projection);
        let evidence = views.inspect(&job.h, &job.fixed.params)?;
        evidence.check_space(&job.h, &job.fixed)?;
        require(evidence.roots[0] == planning.source, "v6 source mismatch")?;
        evidence.roots[1]
    };
    let write = Instant::now();
    let h = prepare(
        &image,
        &planning,
        target,
        job.projection.pairs.iter().copied().map(Ok),
        writes.into_iter().map(|(n, protected, page)| {
            Ok(Change {
                block: n as u64,
                protected,
                page,
            })
        }),
        |step, _| {
            if step == Step::Audit {
                assert!(audit.replace(Instant::now()).is_none());
            }
            Ok(())
        },
    )?;
    let prepared = Instant::now();
    let prep_snapshot = SNAPSHOT_NS.take();
    let audit = audit.ok_or("missing validation boundary")?;
    let reopen = Instant::now();
    let plan = reader::Prepared::open(&readonly, mode)?;
    let end = Instant::now();
    let open_snapshot = SNAPSHOT_NS.take();
    require(
        [h.source, h.target] == job.evidence.roots && h.phase == Phase::Prepared,
        "v6 manifest mismatch",
    )?;
    require(
        plan.health.index == [3, 3]
            && plan.health.fixed == [3, 3]
            && plan.health.damaged == [[0; 2]; 2]
            && plan.health.missing_slot.is_none(),
        "v6 damaged plan",
    )?;
    require(
        plan.pairs().eq(job.projection.pairs.iter().copied()),
        "v6 moves mismatch",
    )?;
    let mut expected: BTreeMap<_, _> = job
        .projection
        .writes
        .iter()
        .map(|(n, u, p)| (*n as u64, (*u, p.as_ref())))
        .collect();
    for i in 0..h.packets {
        let data = plan.packet(i)?;
        for (n, page) in data.targets.into_iter().zip(data.redo) {
            let (undo, new) = expected.remove(&n).ok_or("v6 extra block")?;
            require(
                *new == page && undo == data.undo_targets.contains(&n),
                "v6 REDO mismatch",
            )?;
        }
        for (n, page) in data.undo_targets.into_iter().zip(data.undo) {
            require(job.disk[n as usize] == page, "v6 UNDO mismatch")?;
        }
    }
    require(expected.is_empty(), "v6 missing block")?;
    Ok([
        (write - start).as_nanos(),
        0,
        0,
        (audit - write).as_nanos(),
        (prepared - audit).as_nanos(),
        (end - reopen).as_nanos(),
        prep_snapshot,
        open_snapshot,
    ])
}

#[test]
#[ignore = "release benchmark with tests/journal-v6.sh --compare"]
fn paired() -> Result<()> {
    let streamed = std::env::var("E4GR_COMPARE").as_deref() == Ok("2");
    let source = File::open("/tmp/source.img").unwrap();
    let control = tool(&source, "debugfs", &["-R", "bmap <8> 0"])
        .trim()
        .parse::<usize>()
        .unwrap();
    for (ipg, strategy, full) in [(64, 1, false), (896, 3, false), (512, 0, true)] {
        let mut job = Job::new(ipg, strategy, full)?;
        let [_, _, _, w, u] = job.h.streams.map(|s| s.cap);
        let pairs = job.projection.pairs.len();
        for round in 0..=12 {
            // All six permutations twice, after one discarded warm-up.
            let orders = [
                [0, 1, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
                [1, 0, 2],
                [0, 2, 1],
            ];
            for (position, id) in orders[round % 6].into_iter().enumerate() {
                let name = if streamed {
                    ["v5_64", "v6_4096", "stream_4096"][id]
                } else {
                    ["v5_64", "v6_64", "v6_4096"][id]
                };
                let [check, stage, assemble, build, audit, reopen, snap1, snap2] = if id == 0 {
                    let params = &job.fixed.params;
                    let [a, b, c, d, e, f] = Case {
                        disk: &job.disk,
                        occupied: &job.evidence.occupied,
                        input: &job.projection,
                        control,
                        ipg: job.h.ipg.map(|p| p as u32),
                        strategy: strategy as usize,
                        full,
                        verify: params.verify,
                        seed: params.seed,
                        roots: job.evidence.roots,
                    }
                    .run()?;
                    [a, b, c, d, e, f, 0, 0]
                } else {
                    job.h.batch = if name == "v6_64" { 64 } else { 4096 };
                    v6(
                        &job,
                        if name == "stream_4096" {
                            Audit::Ext4
                        } else {
                            Audit::Snapshot
                        },
                    )?
                };
                if round != 0 {
                    println!(
                        "paired\t{ipg}\t{round}\t{position}\t{name}\t{w}\t{u}\t{pairs}\t{check}\t{stage}\t{assemble}\t{build}\t{audit}\t{reopen}\t{snap1}\t{snap2}"
                    );
                }
            }
        }
    }
    Ok(())
}
