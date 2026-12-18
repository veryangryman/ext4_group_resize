// SPDX-License-Identifier: GPL-2.0-only
//! Allocate only within ext4. Never claim unused sectors after the filesystem.
use super::*;
use crate::{
    ffi::view::stream,
    image::Grid,
    inventory::{bounded::Observe, proof},
    journal::difference,
};
use fixed::{Fixed, Run};
use std::os::unix::fs::FileExt;

fn free(
    file: &File,
    geo: &image::Header,
    h: &Header,
) -> Result<(Vec<Range<u64>>, crate::inventory::bounded::Census)> {
    let mut gaps = Vec::new();
    let mut cursor = 0;
    let census = stream::census(
        geo,
        proof::index_limit()?,
        Observe {
            inodes: None,
            phases: None,
            allocated: &mut |span| {
                let r = span.blocks;
                require(
                    cursor <= r.start && r.end <= geo.blocks && !r.is_empty(),
                    "allocation order",
                )?;
                if cursor < r.start {
                    gaps.push(cursor..r.start);
                }
                cursor = r.end;
                Ok(())
            },
        },
        h.verify,
        h.seed,
        |n, buf: &mut Page| {
            file.read_exact_at(buf, n * BLOCK)
                .map_err(|e| e.to_string())?;
            Ok(None)
        },
    )?;
    if cursor < geo.blocks {
        gaps.push(cursor..geo.blocks);
    }
    require(
        gaps.iter().map(|g| g.end - g.start).sum::<u64>() == geo.free_blocks,
        "incomplete allocation census",
    )?;
    Ok((gaps, census))
}

fn place(
    h: &mut Header,
    params: Params,
    gaps: Vec<Range<u64>>,
    targets: impl Iterator<Item = u64>,
) -> Result<Fixed> {
    let mut cuts = params.excluded.clone();
    cuts.extend(targets.map(|n| n..n + 1));
    cuts.sort_unstable_by_key(|r| r.start);
    let mut usable = difference(gaps.into_iter().map(Ok), cuts.into_iter().map(Ok))
        .collect::<Result<Vec<_>>>()?;
    // The two legacy scans also run on restart. Even in the short first
    // window neither an active slot nor arbitrary UNDO bytes may hide them.
    for legacy in [Grid::Quarters, Grid::Thirds] {
        usable = difference(
            usable.into_iter().map(Ok),
            legacy.positions(h.bytes / BLOCK).map(|x| Ok(x..x + 2)),
        )
        .collect::<Result<_>>()?;
    }
    let grid = || Grid::Fifths.positions(h.bytes / BLOCK);
    let mut slots = grid().filter(|&x| {
        let i = usable.partition_point(|r| r.end <= x);
        usable
            .get(i)
            .is_some_and(|r| r.start <= x && x + 2 <= r.end)
    });
    for x in &mut h.slots {
        *x = slots.next().ok_or("v6 needs two free control positions")?;
    }

    // Largest extents first, with physical address as deterministic tie breaker.
    let mut pool = difference(usable.into_iter().map(Ok), grid().map(|x| Ok(x..x + 2)))
        .collect::<Result<Vec<_>>>()?;
    // Reserve R before the splittable streams can consume the only
    // contiguous gap large enough. Prefer the smallest sufficient gap.
    let spare = pool
        .iter_mut()
        .filter(|r| r.end - r.start >= 256)
        .min_by_key(|r| r.end - r.start)
        .ok_or("no contiguous space for v6 spares")?;
    h.fixed[4] = [spare.start, 256];
    spare.start += 256;
    pool.retain(|r| !r.is_empty());
    pool.sort_unstable_by_key(|r| (r.end - r.start, std::cmp::Reverse(r.start)));
    let passport = params.encode(h)?.len() as u64;
    let runs = layout(h, &mut pool, passport)?;
    Ok(Fixed { runs, params })
}

// Consume a suffix of the sorted pool without changing it. Only the last
// extent we visit can have a partially used tail.
fn streams(h: &Header, pool: &[Range<u64>]) -> Result<(Vec<Run>, usize, Range<u64>)> {
    let mut gaps = pool.iter().rev();
    let mut gap = 0..0;
    let mut runs = Vec::new();
    for (id, s) in h.streams.iter().chain(&h.streams[1..]).enumerate() {
        let mut logical = 0;
        while logical < s.cap {
            while gap.is_empty() {
                gap = gaps.next().ok_or("insufficient v6 stream space")?.clone();
            }
            let len = (s.cap - logical).min(gap.end - gap.start);
            runs.push(Run {
                stream: id as u64,
                logical,
                physical: gap.start,
                len,
            });
            require(
                runs.len() <= fixed::PAGE_LIMIT * 126,
                "v6 MAP capacity exceeded",
            )?;
            logical += len;
            gap.start += len;
        }
    }
    require(!runs.is_empty(), "empty v6 stream layout")?;
    Ok((runs, gaps.len(), gap))
}

// Preserve the usual placement when the four objects fit after the streams.
// Otherwise hold their space first. Taking space can fragment the streams
// further, so recalculate MAP until the actual page count fits the hold.
fn layout(h: &mut Header, pool: &mut [Range<u64>], passport: u64) -> Result<Vec<Run>> {
    let (runs, last, tail) = streams(h, pool)?;
    let mut map = (runs.len() as u64).div_ceil(126);
    let original = std::mem::replace(&mut pool[last], tail);
    let mut objects = [map, map, passport, passport].into_iter().enumerate();
    let mut held = Vec::with_capacity(4);
    let fits = objects.all(|(i, len)| {
        let Some(j) = pool[..=last].iter().rposition(|r| r.end - r.start >= len) else {
            return false;
        };
        held.push((j, len));
        h.fixed[i] = [pool[j].start, len];
        pool[j].start += len;
        true
    });
    if fits {
        return Ok(runs);
    }
    drop(runs);
    for (j, len) in held.drain(..) {
        pool[j].start -= len;
    }
    pool[last] = original;

    loop {
        let mut objects = [(0, map), (1, map), (2, passport), (3, passport)];
        objects.sort_by_key(|&(_, len)| std::cmp::Reverse(len));
        for (i, len) in objects {
            let (j, gap) = pool
                .iter_mut()
                .enumerate()
                .filter(|(_, r)| r.end - r.start >= len)
                .min_by_key(|(_, r)| (r.end - r.start, r.start))
                .ok_or("insufficient contiguous v6 fixed space")?;
            held.push((j, len));
            h.fixed[i] = [gap.start, len];
            gap.start += len;
        }
        let (runs, _, _) = streams(h, pool)?;
        let actual = (runs.len() as u64).div_ceil(126);
        if actual <= map {
            // Never publish slack as part of a canonical MAP.
            h.fixed[0][1] = actual;
            h.fixed[1][1] = actual;
            return Ok(runs);
        }
        for (j, len) in held.drain(..) {
            pool[j].start -= len;
        }
        map = actual; // strictly increasing, bounded by PAGE_LIMIT in streams()
    }
}

pub(super) fn allocate(
    file: &File,
    geo: &image::Header,
    h: &mut Header,
    params: Params,
    outline: &Outline,
    report: bool,
) -> Result<Fixed> {
    outline.size(h);
    if report {
        preview::plan(h, outline.pairs.len() as u64)?;
    }
    plan::reader::check_budget(
        h.streams[1].cap,
        h.streams[2].cap,
        outline.pairs.len() as u64,
        h.streams[3].cap,
        true,
    )?;
    let recovery = preview::Recovery::check(h, geo.groups, outline.pairs.len() as u64, report)?;
    let (gaps, census) = free(file, geo, h)?;
    h.source = census.root;
    if report {
        recovery.report(&census.counts)?;
    }
    place(h, params, gaps, outline.rows.iter().map(|r| r.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::v6::fixed::tests::fixture;

    #[test]
    #[ignore = "requires tests/journal-v6.sh --cleanup-scale, about 800 MiB"]
    fn cleanup_scale_archive_layout() -> Result<()> {
        let w = 50_000_000u64;
        let blocks = 68_719_443_968;
        for (ipg, p, expected) in [
            (896, 55_667_276u64, 9_502_570),
            (512, 104_466_492, 9_511_653),
        ] {
            let (mut h, fixed) = fixture();
            h.ipg = [2048, ipg];
            h.blocks = blocks;
            h.bytes = blocks * BLOCK;
            h.batch = 4096;
            let mut params = fixed.params;
            params.bpg = 32768;
            params.scratch = 0;
            params.saved = 0;
            params.full = false;
            params.excluded.clear();
            let rows = 98 * ((w - 1) / 4096) + ((w - 1) % 4096).div_ceil(42) + 1;
            h.streams = [2, p.div_ceil(504), rows, w, w].map(|cap| Stream {
                cap,
                ..Stream::default()
            });
            let fixed = place(
                &mut h,
                params,
                std::iter::once(w + 1..blocks).collect(),
                1..=w,
            )?;
            let h = fixed.bind(h)?;
            let mut runs: Vec<_> = fixed.runs.iter().map(|r| (r.physical, r.len)).collect();
            runs.sort_unstable();
            // The two post-sync passes split runs at checkpoints. The full
            // receipt checks each authorized run without checkpoint splits.
            let mut pos = 0u64;
            let mut reads = 0;
            for (_, len) in &runs {
                reads += len.div_ceil(64);
                let end = pos + len;
                while pos < end {
                    let n = (end - pos).min(CHUNK - pos % CHUNK);
                    reads += 2 * n.div_ceil(64);
                    pos += n;
                }
            }
            assert_eq!(pos, 2 + 2 * (p.div_ceil(504) + rows + 2 * w));
            assert_eq!(reads, expected);
            eprintln!(
                "ipg={ipg} runs={} map={} body={pos} windows={} old_reads={} new_reads={reads}",
                runs.len(),
                h.fixed[0][1],
                pos.div_ceil(CHUNK),
                3 * pos
            );
        }
        Ok(())
    }

    #[test]
    fn fragmented_pool_skips_targets_exclusions_and_all_grids() -> Result<()> {
        let (mut h, fixed) = fixture();
        let mut params = fixed.params;
        params.excluded = vec![501..509, 1200..1210];
        // One contiguous range for spares, everything else fragmented.
        let mut gaps: Vec<_> = (100..6000).step_by(5).map(|x| x..x + 4).collect();
        gaps.extend([6553..6555, 26214..26216, 31500..31800]);
        gaps.sort_unstable_by_key(|r| r.start);
        let targets = [100, 105, 110];
        let planned = place(&mut h, params, gaps, targets.into_iter())?;
        let h = planned.bind(h)?;
        assert!(h.fixed[0][1] > 1);
        let probes = crate::journal::Probes::new(h.bytes / BLOCK, None);
        for r in &planned.runs {
            for x in r.physical..r.physical + r.len {
                assert!(!probes.contains(x) && !targets.contains(&x));
            }
        }
        Ok(())
    }

    #[test]
    fn reserve_map_before_streams_and_recount_after_fragmentation() -> Result<()> {
        let (mut h, fixed) = fixture();
        let mut params = fixed.params;
        params.excluded.clear();
        h.streams[3].cap = 194;
        // 636 pages. Spending both six-block holes on streams gives 626
        // runs and a five-page MAP, but leaves only isolated blocks.
        let gaps = |len: u64| {
            let mut v: Vec<_> = (100..1700).step_by(2).map(|x| x..x + 1).collect();
            v.extend([
                2000..2006,
                3000..3000 + len,
                6553..6555,
                26214..26216,
                31000..31256,
            ]);
            v
        };
        let mut short = h.clone();
        let init = h.clone();
        let planned = place(&mut h, params.clone(), gaps(6), std::iter::empty())?;
        // Holding five pages per copy leaves one block in each gap and
        // forces a retry with six pages. All 636 stream pages are singletons.
        assert_eq!(planned.runs.len(), 636);
        assert_eq!(h.fixed[..2], [[2000, 6], [3000, 6]]);
        assert_eq!(h.fixed[4], [31000, 256]);
        planned.bind(h)?;
        let mut repeated = init;
        assert_eq!(
            place(&mut repeated, params.clone(), gaps(6), std::iter::empty())?,
            planned
        );
        // The second copy really cannot fit. Total free space still suffices.
        assert_eq!(
            place(&mut short, params, gaps(5), std::iter::empty()).unwrap_err(),
            "insufficient contiguous v6 fixed space"
        );
        Ok(())
    }

    #[test]
    fn target_or_exclusion_on_only_pair_blocks_init() {
        let (mut h, fixed) = fixture();
        let mut params = fixed.params;
        params.excluded.clear();
        let gaps = || std::iter::once(1..32000).collect();
        assert!(place(&mut h, params.clone(), gaps(), [6554].into_iter()).is_err());
        params.excluded.push(26214..26215);
        assert!(place(&mut h, params, gaps(), std::iter::empty()).is_err());
    }
}
