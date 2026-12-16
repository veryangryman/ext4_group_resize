// SPDX-License-Identifier: GPL-2.0-only
//! Restartable plan assembly. The image holds all checkpoints, including
//! optional merge levels in S.
use super::{
    plan::{Change, Plan},
    *,
};
mod input;
pub(super) use input::{Input, Work};

pub(super) const STAGES: usize = 2;

pub(super) fn check_source(disk: &[Block], h: &Header, map: &Map) -> Result<()> {
    require(
        h.parameters(plan::source_root(disk, h, map)?) == h.params,
        "planning source mismatch",
    )
}

pub(super) fn layout(h: &Header, map: &Map) -> Result<()> {
    capacities(h, map.streams[0].len(), map.streams[2].len())
}

pub(super) fn capacities(h: &Header, data: usize, scratch: usize) -> Result<()> {
    let recipe = h.staged()?;
    let (_, run) = recipe.sizes();
    if recipe.max_levels.is_some() {
        require(
            scratch == STAGES + recipe.pages.max(data) + recipe.saved_pages,
            "bootstrap stream capacities",
        )?;
    }
    require(
        recipe.fits(data, run.max(1)) && recipe.fits(scratch, recipe.scratch()),
        "planning capacity",
    )
}

impl Header {
    pub(super) fn cancel(&self) -> Self {
        Self {
            root_start: 0,
            root_len: 0,
            root: [0; 32],
            ..self.next(CANCELLED, 0)
        }
    }
}

fn verify_projection(
    recipe: &Recipe,
    ipg: [u32; 2],
    projection: &crate::sample::Projection,
) -> Result<()> {
    require(
        recipe.matches(
            projection.writes.len(),
            projection.writes.iter().filter(|r| r.1).count(),
            projection.pairs.len(),
        ) && projection.writes.first().is_some_and(|r| r.0 == 0) == (ipg[0] != ipg[1]),
        "projection differs from planning parameters",
    )
}

pub(super) enum Placement<'a> {
    Search(usize),
    Direct(Vec<std::ops::Range<usize>>),
    Fixed(&'a Reserved, usize),
}

impl Placement<'_> {
    pub(super) fn project(
        &self,
        run: impl FnOnce(crate::Options) -> Result<()>,
        ipg: u32,
        recipe: &Recipe,
    ) -> Result<crate::sample::Projection> {
        let mut excluded = recipe.excluded.clone();
        let scratch = match self {
            Self::Search(size) => Some(*size),
            Self::Direct(ranges) => {
                excluded.extend_from_slice(ranges);
                None
            }
            Self::Fixed(map, control) => {
                // Reconstruct all of J from the authenticated map. The
                // control block belongs to the source ext4 journal.
                let mut reserved: Vec<std::ops::Range<usize>> = Vec::new();
                for addr in map.iter().filter(|b| b != control) {
                    if let Some(last) = reserved.last_mut()
                        && last.end == addr
                    {
                        last.end += 1;
                    } else {
                        reserved.push(addr..addr + 1);
                    }
                }
                excluded.extend(reserved);
                None
            }
        };
        require(
            recipe.fixed == scratch.is_none(),
            "reservation mode mismatch",
        )?;
        crate::sample::project_fixture(
            run,
            ipg,
            recipe.strategy(),
            recipe.policy(),
            scratch,
            recipe.memory_mib,
            &excluded,
        )
    }
}

// For a fixed map, measure once with every J address excluded. A search
// may need multiple probes because size can change the sorted streams.
pub(super) fn estimate(
    ipg: [u32; 2],
    mut recipe: Recipe,
    placement: Placement<'_>,
    blocks: usize,
) -> Result<Recipe> {
    require(
        recipe.memory_mib != 0 && recipe.levels == 0,
        "expected external estimation inputs",
    )?;
    let (projection, peak, budget) =
        crate::inventory::external::scratch::measure(blocks - STAGES, recipe.run_limit, || {
            placement.project(
                |mut opts| {
                    opts.stats = true;
                    crate::run(opts)
                },
                ipg[1],
                &recipe,
            )
        })?;
    verify_projection(&recipe, ipg, &projection)?;
    require(peak > 0, "missing working pages")?;
    recipe.pages = peak;
    if budget.points != 0 {
        recipe = recipe.checkpoints(budget.points, budget.saved)?;
    }
    require(recipe.scratch() <= blocks, "planning capacity")?;
    Ok(recipe)
}

enum Projected {
    Interrupted,
    Empty,
    Plan(Hash),
}

fn project(
    disk: &mut Vec<Block>,
    h: &mut Header,
    map: &Map,
    left: &mut usize,
    saved: merge::Book,
    input: &Input,
    io: &mut Io,
) -> Result<Projected> {
    let recipe = h.staged()?.clone();
    let ipg = h.ipg[1];
    let placement = if recipe.fixed {
        Placement::Fixed(&map.reserved, h.control)
    } else {
        Placement::Search(recipe.scratch())
    };
    let build = || placement.project(|opts| input.analyze(opts), ipg, &recipe);
    let (mut projection, directory) = if recipe.pages == 0 {
        (build()?, None)
    } else {
        let Some(p) = crate::inventory::external::scratch::project(
            disk,
            map.streams[2].slice(STAGES..STAGES + recipe.pages).iter(),
            recipe.run_limit,
            left,
            |volume| merge::run(volume, h, map.streams.clone(), saved, io, build),
        )?
        else {
            return Ok(Projected::Interrupted);
        };
        p
    };
    input.check()?;
    if recipe.pending() {
        let d = directory.ok_or("missing staged directory")?;
        require(
            projection.writes.is_empty() && projection.pairs.is_empty(),
            "unexpected RAM capture",
        )?;
        if d.counts[0] == 0 {
            require(
                h.ipg[0] == h.ipg[1] && d.counts == [0; 3],
                "unexpected empty projection",
            )?;
            return Ok(Projected::Empty);
        }
        *h = h.resolved(d.counts)?;
        layout(h, map)?;
        return Ok(match d.assemble(disk, map, h, left, io)? {
            Some(hash) => Projected::Plan(hash),
            None => Projected::Interrupted,
        });
    }
    let recipe = h.staged()?;
    let (index_blocks, run) = recipe.sizes();
    verify_projection(recipe, h.ipg, &projection)?;
    if recipe.planning_only() {
        return Ok(Projected::Empty);
    }
    if h.ipg[0] != h.ipg[1] {
        projection.writes.rotate_left(1);
    }
    let changes = projection
        .writes
        .into_iter()
        .enumerate()
        .map(|(i, (addr, undo, new))| Change {
            addr,
            new,
            old: undo.then(|| Box::new(disk[addr])),
            batch: recipe.batch(i),
        })
        .collect();
    let plan = Plan {
        changes,
        pairs: projection.pairs,
    };
    let mut future = h.next(PREPARED, 0);
    future.manifests = plan.roots(disk, h, map)?;
    let (mut index, data) = plan.encode(&future);
    require(
        index.len() == index_blocks * BS && index.len() + data.len() == run * BS,
        "unexpected plan length",
    )?;
    index.extend(data);
    if !store(
        disk,
        map.streams[2].slice(STAGES..STAGES + run).iter(),
        &index,
        left,
        io,
    )? {
        return Ok(Projected::Interrupted);
    }
    Ok(Projected::Plan(sha256(&index)))
}

// The cursor is the number of complete D copies. The single run in S is
// immutable until PREPARED. D0 is a second dependency only at stage two.
pub(super) fn checkpoint(h: &Header, run: Hash) -> Result<Block> {
    let (index, length) = h.staged()?.sizes();
    let mut b = [0; BS];
    b[..8].copy_from_slice(b"E4GRCHK1");
    b[8..24].copy_from_slice(&h.op);
    put(&mut b, 24, h.progress);
    put32(&mut b, 32, 1);
    put32(&mut b, 36, h.progress as u32);
    put(&mut b, 40, 96);
    b[48..80].copy_from_slice(&h.params);
    put(&mut b, 80, h.progress - h.staged()?.levels - 1);
    put(&mut b, 88, STAGES);
    put(&mut b, 96, length);
    put(&mut b, 104, index);
    b[112..144].copy_from_slice(&run);
    if h.progress == h.stages() {
        b[144..176].copy_from_slice(&run)
    }
    Ok(b)
}

pub(super) fn store(
    disk: &mut [Block],
    addresses: impl ExactSizeIterator<Item = usize> + Clone,
    raw: &[u8],
    left: &mut usize,
    io: &mut Io,
) -> Result<bool> {
    require(addresses.len() * BS == raw.len(), "planning write length")?;
    for (a, b) in addresses.clone().zip(raw.chunks_exact(BS)) {
        if *left == 0 {
            return Ok(false);
        }
        *left -= 1;
        io.store(disk, a, b.try_into().unwrap())?;
    }
    require(
        addresses
            .zip(raw.chunks_exact(BS))
            .all(|(addr, block)| disk[addr] == block),
        "planning write verification",
    )?;
    Ok(true)
}

pub(super) enum Saved {
    Merges(merge::Book),
    Plan(Hash),
}

// None denotes a confirmed hash failure on readable temporary data.
// Unknown but intact encodings and uncertain I/O never authorize cleanup.
pub(super) fn restore(disk: &[Block], h: &Header, map: &Map) -> Result<Option<Saved>> {
    read_checkpoint(h, map.streams[2].len(), |stream, offset, out| {
        *out = disk[map.streams[stream].at(offset)];
        Ok(())
    })
}

pub(super) fn read_checkpoint(
    h: &Header,
    scratch: usize,
    read: impl Fn(usize, usize, &mut Block) -> Result<()>,
) -> Result<Option<Saved>> {
    require(
        h.phase == PLANNING && h.progress > 0,
        "no planning checkpoint",
    )?;
    let mut page = [0; BS];
    read(2, h.root_start, &mut page)?;
    if crate::ffi::try_sha256(&page)? != h.root {
        return Ok(None);
    }
    if h.progress <= h.staged()?.levels {
        return Ok(merge::read(h, &page, scratch, |i, out| read(2, i, out))?.map(Saved::Merges));
    }
    let hash = get(&page, 112);
    require(page == checkpoint(h, hash)?, "invalid checkpoint")?;
    let mut digest = crate::ffi::Sha256::new()?;
    let mut peer = [0; BS];
    let mut same = true;
    for i in 0..h.staged()?.sizes().1 {
        read(2, STAGES + i, &mut page)?;
        digest.update(&page)?;
        if h.progress == h.stages() {
            read(0, i, &mut peer)?;
            same &= page == peer;
        }
    }
    if digest.finish()? != hash || !same {
        return Ok(None);
    }
    Ok(Some(Saved::Plan(hash)))
}

fn cancel_and_clean(
    disk: &mut [Block],
    h: Header,
    mut left: usize,
    io: &mut Io,
    reason: &str,
) -> Result<()> {
    println!("cancel reason={reason}");
    let decision = h.cancel();
    require(decision.follows(&h), "invalid cancellation")?;
    if !decision.publish_until(disk, &mut left, io)? {
        return Ok(());
    }
    completion::finish(disk, decision, left, false, io)
}

pub(super) fn advance(
    disk: &mut Vec<Block>,
    mut input: Input,
    cancel: bool,
    mut left: usize,
    io: &mut Io,
) -> Result<()> {
    let mut h = scan(disk)?;
    require(
        h.phase == PLANNING && h.recipe.is_some(),
        "not staged planning",
    )?;
    io.opened(&h)?;
    let map = Map::read(disk, &h, io)?;
    layout(&h, &map)?;
    check_source(disk, &h, &map)?;
    let saved = if h.progress > 0 && !cancel {
        restore(disk, &h, &map)?
    } else {
        None
    };
    if !cancel && (h.progress == 0 || matches!(saved, Some(Saved::Merges(_)))) {
        input.bind(&h, disk)?;
    }
    if !h.publish_until(disk, &mut left, io)? || !io.relocate(disk, &mut h, &map)? {
        return Ok(());
    }
    if cancel || (h.progress > 0 && saved.is_none()) {
        let reason = if cancel {
            "requested"
        } else {
            "scratch_damage"
        };
        return cancel_and_clean(disk, h, left, io, reason);
    }
    let resumed = h.progress;
    let hash = match saved.unwrap_or_else(|| Saved::Merges(merge::Book::default())) {
        Saved::Plan(run) => run,
        Saved::Merges(book) => match project(disk, &mut h, &map, &mut left, book, &input, io)? {
            Projected::Plan(run) => run,
            Projected::Interrupted => return Ok(()),
            Projected::Empty => {
                check_source(disk, &h, &map)?;
                return cancel_and_clean(disk, h, left, io, "empty_write_set");
            }
        },
    };
    let levels = h.staged()?.levels;
    println!("planning resumed={resumed} projected={}", resumed <= levels);
    let s = &map.streams[2];
    let length = h.staged()?.sizes().1;
    let run = s.slice(STAGES..STAGES + length);
    while h.progress < h.stages() {
        if h.progress != levels
            && !stream::copy(disk, &run, &map.streams[0].slice(0..length), &mut left, io)?
        {
            return Ok(());
        }
        let mut next = h.next(PLANNING, h.progress + 1);
        let b = checkpoint(&next, hash)?;
        next.root_start = h.progress % 2;
        next.root_len = 1;
        next.root = sha256(&b);
        if !store(
            disk,
            std::iter::once(s.at(next.root_start)),
            &b,
            &mut left,
            io,
        )? {
            return Ok(());
        }
        // The in-memory header can already contain exact counts. Validate
        // against the published predecessor, which may still hold limits.
        require(
            next.follows(&scan(disk)?) && restore(disk, &next, &map)?.is_some(),
            "checkpoint verification",
        )?;
        if !next.publish_until(disk, &mut left, io)? {
            return Ok(());
        }
        h = next;
    }
    if !stream::copy(disk, &run, &map.streams[1].slice(0..length), &mut left, io)? {
        return Ok(());
    }
    let mut ready = h.next(PREPARED, 0);
    ready.root_start = 0;
    ready.root_len = h.staged()?.sizes().0;
    ready.root = stream::digest(disk, &run.slice(0..ready.root_len))?;
    ready.manifests = [get(&disk[run.at(0)], 104), get(&disk[run.at(0)], 136)];
    require(
        ready.follows(&h) && ready.parameters(ready.manifests[0]) == h.params,
        "invalid prepared roots",
    )?;
    drop(map);
    io.warnings = 0;
    let verified = Map::read(disk, &ready, io)?;
    if ready.staged()?.max_levels.is_some() {
        layout(&ready, &verified)?;
        stream::verify(disk, &verified, &ready, hash)?;
    } else {
        reader::Reader::open(disk, &ready, &verified, io)?;
    }
    require(io.warnings == 0, "degraded at PREPARED")?;
    if ready.publish_until(disk, &mut left, io)? {
        println!("prepared seq={}", ready.seq)
    }
    Ok(())
}

#[test]
fn unreadable_checkpoint_never_authorizes_cancellation() -> Result<()> {
    let mut h = Header {
        recipe: Some(Recipe::new([512, 64], [3, 0, 8, 52, 20, 3])?),
        ..test_header()
    };
    let length = h.staged()?.sizes().1;
    let hash = sha256(&vec![0; length * BS]);
    for stage in 1..=STAGES {
        h.progress = stage;
        h.root_start = stage - 1;
        let root = checkpoint(&h, hash)?;
        h.root = sha256(&root);
        let read = |fault| {
            read_checkpoint(&h, STAGES + length, |s, i, page| {
                if (s, i) == fault {
                    return Err("read EIO".into());
                }
                *page = match s {
                    2 if i == h.root_start => root,
                    2 if (STAGES..STAGES + length).contains(&i) => [0; BS],
                    0 if stage == STAGES && i < length => [0; BS],
                    _ => panic!("read outside live dependencies"),
                };
                Ok(())
            })
        };
        for fault in [(2, h.root_start), (2, STAGES + length - 1), (0, length - 1)] {
            if fault.0 == 0 && stage == 1 {
                assert!(matches!(read(fault)?, Some(Saved::Plan(sum)) if sum == hash));
            } else {
                assert_eq!(read(fault).err().as_deref(), Some("read EIO"));
            }
        }
    }
    Ok(())
}

#[test]
fn only_fixed_maps_allow_unused_capacity() {
    let mut h = test_header();
    let base = Recipe::new(h.ipg, [3, 0, 8, 52, 20, 3])
        .unwrap()
        .configure([1, 90, 16, 0], || unreachable!())
        .unwrap();
    assert!(
        Recipe::new(h.ipg, [3, 0, 8, 52, 20, 3])
            .unwrap()
            .fixed()
            .is_err()
    );
    for recipe in [base.clone(), base.checkpoints(28, 21).unwrap()] {
        let length = recipe.sizes().1;
        let scratch = recipe.scratch();
        let fixed = recipe.clone().fixed().unwrap();
        h.recipe = Some(fixed.clone());
        let b = h.encode();
        assert_eq!(Recipe::decode(&b).unwrap(), h.recipe);
        for offset in [2624, 2628] {
            let mut bad = b;
            put32(&mut bad, offset, u32::from(recipe.levels == 0));
            assert!(Recipe::decode(&bad).is_err());
        }
        let fits = |h: &Header, d: usize, s: usize| {
            let map = Map {
                streams: [d, d, s].map(|n| (0..n).collect()),
                ..Map::default()
            };
            layout(h, &map).is_ok()
        };
        for r in [recipe, fixed] {
            h.recipe = Some(r.clone());
            assert!(!fits(&h, length - 1, scratch + 1));
            assert!(!fits(&h, length + 1, scratch - 1));
            assert!(fits(&h, length, scratch));
            assert_eq!(fits(&h, length + 1, scratch), r.fixed);
            assert_eq!(fits(&h, length, scratch + 1), r.fixed);
        }
    }
}

#[test]
fn empty_full_cannot_publish_a_plan() {
    let ipg = [512, 512];
    for fields in [[0, 0, 8, 0, 0, 0], [0, 1, 8, 0, 1, 0], [0, 1, 8, 0, 0, 1]] {
        assert!(Recipe::new(ipg, fields).is_err());
    }
    assert!(Recipe::new([512, 64], [3, 1, 8, 0, 0, 0]).is_err());
    let recipe = Recipe::new(ipg, [0, 1, 8, 0, 0, 0]).unwrap();
    assert_eq!(recipe.sizes(), (0, 0));
    let external = recipe
        .clone()
        .configure([1, 30, 16, 0], || unreachable!())
        .unwrap();
    for r in [
        recipe,
        external.clone(),
        external.checkpoints(12, 15).unwrap(),
    ] {
        let levels = r.levels;
        let mut h = Header {
            ipg,
            recipe: Some(r),
            ..test_header()
        };
        h.params = h.parameters([3; 32]);
        let decode = |s: &Header| Header::decode(&s.encode(), s.blocks, s.slots, s.seq % 2);
        assert_eq!(h.batches(), 0);
        assert_eq!(h.stages(), levels);
        for p in 0..=levels {
            assert_eq!(decode(&h).unwrap(), h);
            let cancelled = h.cancel();
            assert!(cancelled.follows(&h));
            assert_eq!(decode(&cancelled).unwrap(), cancelled);
            let next = Header {
                root_start: p % 2,
                root_len: 1,
                root: [7; 32],
                ..h.next(PLANNING, p + 1)
            };
            if p == levels {
                assert!(!next.follows(&h));
                assert!(decode(&next).is_err());
                let ready = Header {
                    root_start: 0,
                    root_len: 1,
                    root: [7; 32],
                    manifests: [[3; 32], [4; 32]],
                    ..h.next(PREPARED, 0)
                };
                assert!(!ready.follows(&h));
                assert!(decode(&ready).is_err());
                assert!(decode(&ready.next(APPLYING, 0)).is_err());
            } else {
                assert!(next.follows(&h));
                h = next;
            }
        }
    }
}

#[test]
fn checkpoint_sequence_and_cancellation() {
    let source = [3; 32];
    let mut start = Header {
        recipe: Some(Recipe::new([512, 64], [3, 0, 8, 52, 20, 3]).unwrap()),
        ..test_header()
    };
    start.params = start.parameters(source);
    let first = Header {
        root_len: 1,
        root: [5; 32],
        ..start.next(PLANNING, 1)
    };
    let second = Header {
        root_start: 1,
        root: [6; 32],
        ..first.next(PLANNING, 2)
    };
    let ready = Header {
        root_start: 0,
        root_len: 4,
        root: [7; 32],
        manifests: [source, [4; 32]],
        ..second.next(PREPARED, 0)
    };
    let decode = |h: &Header| Header::decode(&h.encode(), h.blocks, h.slots, h.seq % 2);
    for pair in [&start, &first, &second, &ready].windows(2) {
        assert!(pair[1].follows(pair[0]));
        assert_eq!(&decode(pair[1]).unwrap(), pair[1]);
        let cancel = pair[0].cancel();
        assert!(cancel.follows(pair[0]));
        assert_eq!(decode(&cancel).unwrap(), cancel);
        let step2 = cancel.next(CANCELLED, 0);
        assert!(step2.follows(&cancel));
        assert_eq!(decode(&step2).unwrap(), step2);
        assert!(!ready.follows(&cancel));
    }
    assert!(!ready.cancel().follows(&ready));
    assert!(
        !Header {
            seq: 3,
            ..ready.clone()
        }
        .follows(&first)
    );
    assert!(
        !Header {
            seq: 2,
            ..second.clone()
        }
        .follows(&start)
    );
    for bad in [
        Header {
            root_start: 1,
            ..first.clone()
        },
        Header {
            root_len: 2,
            ..second.clone()
        },
        Header {
            root: [0; 32],
            ..second.clone()
        },
        Header {
            root_start: 1,
            ..ready.clone()
        },
        Header {
            manifests: ready.manifests,
            ..first.cancel()
        },
        Header {
            root: [9; 32],
            ..second.cancel()
        },
        Header {
            seq: 5,
            ..second.cancel()
        },
    ] {
        assert!(decode(&bad).is_err());
    }
}

#[test]
fn only_maps_can_be_relocated_during_planning() {
    let h = Header {
        recipe: Some(Recipe::new([512, 64], [3, 0, 8, 52, 20, 3]).unwrap()),
        ..test_header()
    };
    for prev in [&h, &h.cancel()] {
        for (addr, valid) in [(100, true), (103, true), (104, false), (500, false)] {
            let next = Header {
                seq: prev.seq + 1,
                original: vec![addr],
                ..prev.clone()
            };
            assert_eq!(next.follows(prev), valid);
            assert_eq!(
                Header::decode(&next.encode(), next.blocks, next.slots, next.seq % 2).is_ok(),
                valid
            );
        }
    }
}
