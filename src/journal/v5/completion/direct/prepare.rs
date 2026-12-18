// SPDX-License-Identifier: GPL-2.0-only
//! Read the live PLANNING dependencies. Only an authenticated, complete
//! staged plan can bypass projection and populate the two data streams.
use super::*;
use crate::ffi::{Sha256, try_sha256};
use map::direct::{Streams, Verified};
use planning::{STAGES, Saved};

pub(in crate::journal::v5) enum Restart {
    Project(Streams, merge::Book),
    Copy(Streams, Hash),
    Cancel(&'static str),
}

pub(in crate::journal::v5) fn inspect_checkpoint(
    file: &FileBlocks,
    h: &Header,
    verified: &Verified,
) -> Result<Restart> {
    require(
        h.phase == PLANNING && h.recipe.is_some(),
        "not staged planning",
    )?;
    require(
        verified.missing.is_empty(),
        "unreadable journal outside recovery",
    )?;
    let streams = verified.planning_streams(h, file)?;
    let (restart, state) = if h.progress == 0 {
        (Restart::Project(streams, merge::Book::default()), "initial")
    } else {
        match streams.restore(h, file)? {
            Some(Saved::Merges(book)) => (Restart::Project(streams, book), "merge"),
            Some(Saved::Plan(hash)) => (
                Restart::Copy(streams, hash),
                if h.progress == h.stages() {
                    "scratch+d0"
                } else {
                    "scratch"
                },
            ),
            None => (Restart::Cancel("scratch_damage"), "damaged"),
        }
    };
    println!(
        "checkpoint_check progress={} state={state} direct=true",
        h.progress
    );
    Ok(restart)
}

// Copy only the live prefix, never the unused capacity of a fixed map.
// Rehash S as it is consumed. Its digest binds both the index and payload.
fn copy(
    io: &mut impl BlockIo,
    h: &Header,
    streams: &Streams,
    hash: Hash,
    dest: usize,
) -> Result<(Hash, [Hash; 2])> {
    let (index, length) = h.staged()?.sizes();
    let mut batch = block_io::PlanBatch::new(length)?;
    let mut sum = Sha256::new()?;
    let mut prefix = Sha256::new()?;
    let mut page = [0; BS];
    let mut roots = [[0; 32]; 2];
    meter::blocks(
        if dest == 0 {
            "copy_plan_0"
        } else {
            "copy_plan_1"
        },
        0,
        length,
    )?;
    for i in 0..length {
        io.read_block(streams.addr(2, STAGES + i)? as u64, &mut page)?;
        sum.update(&page)?;
        if i < index {
            prefix.update(&page)?;
        }
        if i == 0 {
            roots = [get(&page, 104), get(&page, 136)];
        }
        batch.push(io, streams.addr(dest, i)?, &page)?;
    }
    batch.finish()?;
    require(sum.finish()? == hash, "staged plan changed")?;
    Ok((prefix.finish()?, roots))
}

pub(in crate::journal::v5) fn advance(
    mut file: FileBlocks,
    found: &discovery::Found,
    restart: Restart,
    continue_after_plan: bool,
) -> Result<()> {
    let (owned, restart) = match restart {
        Restart::Project(streams, book) => {
            restore_pair(&mut file, found)?;
            let (target, new_found, restart) = project(file, &found.header, streams, book)?;
            file = target;
            (Some(new_found), restart)
        }
        other => (None, other),
    };
    let found = owned.as_ref().unwrap_or(found);
    let h = &found.header;
    if let Restart::Cancel(reason) = restart {
        meter::phase("cancel")?;
        let mut next = h.cancel();
        validate_next(h, &next)?;
        validate_next(&next, &next.next(CANCELLED, 0))?;
        println!("cancel reason={reason}");
        restore_pair(&mut file, found)?;
        publish(&mut file, h, &mut next)?;
        let decision = file.stable(|| published(&file, &next))?;
        return run_armed(file, &decision, "resume");
    }
    let Restart::Copy(streams, hash) = restart else {
        return Err("projection required".into());
    };
    #[cfg(test)]
    crate::journal::v5::compare::mark();
    let repaired = restore_pair(&mut file, found)?;
    if owned.is_none() {
        println!(
            "planning resumed={} projected=false direct=true repaired={}",
            h.progress,
            usize::from(repaired)
        );
    }
    let mut current = h.clone();
    if h.progress < h.stages() {
        let mut next = h.next(PLANNING, h.progress + 1);
        let page = planning::checkpoint(&next, hash)?;
        next.root_start = h.progress % STAGES;
        next.root = try_sha256(&page)?;
        validate_next(h, &next)?;
        copy(&mut file, h, &streams, hash, 0)?;
        file.store(streams.addr(2, next.root_start)? as u64, &page)?;
        file.stable(|| {
            require(
                matches!(streams.restore(&next, &file)?, Some(Saved::Plan(saved)) if saved == hash),
                "checkpoint verification",
            )
        })?;
        publish(&mut file, h, &mut next)?;
        current = file.stable(|| published(&file, &next))?.header;
    }

    let mut ready = current.next(PREPARED, 0);
    ready.root_start = 0;
    ready.root_len = current.staged()?.sizes().0;
    (ready.root, ready.manifests) = copy(&mut file, &current, &streams, hash, 1)?;
    drop(streams);
    validate_next(&current, &ready)?;
    #[cfg(test)]
    crate::journal::v5::compare::mark();
    file.stable(|| {
        let proof = file.preflight(&ready, Check::Recovery(None))?;
        require(proof.intact_plan(&ready), "degraded at PREPARED")?;
        file.persist()
    })?;
    publish(&mut file, &current, &mut ready)?;
    let found = file.stable(|| published(&file, &ready))?;
    println!("prepared seq={} direct=true", ready.seq);
    if ready.pause_prepared() {
        meter::phase("paused_prepared")?;
        println!("paused PREPARED seq={} direct=true", ready.seq);
    } else if continue_after_plan {
        return run_armed(file, &found, "resume");
    }
    Ok(())
}

// Only the authenticated table is used for temporary page addresses.
// The previous merge roots and their saved levels are outside this arena.
fn project(
    file: FileBlocks,
    initial: &Header,
    streams: Streams,
    book: merge::Book,
) -> Result<(FileBlocks, discovery::Found, Restart)> {
    use planning::{Input, Placement, Work};
    use std::rc::Rc;
    let mut current = initial.clone();
    meter::phase("plan")?;
    let r = initial.staged()?;
    crate::Memory::automatic()?.check_map_budget(r.memory_mib)?;
    let placement = if r.fixed {
        Placement::Direct(streams.exclusions(initial)?)
    } else {
        Placement::Search(r.scratch())
    };
    let runs = streams.runs();
    let work = runs[2].slice(STAGES..STAGES + r.pages);
    let input = Rc::new(Input::live(&file, initial)?);
    let arena = Box::new(Work(input.clone(), work));
    let store = merge::Store::Live(file, input.clone());
    let (store, result) = merge::execute(store, &mut current, runs, book, || {
        crate::inventory::external::scratch::direct(arena, r.pages, r.run_limit, || {
            #[cfg(test)]
            if crate::journal::v5::compare::feed()? {
                return Ok(crate::sample::Projection::default());
            }
            placement.project(|opts| input.analyze(opts), initial.ipg[1], r)
        })
    });
    let (projection, directory) = result?;
    require(
        projection.writes.is_empty() && projection.pairs.is_empty(),
        "unexpected RAM capture",
    )?;
    let d = directory.ok_or("missing staged directory")?;
    let merge::Store::Live(mut file, _) = store else {
        unreachable!()
    };
    input.check()?;
    let (found, proof) = file.stable(|| {
        let found = published(&file, &current)?;
        let proof = file.preflight(&current, Check::Actual)?;
        require(proof.intact_maps(&current), "degraded staging map")?;
        Ok((found, proof))
    })?;
    require(
        r.pending() || r.counts() == d.counts,
        "projection differs from planning parameters",
    )?;
    if d.counts[0] == 0 {
        require(
            current.ipg[0] == current.ipg[1] && d.counts == [0; 3],
            "unexpected empty projection",
        )?;
        return Ok((file, found, Restart::Cancel("empty_write_set")));
    }
    let resolved = if r.pending() {
        current.resolved(d.counts)?
    } else {
        current.clone()
    };
    let runs = streams.runs();
    planning::capacities(&resolved, runs[0].len(), runs[2].len())?;
    let mut next = resolved.next(PLANNING, resolved.progress + 1);
    next.root_start = current.progress % STAGES;
    next.root_len = 1;
    meter::phase("plan_manifest")?;
    let hash = proof.assemble(&mut file, &resolved, &d, &streams)?;
    let root = planning::checkpoint(&next, hash)?;
    next.root = try_sha256(&root)?;
    validate_next(&current, &next)?;
    file.store(streams.addr(2, next.root_start)? as u64, &root)?;
    file.stable(|| {
        require(
            matches!(streams.restore(&next,&file)?,Some(Saved::Plan(sum)) if sum==hash),
            "checkpoint verification",
        )
    })?;
    publish(&mut file, &current, &mut next)?;
    let found = file.stable(|| published(&file, &next))?;
    println!(
        "planning resumed={} projected=true direct=true",
        initial.progress
    );
    Ok((file, found, Restart::Copy(streams, hash)))
}
