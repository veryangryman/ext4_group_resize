// SPDX-License-Identifier: GPL-2.0-only
//! Direct forward and sparse undo replay. Use the authenticated projection in original
//! journal order until the final checkpoint, then verify actual ext4.
use super::*;
use map::direct::{Patch, Verified};
use std::ops::Range;

pub(in crate::journal::v5) fn forward(h: &Header) -> bool {
    matches!(h.phase, PREPARED | APPLYING)
}

fn offsets(ends: &[usize], batch: usize) -> Result<Range<usize>> {
    let end = *ends.get(batch).ok_or("missing batch boundary")?;
    let start = if batch == 0 { 0 } else { ends[batch - 1] };
    require(start <= end, "reversed batch boundaries")?;
    Ok(start..end)
}

fn bounds(plan: &Verified, h: &Header, batch: usize) -> Result<Range<usize>> {
    if h.phase == ROLLBACK {
        offsets(&plan.undo_ends, batch)
    } else if let Some(recipe) = &h.recipe {
        Ok(recipe.batch_rows(batch))
    } else {
        offsets(&plan.legacy_ends, batch)
    }
}

fn rows<'a>(plan: &'a Verified, h: &Header, batch: usize) -> Result<&'a [Patch]> {
    let range = bounds(plan, h, batch)?;
    plan.replay
        .get(range)
        .ok_or_else(|| "incomplete replay batch".into())
}

pub(super) fn validate(h: &Header, batch: usize, rows: &[Patch]) -> Result<()> {
    let undo = h.phase == ROLLBACK;
    require(
        (h.phase == APPLYING || undo) && batch < h.batches(),
        "invalid replay batch",
    )?;
    let superblock = h.ipg[0] != h.ipg[1] && batch + 1 == h.batches();
    require(
        !rows.is_empty() || (undo && !superblock),
        "missing replay batch",
    )?;
    if let Some(recipe) = &h.recipe {
        let width = recipe.batch_rows(batch).len();
        require(
            rows.len() == width || (undo && rows.len() < width),
            "invalid replay batch length",
        )?;
    }
    for (i, p) in rows.iter().enumerate() {
        require(
            (p.target == 0) == (superblock && i + 1 == rows.len())
                && p.target < h.blocks
                && p.target != h.control
                && p.physical < h.blocks
                && p.target != p.physical
                && (i == 0 || rows[i - 1].target < p.target),
            "invalid replay batch address",
        )?;
    }
    Ok(())
}

// Validate the whole schedule through terminal cleanup before repairing
// a header or changing direction. A new ROLLBACK always starts at zero.
fn schedule(h: &Header, plan: &Verified, undo: bool) -> Result<Header> {
    let phase = if undo { ROLLBACK } else { APPLYING };
    let start = if h.phase != phase {
        let first = h.next(phase, 0);
        validate_next(h, &first)?;
        first
    } else {
        h.clone()
    };
    let n = if undo {
        require(
            plan.undo_ends.len() == h.batches(),
            "missing undo boundaries",
        )?;
        *plan.undo_ends.last().ok_or("empty undo schedule")?
    } else {
        h.recipe
            .as_ref()
            .map_or(plan.legacy_ends[7], |r| r.counts()[0])
    };
    require(
        start.progress < start.batches() && plan.replay.len() == n,
        "invalid replay schedule",
    )?;
    for batch in start.progress..start.batches() {
        validate(&start, batch, rows(plan, &start, batch)?)?;
    }
    let mut end = start.clone();
    end.seq += start.batches() - start.progress;
    end.progress = start.batches();
    Header::decode(&end.encode(), end.volume_blocks, end.slots, end.seq % 2)?;
    decision::transitions(&end)?;
    Ok(start)
}

// Use the selected physical source and digest from the authenticated
// plan. No index or map data reread here can change the write address.
pub(super) fn replay(
    io: &mut impl BlockIo,
    h: &Header,
    rows: &[Patch],
    next: &mut Header,
) -> Result<()> {
    confirm(io, h)?;
    let verify_only = verify_only(h);
    require(!verify_only || h.phase == ROLLBACK, "guest replay disabled")?;
    let mut block = [0; BS];
    for p in rows {
        io.read_block(p.physical as u64, &mut block)?;
        require(
            crate::ffi::try_sha256(&block)? == p.hash,
            if h.phase == ROLLBACK {
                "undo changed"
            } else {
                "redo changed"
            },
        )?;
        if !verify_only {
            io.write_block(p.target as u64, &block)?;
        }
    }
    // Only the current batch can be partially durable. On any error leave
    // both progress slots untouched. Empty undo batches have no data barrier.
    if !rows.is_empty() && !verify_only {
        io.sync()?;
    }
    // Verify every destination after the shared barrier, against the
    // authenticated digest. Each progress slot still has its own barrier.
    for p in rows {
        io.read_block(p.target as u64, &mut block)?;
        require(
            crate::ffi::try_sha256(&block)? == p.hash,
            "batch verification failed",
        )?;
    }
    publish(io, h, next)
}

// Journal-only guest preparations retain the original no-write rollback.
// live::execute also requires the controller's matching boot selection.
fn verify_only(h: &Header) -> bool {
    cfg!(all(e4gr_qemu, not(test))) && !h.pause_verified()
}

pub(super) fn apply(
    file: &mut FileBlocks,
    found: &discovery::Found,
    undo: bool,
) -> Result<discovery::Found> {
    let h = &found.header;
    #[cfg(all(e4gr_qemu, not(test)))]
    FileBlocks::check_guest_pauses(h)?;
    let mode = if undo {
        Check::Undo(found.rollback_start)
    } else {
        Check::Forward
    };
    let (mut plan, mut repair, mut current) = file.stable(|| {
        let verified = file.preflight(h, mode)?;
        if verify_only(h) {
            require(
                undo && matches!(h.phase, PREPARED | ROLLBACK),
                "guest replay disabled",
            )?;
            // A restarted ROLLBACK may have come from a different executor.
            // Reject any target needing undo before repairing even one slot.
            let mut data = [0; BS];
            for row in &verified.replay {
                file.read_block(row.target as u64, &mut data)?;
                require(
                    crate::ffi::try_sha256(&data)? == row.hash,
                    "guest target needs undo",
                )?;
            }
        }
        let repair = relocation::propose(h, &verified.repairs)?;
        let start = schedule(repair.as_ref().unwrap_or(h), &verified, undo)?;
        if h.phase == VERIFIED {
            check(&file.descriptor_path())?;
        }
        file.persist()?;
        Ok((verified, repair, start))
    })?;
    let repaired = usize::from(restore_pair(file, found)?);
    let replacements = plan.repairs.len();
    if let Some(ref mut candidate) = repair {
        // Release the old projection before rebuilding it with remapped pages.
        drop(std::mem::take(&mut plan.replay));
        drop(std::mem::take(&mut plan.undo_ends));
        plan = relocation::install(file, h, candidate, &plan.repairs, mode)?;
        // The schedule was predicted before the relocation was published.
        current.provenance.clone_from(&candidate.provenance);
        require(
            schedule(candidate, &plan, undo)? == current,
            "changed replay schedule",
        )?;
    }
    let direction = if undo { "undo" } else { "forward" };
    let first = current.progress;
    println!(
        "direct_{direction} seq={} progress={first} batches={} repaired_headers={repaired} replacements={replacements} rows={} from_phase={}",
        h.seq,
        h.batches(),
        plan.replay.len(),
        h.phase
    );
    if h.phase != current.phase {
        publish(file, repair.as_ref().unwrap_or(h), &mut current)?;
    }
    // Progress in the header counts batches. Sparse undo batches can be
    // empty, so use the authenticated boundaries for the block offset.
    meter::blocks(
        if undo { "rollback" } else { "apply" },
        bounds(&plan, &current, first)?.start,
        plan.replay.len(),
    )?;
    let mut empty = 0;
    while current.progress < current.batches() {
        let batch = rows(&plan, &current, current.progress)?;
        let mut next = current.next(current.phase, current.progress + 1);
        validate_next(&current, &next)?;
        empty += usize::from(batch.is_empty());
        if current.progress == first || next.progress == current.batches() {
            println!(
                "direct_batch seq={} progress={} blocks={} repaired={repaired} replacements={replacements} superblock={}",
                current.seq,
                current.progress,
                batch.len(),
                batch.first().is_some_and(|p| p.target == 0)
            );
        }
        replay(file, &current, batch, &mut next)?;
        current = next;
        meter::advance(batch.len())?;
    }
    println!(
        "replayed direction={direction} start={first} end={} empty={empty}",
        current.progress
    );
    file.stable(|| published(file, &current))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_undo_preserves_empty_batches_and_protects_the_superblock() {
        let mut h = test_header();
        h.phase = ROLLBACK;
        h.recipe = Some(Recipe::new(h.ipg, [3, 0, 2, 7, 3, 0]).unwrap());
        let mut plan = Verified::default();
        plan.undo_ends = vec![0, 2, 2, 3];
        plan.replay = [51, 52, 0]
            .into_iter()
            .map(|target| Patch {
                target,
                physical: 301 + target,
                hash: [2; 32],
            })
            .collect();
        for (i, n) in [0, 2, 0, 1].into_iter().enumerate() {
            let group = rows(&plan, &h, i).unwrap();
            assert_eq!(group.len(), n);
            validate(&h, i, group).unwrap();
        }
        assert!(validate(&h, 3, &[]).is_err());
        assert!(validate(&h, 2, &plan.replay[2..]).is_err());
        plan.undo_ends[2] = 1;
        assert!(rows(&plan, &h, 2).is_err());
        plan.undo_ends[2] = 4;
        assert!(rows(&plan, &h, 2).is_err());
    }
}
