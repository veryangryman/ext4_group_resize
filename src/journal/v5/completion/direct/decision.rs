// SPDX-License-Identifier: GPL-2.0-only
//! Finish confirmed APPLYING, VERIFIED or fully replayed ROLLBACK without
//! writing W. A single valid terminal header binds the next restart.
use super::*;

pub(in crate::journal::v5) fn ready(h: &Header) -> bool {
    h.phase == VERIFIED || (h.phase == ROLLBACK && h.progress == h.batches())
}

fn terminal(h: &Header) -> Result<Header> {
    require(ready(h), "incomplete decision")?;
    let phase = if h.phase == VERIFIED {
        COMMITTED
    } else {
        ROLLED_BACK
    };
    let next = h.next(phase, 0);
    validate_next(h, &next)?;
    // Do not make an irrevocable decision without room for step two.
    validate_next(&next, &next.next(phase, 0))?;
    Ok(next)
}

// Validate the whole remaining sequence before the first write, even
// when the caller intends to stop after the verification checkpoint.
pub(super) fn transitions(h: &Header) -> Result<(Option<Header>, Header)> {
    let checkpoint = if h.phase == APPLYING {
        require(h.progress == h.batches(), "incomplete APPLYING")?;
        let verified = h.next(VERIFIED, 0);
        validate_next(h, &verified)?;
        Some(verified)
    } else {
        None
    };
    let next = terminal(checkpoint.as_ref().unwrap_or(h))?;
    Ok((checkpoint, next))
}

pub(super) fn finish(
    file: &mut FileBlocks,
    found: &discovery::Found,
    stop_verified: bool,
) -> Result<discovery::Found> {
    let h = &found.header;
    require(
        !stop_verified || matches!(h.phase, APPLYING | VERIFIED),
        "cannot pause this decision",
    )?;
    let mode = Check::Recovery(found.rollback_start);
    let (verified, mut repair, (mut checkpoint, mut next)) = file.stable(|| {
        // Both projections, both payload directions, W, the actual FS
        // and its independent checker must pass before even repairing B.
        let verified = file.preflight(h, mode)?;
        let repair = relocation::propose(h, &verified.repairs)?;
        let next = transitions(repair.as_ref().unwrap_or(h))?;
        check(&file.descriptor_path())?;
        file.persist()?;
        Ok((verified, repair, next))
    })?;
    let repaired = restore_pair(file, found)?;
    if let Some(ref mut candidate) = repair {
        relocation::install(file, h, candidate, &verified.repairs, mode)?;
    }
    let mut current = repair.as_ref().unwrap_or(h);
    if let Some(ref mut verified) = checkpoint {
        println!(
            "direct_verify seq={} repaired={} next_seq={}",
            current.seq,
            usize::from(repaired),
            verified.seq
        );
        publish(file, current, verified)?;
        let found = file.stable(|| published(file, verified))?;
        if stop_verified {
            return Ok(found);
        }
        current = verified;
    } else if stop_verified {
        return file.stable(|| published(file, current));
    }
    meter::phase(if next.phase == COMMITTED {
        "commit"
    } else {
        "rolled_back"
    })?;
    println!(
        "direct_decision phase={} seq={} repaired={} replacements={} next_phase={} next_seq={}",
        current.phase,
        current.seq,
        usize::from(repaired),
        verified.repairs.len(),
        next.phase,
        next.seq
    );
    publish(file, current, &mut next)?;
    file.stable(|| published(file, &next))
}
