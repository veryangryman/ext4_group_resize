// SPDX-License-Identifier: GPL-2.0-only
//! Restart from a prepared v5 journal on either test transport.
use super::*;

pub(super) fn replay(
    disk: &mut [Block],
    rollback: bool,
    limit: Option<usize>,
    io: &mut Io,
) -> Result<()> {
    let mut h = scan(disk)?;
    require(h.phase != PLANNING, "no prepared plan")?;
    if h.terminal() || (h.phase == VERIFIED && !rollback) {
        require(!rollback, "terminal decision prevents rollback")?;
        return completion::finish(disk, h, usize::MAX, false, io);
    }
    io.opened(&h)?;
    let map = Map::read(disk, &h, io)?;
    let reader = reader::Reader::open(disk, &h, &map, io)?;
    let damaged = h
        .positions()
        .iter()
        .filter(|&&a| disk[a] != h.encode())
        .count();
    if h.phase == VERIFIED {
        plan::check_actual(disk, &h, &Map::fixed(&h)?, 1)?;
        completion::fsck(disk, "verified.img")?;
    }
    h.publish(disk, io)?;
    println!(
        "reopened seq={} progress={} repaired_headers={damaged} bad_copies={}",
        h.seq, h.progress, io.warnings
    );
    if !io.relocate(disk, &mut h, &map)? {
        return Ok(());
    }
    if rollback && h.phase != ROLLBACK {
        h = h.next(ROLLBACK, 0);
        h.publish(disk, io)?;
    } else if h.phase == PREPARED {
        h = h.next(APPLYING, 0);
        h.publish(disk, io)?;
    }
    reader.replay(disk, &mut h, &map, io, limit.unwrap_or(usize::MAX))?;
    drop(map);
    // A numeric limit requests a crash point, even at the last batch.
    if limit.is_none() {
        return completion::finish(disk, scan(disk)?, usize::MAX, false, io);
    }
    println!(
        "snapshot phase={} progress={} batches={}",
        h.phase,
        h.progress,
        h.batches()
    );
    Ok(())
}
