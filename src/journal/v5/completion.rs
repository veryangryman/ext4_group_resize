// SPDX-License-Identifier: GPL-2.0-only
//! Completion of an offline image. Test interruptions count individual journal
//! writes. A restart is a new process with only the interrupted image.
pub(super) mod direct;
use super::*;

impl Header {
    pub(super) fn fixed_body(&self) -> impl Iterator<Item = usize> {
        self.maps
            .into_iter()
            .flat_map(|x| x..x + self.map_len())
            .chain(self.spare..self.spare + self.capacity as usize)
    }

    fn previous_positions(&self) -> [usize; 2] {
        self.slots.map(|x| x + 1 - self.seq % 2)
    }
}

use std::{fs::File, io::Write, process::Command};

pub(super) fn fsck(disk: &[Block], path: &str) -> Result<()> {
    // The test runner supplies a fresh private tmpfs directory per command.
    // Check exactly the current bytes, including any earlier header repairs.
    File::create_new(path)
        .and_then(|mut f| f.write_all(disk.as_flattened()))
        .map_err(|e| e.to_string())?;
    check(path)
}

pub(super) fn check(path: &str) -> Result<()> {
    meter::phase("e2fsck")?;
    #[cfg(test)]
    let mut checker = Command::new("e2fsck");
    #[cfg(not(test))]
    let mut checker = {
        let mut cmd = Command::new("/usr/sbin/e2fsck");
        cmd.env_clear();
        cmd
    };
    let result = checker
        .args(["-fn", path])
        .output()
        .map_err(|e| e.to_string())?;
    require(result.status.success(), "e2fsck rejected snapshot")
}

fn erase(
    disk: &mut [Block],
    addresses: impl IntoIterator<Item = usize>,
    left: &mut usize,
    io: &mut Io,
) -> Result<bool> {
    for addr in addresses {
        if *left == 0 {
            return Ok(false);
        }
        *left -= 1;
        if !io.erase(disk, addr)? {
            return Ok(false);
        }
    }
    Ok(true)
}

// Once published, the decision is authoritative even if one or both
// slots disappear during the last erases. Keep using the verified header
// on this open descriptor. A new process must rediscover its own header.
pub(super) fn finish(
    disk: &mut [Block],
    mut h: Header,
    mut left: usize,
    pause: bool,
    io: &mut Io,
) -> Result<()> {
    require(
        !pause || matches!(h.phase, APPLYING | VERIFIED),
        "cannot pause this decision",
    )?;
    io.opened(&h)?;
    io.warnings = 0;
    let side = usize::from(!matches!(h.phase, ROLLBACK | ROLLED_BACK | CANCELLED));
    if !h.terminal() {
        require(
            h.phase == VERIFIED
                || (matches!(h.phase, APPLYING | ROLLBACK) && h.progress == h.batches()),
            "incomplete batches",
        )?;
    }
    // With a terminal decision the plan may already have disappeared.
    // Step two also drops the dependency on the contents of the maps.
    let map = if h.cleanup == 2 {
        Map::fixed(&h)?
    } else {
        Map::read(disk, &h, io)?
    };
    if !h.terminal() {
        reader::Reader::open(disk, &h, &map, io)?;
    }
    fsck(disk, "before.img")?;
    plan::check_actual(disk, &h, &map, side)?;
    println!(
        "checked phase={} cleanup={} seq={} bad_copies={}",
        h.phase, h.cleanup, h.seq, io.warnings
    );
    if !h.publish_until(disk, &mut left, io)? {
        return Ok(());
    }
    if !io.relocate(disk, &mut h, &map)? {
        return Ok(());
    }
    if h.phase == APPLYING {
        h = h.next(VERIFIED, 0);
        if !h.publish_until(disk, &mut left, io)? {
            return Ok(());
        }
    }
    if pause {
        println!("paused VERIFIED seq={}", h.seq);
        return Ok(());
    }
    if !h.terminal() {
        h = h.next(
            if h.phase == VERIFIED {
                COMMITTED
            } else {
                ROLLED_BACK
            },
            0,
        );
        if !h.publish_until(disk, &mut left, io)? {
            return Ok(());
        }
    }
    if h.cleanup == 1 {
        if !erase(disk, map.streams.iter().flat_map(Runs::iter), &mut left, io)? {
            return Ok(());
        }
        h = h.next(h.phase, 0);
        if !h.publish_until(disk, &mut left, io)? {
            return Ok(());
        }
    }
    if !erase(disk, h.fixed_body(), &mut left, io)? {
        return Ok(());
    }

    // A surviving step-one slot must never point to already erased maps
    // without at least one step-two slot still available.
    if !erase(disk, h.previous_positions(), &mut left, io)? {
        return Ok(());
    }
    plan::check_actual(disk, &h, &map, side)?;
    if !erase(disk, h.positions(), &mut left, io)? {
        return Ok(());
    }
    for x in grid(disk.len())? {
        require(
            zero(&disk[x]) && zero(&disk[x + 1]),
            "remaining grid record",
        )?;
    }
    plan::check_actual(disk, &h, &map, side)?;
    fsck(disk, "after.img")?;
    println!("cleaned phase={} seq={}", h.phase, h.seq);
    Ok(())
}
