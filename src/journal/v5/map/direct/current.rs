// SPDX-License-Identifier: GPL-2.0-only
//! Read the actual targets of a verified plan, never their journal aliases.
use super::*;
use crate::ffi::try_sha256;

pub(super) struct Proof {
    n: usize,
    digest: Hash,
}

fn rows(page: usize, n: usize, data: &Block) -> impl Iterator<Item = &[u8]> {
    let count = if page == 0 || page > n.div_ceil(46) {
        0
    } else {
        (n - (page - 1) * 46).min(46)
    };
    data.chunks_exact(88).take(count)
}

fn record(digest: &mut Sha256, addr: usize, block: &Block) -> Result<Hash> {
    let hash = try_sha256(block)?;
    digest.update(&(addr as u64).to_le_bytes())?;
    digest.update(&hash)?;
    Ok(hash)
}

pub(super) fn verify(
    h: &Header,
    n: usize,
    start: Option<usize>,
    fetch: impl Fn(u64, &mut Block) -> Result<()>,
    read: &impl Fn(usize, &mut Block, bool) -> Result<Page>,
) -> Result<Proof> {
    let mut index = [0; BS];
    let mut actual = [0; BS];
    let mut progress = state::Progress::new(h, start);
    let mut targets = Sha256::new()?;
    let mut root = Sha256::new()?;
    for j in 0..h.root_len {
        fetch(j as u64, &mut index)?;
        root.update(&index)?;
        for row in rows(j, n, &index) {
            let (addr, batch) = (number(row, 0), number(row, 8));
            require(addr < h.blocks, "invalid plan target")?;
            match read(addr, &mut actual, true)? {
                Page::Exact => (),
                Page::Missing => {
                    return Err(format!(
                        "read block {addr}: unreadable target after two retries"
                    ));
                }
                Page::Retried => {
                    // No spare exists for W. Confirm a recovered read before
                    // accepting even an unconstrained, interrupted target.
                    let mut again = [0; BS];
                    require(
                        read(addr, &mut again, false)? == Page::Exact && actual == again,
                        "inconsistent target reread",
                    )?;
                }
            }
            let hash = record(&mut targets, addr, &actual)?;
            let (new, old) = reader::payload_hashes(row);
            progress
                .observe(h, batch, hash == new, old.map(|v| v == hash))
                .map_err(|why| format!("{why} at block {addr} batch {batch}"))?;
        }
    }
    require(root.finish()? == h.root, "index changed during state check")?;
    let digest = targets.finish()?;
    let bounds = if h.phase == ROLLBACK {
        format!(
            " forward_min={} forward_max={} from_history={}",
            progress.bounds.0,
            progress.bounds.1,
            start.is_some()
        )
    } else {
        String::new()
    };
    println!(
        "state_check phase={} progress={} targets={n} confirmed={} current={} remaining={}{bounds} consistent=true",
        h.phase, h.progress, progress.confirmed, progress.current, progress.remaining
    );
    Ok(Proof { n, digest })
}

impl Proof {
    // The selected map and index have already been matched to the mirror.
    // Detect changes even in targets for which either version is acceptable.
    pub(super) fn unchanged(
        &self,
        h: &Header,
        disk: &[Block],
        map: usize,
        index: usize,
    ) -> Result<()> {
        let mut targets = Sha256::new()?;
        bounded::Geometry::from(h).walk(
            h.map_hash,
            |j, page| {
                *page = disk[h.physical(h.maps[map] + j as usize)];
                Ok(())
            },
            |s, offset, start, len| {
                if s == index {
                    for j in 0..len.min((h.root_len as u64).saturating_sub(offset)) {
                        let page = &disk[h.physical((start + j) as usize)];
                        for row in rows((offset + j) as usize, self.n, page) {
                            let addr = number(row, 0);
                            record(
                                &mut targets,
                                addr,
                                disk.get(addr).ok_or("invalid plan target")?,
                            )?;
                        }
                    }
                }
                Ok(())
            },
        )?;
        require(
            targets.finish()? == self.digest,
            "targets changed during open",
        )
    }
}
