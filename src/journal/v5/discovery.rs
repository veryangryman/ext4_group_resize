// SPDX-License-Identifier: GPL-2.0-only
//! Read the entire v5 grid before consulting ext4 or allocating the test mirror.
use super::*;
use crate::image::GRID_STEP;

type Pair = [Block; 2];

pub(super) struct Found {
    pub header: Header,
    pub copies: usize,
    pub rollback_start: Option<usize>,
    pairs: Vec<(usize, Box<Pair>)>,
}

impl Found {
    // A later read of a damaged slot must not silently change the decision.
    pub fn unchanged(&self, disk: &[Block]) -> Result<()> {
        require(
            disk.len() == self.header.volume_blocks,
            "volume length changed",
        )?;
        for x in self.header.slots {
            self.check_pair(x, &disk[x..x + 2])?;
        }
        Ok(())
    }

    pub fn check_pair(&self, x: usize, actual: &[Block]) -> Result<()> {
        let same = match self.pairs.iter().find(|(n, _)| *n == x) {
            Some((_, saved)) => actual == saved.as_slice(),
            None => actual.iter().all(|b| !marked(b)),
        };
        require(same, "journal changed during open")
    }
}

pub(super) fn marked(b: &Block) -> bool {
    b.starts_with(b"E4GRJNL")
}

// Rebase the end-anchored iterator to the window containing start. This
// keeps validation independent of both the volume and interval lengths.
fn near(blocks: usize, start: usize) -> impl Iterator<Item = usize> {
    let end = blocks - ((blocks - 1 - start) / GRID_STEP as usize) * GRID_STEP as usize;
    let base = end.saturating_sub(GRID_STEP as usize);
    Grid::V5
        .positions((blocks - base) as u64)
        .map(move |n| base + n as usize)
}

fn on_grid(blocks: usize, addr: usize) -> bool {
    addr < blocks
        && near(blocks, addr)
            .take_while(|&x| x <= addr)
            .any(|x| x == addr)
}

pub(super) fn overlaps(blocks: usize, start: usize, len: usize) -> bool {
    near(blocks, start)
        .find(|&x| x + 1 >= start)
        .is_some_and(|x| x < start + len)
}

pub(super) fn check_slots(blocks: usize, slots: [usize; 2]) -> Result<()> {
    require(
        slots[0] < slots[1] && slots.iter().all(|&a| on_grid(blocks, a)),
        "unexpected journal position",
    )
}

pub(super) fn check_grid(h: &Header) -> Result<()> {
    for start in h.maps {
        require(
            !overlaps(h.volume_blocks, start, h.map_len()),
            "map on search grid",
        )?;
    }
    require(
        !overlaps(h.volume_blocks, h.spare, h.capacity as usize),
        "spares on search grid",
    )?;
    for &addr in &h.original {
        require(
            !overlaps(h.volume_blocks, addr, 1),
            "replacement on search grid",
        )?;
    }
    Ok(())
}

pub(super) fn search(
    blocks: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<Option<Found>> {
    require(
        (16..=(usize::MAX / BS) as u64).contains(&blocks),
        "unsupported volume length",
    )?;
    let mut pairs = Vec::with_capacity(2);
    let mut buf = [[0; BS]; 2];
    let mut probes = 0u64;
    let mut marked_positions = 0u64;
    for x in Grid::V5.positions(blocks) {
        read(x, buf.as_flattened_mut())?;
        probes += 1;
        if buf.iter().any(marked) {
            marked_positions += 1;
            if pairs.len() < 2 {
                pairs.push((x as usize, Box::new(buf)));
            }
        }
    }
    println!(
        "discovery blocks={blocks} probes={probes} bytes={} marked_positions={marked_positions}",
        probes * 2 * BS as u64
    );
    if pairs.is_empty() {
        return Ok(None);
    }
    require(
        marked_positions <= 2,
        "unexpected journal signatures on grid",
    )?;
    // Never follow an on-disk pointer to complete the search. Only after
    // the last probe may a sealed slot identify its two physical positions.
    let b = pairs
        .iter()
        .flat_map(|(_, pair)| pair.iter())
        .find(|b| marked(b) && sha256(&b[..4064]) == b[4064..])
        .ok_or("no verified header")?;
    let blocks = blocks as usize;
    let slots = [number(b, 96), number(b, 104)];
    check_slots(blocks, slots)?;
    require(
        pairs.iter().all(|(x, _)| slots.contains(x)),
        "unexpected journal position",
    )?;
    let mut records = decode_history(blocks, slots, pairs.iter().map(|(_, pair)| pair.as_slice()))?;
    let rollback_start = state::rollback_start(&records);
    let header = records.pop().unwrap();
    check_grid(&header)?;
    println!(
        "journal_grid a={} b={} generations={}",
        slots[0],
        slots[1],
        records.len() + 1
    );
    let encoded = header.encode();
    let copies = pairs
        .iter()
        .filter(|(_, pair)| pair[header.seq % 2] == encoded)
        .count();
    Ok(Some(Found {
        header,
        copies,
        rollback_start,
        pairs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locate(blocks: u64, entries: &[(usize, Block)]) -> Result<Found> {
        search(blocks, |addr, out| {
            out.fill(0);
            for (n, page) in entries {
                if *n == addr as usize {
                    out[..BS].copy_from_slice(page);
                } else if *n == addr as usize + 1 {
                    out[BS..].copy_from_slice(page);
                }
            }
            Ok(())
        })?
        .ok_or("empty".into())
    }

    #[test]
    fn newest_singleton_beats_two_previous_copies_across_windows() {
        let blocks = 3 * GRID_STEP as usize + 5;
        let [a, b] = [1, blocks - GRID_STEP as usize + 209715];
        let start = Header {
            volume_blocks: blocks,
            blocks,
            slots: [a, b],
            ..test_header()
        };
        let prepared = Header {
            root_len: 4,
            root: [8; 32],
            manifests: [[7; 32]; 2],
            ..start.next(PREPARED, 0)
        };
        let applying = prepared.next(APPLYING, 0);
        let mut entries = [
            (a, prepared.encode()),
            (a + 1, start.encode()),
            (b, prepared.encode()),
            (b + 1, applying.encode()),
        ];
        let found = locate(blocks as u64, &entries).unwrap();
        assert_eq!((found.header, found.copies), (applying, 1));
        entries[3].1[0] ^= 1;
        let recovered = locate(blocks as u64, &entries).unwrap();
        assert_eq!((recovered.header, recovered.copies), (prepared.clone(), 2));
        entries[3].1 = Header {
            uuid: [6; 16],
            ..prepared.next(APPLYING, 0)
        }
        .encode();
        assert_eq!(
            locate(blocks as u64, &entries).err().as_deref(),
            Some("invalid transition")
        );
        entries[3].1 = prepared.next(APPLYING, 0).encode();
        entries[0].1 = [0; BS];
        entries[2].1 = [0; BS];
        assert!(locate(blocks as u64, &entries).is_err());
    }

    #[test]
    fn late_error_or_signature_cannot_hide_behind_two_valid_copies() {
        let slots = [52428, 209715];
        let blocks = 2 * GRID_STEP;
        let h = Header {
            volume_blocks: blocks as usize,
            blocks: blocks as usize,
            slots,
            ..test_header()
        }
        .encode();
        for fail in [false, true] {
            let mut calls = Vec::new();
            let result = search(blocks, |x, out| {
                calls.push(x);
                assert_eq!(out.len(), 2 * BS);
                out.fill(0);
                if slots.contains(&(x as usize)) {
                    out[BS..].copy_from_slice(&h);
                }
                if x == GRID_STEP + 209715 {
                    if fail {
                        return Err("late EIO".into());
                    }
                    out[..8].copy_from_slice(b"E4GRJNL4");
                }
                Ok(())
            });
            assert_eq!(
                calls,
                [52428, 209715, GRID_STEP + 52428, GRID_STEP + 209715]
            );
            assert_eq!(
                result.err().as_deref(),
                Some(if fail {
                    "late EIO"
                } else {
                    "unexpected journal signatures on grid"
                })
            );
        }
    }

    #[test]
    fn starts_and_range_intersections_match_full_walk() {
        for short in 0..=32 {
            let blocks = 2 * GRID_STEP as usize + short;
            let all: Vec<_> = Grid::V5
                .positions(blocks as u64)
                .map(|x| x as usize)
                .collect();
            for n in (0..40).chain(all.iter().flat_map(|&x| x.saturating_sub(2)..=x + 2)) {
                assert_eq!(on_grid(blocks, n), all.contains(&n));
                for len in [1, 2, 3, blocks - n] {
                    assert_eq!(
                        overlaps(blocks, n, len),
                        all.iter().any(|&x| n < x + 2 && x < n + len)
                    );
                }
            }
        }
    }

    #[test]
    fn slot_change_after_preflight_blocks_replay() {
        let h = test_header();
        let mut disk = vec![[0; BS]; h.blocks];
        let [a, b] = h.positions();
        disk[a] = h.encode();
        let found = locate(h.blocks as u64, &[(a, disk[a])]).unwrap();
        found.unchanged(&disk).unwrap();
        disk[b] = disk[a];
        assert!(found.unchanged(&disk).is_err());
        disk[b] = [0; BS];
        disk[a][0] ^= 1;
        assert!(found.unchanged(&disk).is_err());
    }
}
