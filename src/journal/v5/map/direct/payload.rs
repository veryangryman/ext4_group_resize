// SPDX-License-Identifier: GPL-2.0-only
//! Stream the two data copies in logical order. Each page is independently
//! authenticated by the selected index, including the sparse undo sequence.
use super::*;

// Bind the mirror to every readable page (even a damaged peer). The list
// of confirmed missing physical addresses is kept separately in Verified.
pub(super) struct Proof {
    pub end: usize,
    pub hashes: [Hash; 2],
}

pub(super) struct Digests([Sha256; 2]);

impl Digests {
    pub fn new() -> Result<Self> {
        Ok(Self([Sha256::new()?, Sha256::new()?]))
    }
    pub fn add(&mut self, copy: usize, hash: &Hash) -> Result<()> {
        self.0[copy].update(hash)
    }
    pub fn finish(self) -> Result<[Hash; 2]> {
        let [a, b] = self.0;
        Ok([a.finish()?, b.finish()?])
    }
}

pub(super) fn verify(
    h: &Header,
    map: &bounded::Checked<impl Fn(u64, &mut Block) -> Result<()>>,
    [n, u]: [usize; 2],
    fetch: impl Fn(u64, &mut Block) -> Result<()>,
    read: &impl Fn(usize, &mut Block, bool) -> Result<Page>,
    result: &mut Verified,
    mut overlay: Option<&mut overlay::Overlay>,
) -> Result<Proof> {
    let mut data = Digests::new()?;
    meter::blocks("check_payload", 0, n + u)?;
    let mut logical = h.root_len;
    let mut page = [0; BS];
    let mut runs = [0..0, 0..0];
    let before = result.missing.len();
    let mut degraded = [0usize; 2];
    // Rewind the index, not the data streams. Read only the used part
    // of each row in the map, without one binary search per payload page.
    for (side, (kind, count)) in [("redo", n), ("undo", u)].into_iter().enumerate() {
        if count == 0 {
            continue;
        }
        let end = logical + count;
        let mut digest = Sha256::new()?;
        for j in 0..h.root_len {
            fetch(j as u64, &mut page)?;
            digest.update(&page)?;
            if j == 0 || j > n.div_ceil(46) {
                continue;
            }
            let rows = (n - (j - 1) * 46).min(46);
            for row in page.chunks_exact(88).take(rows) {
                let (new, old) = reader::payload_hashes(row);
                let expected = if side == 0 {
                    new
                } else if let Some(hash) = old {
                    hash
                } else {
                    continue;
                };
                require(logical < end, "payload count")?;
                let mut original = [0; 2];
                for (s, run) in runs.iter_mut().enumerate() {
                    if Range::is_empty(run) {
                        *run = map.run(s, logical as u64)?.ok_or("payload outside map")?;
                    }
                    original[s] = run.next().ok_or("empty payload run")? as usize;
                }
                let (pair, missing) = compare(
                    h,
                    read,
                    (kind, logical..logical + 1, expected),
                    &|s, _| Ok(original[s]),
                    true,
                )?;
                result.add_missing(h, missing)?;
                if let Some(patches) = &mut overlay {
                    let target = number(row, 0);
                    let physical = h.physical(original[pair.selected]);
                    patches.push(side, target, physical, expected);
                    if side == 1 && !result.undo_ends.is_empty() {
                        *result
                            .undo_ends
                            .get_mut(number(row, 8))
                            .ok_or("invalid undo batch")? += 1;
                    }
                    if side == 0 && h.recipe.is_none() {
                        let end = result
                            .legacy_ends
                            .get_mut(number(row, 8))
                            .ok_or("invalid legacy batch")?;
                        *end = logical - h.root_len + 1;
                    }
                }
                for (s, hash) in pair.digests.iter().enumerate() {
                    if let Some(hash) = hash {
                        data.add(s, hash)?;
                    }
                }
                degraded[side] += usize::from(pair.digests != [Some(expected); 2]);
                logical += 1;
                meter::advance(1)?;
            }
        }
        require(
            digest.finish()? == h.root,
            "index changed during payload check",
        )?;
        require(logical == end, "payload count")?;
    }
    if !result.undo_ends.is_empty() {
        let mut total = 0;
        for end in &mut result.undo_ends {
            total += *end;
            *end = total;
        }
        require(total == u, "undo schedule length")?;
    }
    map.walk(|_, _, _, _| Ok(()))?;
    let hashes = data.finish()?;
    meter::phase("verify_views")?;
    println!(
        "payload_check redo={n} undo={u} degraded_redo={} degraded_undo={} missing={} verified=true",
        degraded[0],
        degraded[1],
        result.missing.len() - before
    );
    Ok(Proof {
        end: logical,
        hashes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    // Different row boundaries in D0 and D1. Neither has to start a new
    // row where the index ends, or where redo gives way to undo.
    fn addr(s: usize, j: usize) -> usize {
        match s {
            0 if j < 5 => 300 + j,
            0 => 600 + j - 5,
            1 if j < 51 => 400 + j,
            _ => 250 + j - 51,
        }
    }

    fn fixture(old: &[usize]) -> (Header, Vec<Block>) {
        let mut h = Header {
            seq: 2,
            phase: PREPARED,
            rows: 4,
            root_len: 3,
            manifests: [[1; 32], [2; 32]],
            ..test_header()
        };
        let mut disk = vec![[0; BS]; 660];
        let mut map = [0; BS];
        for (i, (s, off, len)) in [(0, 0, 5), (0, 5, 55), (1, 0, 51), (1, 51, 9)]
            .into_iter()
            .enumerate()
        {
            for (k, value) in [s, off, addr(s, off), len].into_iter().enumerate() {
                put(&mut map, 32 * i + 8 * k, value);
            }
        }
        h.map_hash = sha256(&map);
        for a in h.maps {
            disk[a] = map;
        }
        let mut index = [[0; BS]; 3];
        plan::prefix(&mut index[0], &h, [47, old.len(), 0], 8);
        for j in 0..47 {
            let row = &mut index[1 + j / 46][(j % 46) * 88..];
            put(row, 0, 700 + j);
            put(row, 8, j / 6);
            let new = [1 + j as u8; BS];
            row[24..56].copy_from_slice(&sha256(&new));
            for s in 0..2 {
                disk[addr(s, 3 + j)] = new;
            }
            if let Some(i) = old.iter().position(|&x| x == j) {
                let undo = [100 + j as u8; BS];
                put32(row, 16, 1);
                row[56..88].copy_from_slice(&sha256(&undo));
                for s in 0..2 {
                    disk[addr(s, 50 + i)] = undo;
                }
            }
        }
        h.root = sha256(index.as_flattened());
        for s in 0..2 {
            for (i, page) in index.iter().enumerate() {
                disk[addr(s, i)] = *page;
            }
        }
        (h, disk)
    }

    #[test]
    fn read_each_payload_once_and_skip_unused_capacity() {
        for rows in [&[][..], &[0, 45, 46][..]] {
            let (mut h, disk) = fixture(rows);
            let expected: Vec<_> = (3..50 + rows.len())
                .flat_map(|j| [addr(0, j), addr(1, j)])
                .collect();
            for phase in [PREPARED, APPLYING, VERIFIED, ROLLBACK] {
                h.phase = phase;
                let seen = RefCell::new(Vec::new());
                let result = super::super::verify(&h, Check::Plan, |a, b, _| {
                    if !h.maps.contains(&a) && !matches!(a,300..=302|400..=402) {
                        seen.borrow_mut().push(a);
                    }
                    *b = disk[a];
                    Ok(Page::Exact)
                })
                .unwrap();
                assert_eq!(seen.take(), expected);
                result.unchanged(&h, &disk).unwrap();
            }
        }
    }

    #[test]
    fn bind_all_targets_even_if_their_contents_are_unconstrained() {
        let (mut h, mut disk) = fixture(&[0, 45, 46]);
        h.phase = APPLYING;
        h.progress = 1;
        disk.resize(747, [0; BS]);
        for j in 0..6 {
            disk[700 + j] = disk[addr(0, 3 + j)];
        }
        disk[706][..512].fill(7);
        disk[745] = disk[addr(0, 51)];
        disk[746] = disk[addr(0, 52)];
        let check = |disk: &[Block]| {
            let seen = RefCell::new(Vec::new());
            let proof = super::super::verify(&h, Check::State(None), |a, b, _| {
                if a >= 700 {
                    seen.borrow_mut().push(a);
                }
                *b = disk[a];
                Ok(Page::Exact)
            })
            .unwrap();
            assert_eq!(seen.take(), (700..747).collect::<Vec<_>>());
            proof
        };
        let proof = check(&disk);
        proof.unchanged(&h, &disk).unwrap();
        // Torn current batch, then an originally free target in a later batch.
        for a in [706, 730] {
            disk[a][0] ^= 1;
            check(&disk).unchanged(&h, &disk).unwrap();
            assert_eq!(
                proof.unchanged(&h, &disk).unwrap_err(),
                "targets changed during open"
            );
            disk[a][0] ^= 1;
        }
    }

    #[test]
    fn interrupted_target_must_still_be_readable_and_stable() {
        let (mut h, mut disk) = fixture(&[]);
        h.phase = APPLYING;
        disk.resize(747, [0; BS]);
        let check = |missing: bool, changed: bool| {
            super::super::verify(&h, Check::State(None), |a, b, retry| {
                *b = disk[a];
                if a == 700 {
                    if missing {
                        return Ok(Page::Missing);
                    }
                    if retry {
                        return Ok(Page::Retried);
                    }
                    b[0] ^= u8::from(changed);
                }
                Ok(Page::Exact)
            })
        };
        check(false, false).unwrap().unchanged(&h, &disk).unwrap();
        assert_eq!(
            check(false, true).err().as_deref(),
            Some("inconsistent target reread")
        );
        assert_eq!(
            check(true, false).err().as_deref(),
            Some("read block 700: unreadable target after two retries")
        );
    }

    #[test]
    fn simultaneous_repairs_follow_both_fragmented_streams_and_old_spares() {
        let (mut h, mut disk) = fixture(&[0, 45, 46]);
        for a in [addr(1, 51), addr(1, 6)] {
            disk[h.spare + h.original.len()] = disk[a];
            disk[a].fill(0);
            h.original.push(a);
        }
        let faults = [h.maps[0], addr(1, 1), addr(0, 6), h.spare];
        let verified = super::super::verify(&h, Check::Plan, |a, out, _| {
            if faults.contains(&a) {
                return Ok(Page::Missing);
            }
            *out = disk[a];
            Ok(Page::Exact)
        })
        .unwrap();
        assert_eq!(verified.repairs.len(), 4);
        let mut next = h.clone();
        for (p, (kind, logical, original, peer)) in verified.repairs.iter().zip([
            ("map", 0, h.maps[0], h.maps[1]),
            ("index", 1, addr(1, 1), addr(0, 1)),
            ("redo", 6, addr(0, 6), h.spare + 1),
            ("undo", 51, addr(1, 51), addr(0, 51)),
        ]) {
            assert_eq!(
                (p.kind, p.logical, p.original, p.peer),
                (kind, logical, original, peer)
            );
            assert_eq!(p.digest, sha256(&disk[peer]));
            next.original.push(original);
            disk[next.physical(original)] = disk[peer];
        }
        let check = |disk: &[Block]| {
            super::super::verify(&next, Check::Plan, |a, out, _| {
                assert!(!faults.contains(&a));
                *out = disk[a];
                Ok(Page::Exact)
            })
            .unwrap()
            .check_repaired(&next, &verified.repairs)
        };
        check(&disk).unwrap();
        // Even with a good peer, a partial reconstruction must not be
        // accepted as a verified replacement of a multi-page object.
        disk[addr(1, 2)][0] ^= 1;
        assert_eq!(check(&disk).unwrap_err(), "reconstructed index mismatch");
    }

    #[test]
    fn missing_and_damaged_peers_are_bound_to_their_logical_offsets() {
        let (mut h, mut disk) = fixture(&[0, 45, 46]);
        let retired = addr(1, 52);
        h.original.push(retired);
        let missing = addr(0, 4);
        let damaged = addr(0, 51);
        disk[h.spare] = disk[retired];
        disk[retired].fill(0);
        disk[damaged][0] ^= 1;
        let check = |disk: &[Block]| {
            super::super::verify(&h, Check::Plan, |a, b, _| {
                assert_ne!(a, retired);
                if a == missing {
                    return Ok(Page::Missing);
                }
                *b = disk[a];
                Ok(Page::Exact)
            })
        };
        let result = check(&disk).unwrap();
        assert_eq!(result.missing, [missing]);
        disk[missing].fill(0);
        result.unchanged(&h, &disk).unwrap();
        for a in [damaged, h.spare, addr(0, 3), addr(1, 51)] {
            disk[a][1] ^= 1;
            assert_eq!(
                result.unchanged(&h, &disk).unwrap_err(),
                "payload changed during open"
            );
            disk[a][1] ^= 1;
        }
        for a in [addr(1, 4), addr(1, 51)] {
            disk[a][2] ^= 1;
            assert_eq!(check(&disk).err().as_deref(), Some("both copies damaged"));
            disk[a][2] ^= 1;
        }
    }

    #[test]
    fn recheck_the_entire_index_while_reading_targets() {
        let (h, mut disk) = fixture(&[]);
        disk.resize(747, [0; BS]);
        let started = std::cell::Cell::new(false);
        let result = super::super::verify(&h, Check::State(None), |a, buf, _| {
            *buf = disk[a];
            if a == 700 {
                started.set(true);
            }
            if started.get() && a == addr(0, 2) {
                // Change only padding, leaving every target and hash intact.
                buf[BS - 1] ^= 1;
            }
            Ok(Page::Exact)
        });
        assert_eq!(
            result.err().as_deref(),
            Some("index changed during state check")
        );
    }

    #[test]
    fn changed_index_or_map_invalidates_payload_pass() {
        let (h, disk) = fixture(&[0, 45, 46]);
        for (a, why) in [
            (addr(0, 2), "index changed during payload check"),
            (h.maps[0], "map hash mismatch"),
        ] {
            let started = std::cell::Cell::new(false);
            let result = super::super::verify(&h, Check::Plan, |x, buf, _| {
                *buf = disk[x];
                if x == addr(0, 3) {
                    started.set(true);
                }
                if started.get() && x == a {
                    buf[3 * 32 + 24] ^= 1;
                }
                Ok(Page::Exact)
            });
            assert_eq!(result.err().as_deref(), Some(why));
        }
    }
}
