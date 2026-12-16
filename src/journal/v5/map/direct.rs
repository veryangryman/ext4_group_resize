// SPDX-License-Identifier: GPL-2.0-only
//! Verify the journal on its original descriptor before any write.
mod actual;
mod assemble;
mod current;
mod index;
mod overlay;
mod payload;
use super::*;
use crate::ffi::Sha256;
use crate::inventory::manifest::BlockDigest;
use block_io::Page;

const INTERVAL_BYTES: usize = 64 << 10;

// The executor must not silently switch to different bytes after preflight.
// Keep a digest even for a readable peer with an incorrect checksum.
#[derive(Default)]
struct Copies {
    digests: [Option<Hash>; 2],
    selected: usize,
}

#[derive(Clone, Copy)]
pub(in crate::journal::v5) struct Patch {
    pub target: usize,
    pub physical: usize,
    pub hash: Hash,
}

#[derive(Default)]
pub(in crate::journal::v5) struct Verified {
    // Reuse one authenticated projection in journal order.
    pub replay: Vec<Patch>,
    // Sparse undo: repeated end offsets are real, header-only batches.
    pub undo_ends: Vec<usize>,
    // The pre-recipe fixture encodes its eight boundaries only in rows.
    pub legacy_ends: [usize; 8],
    map: Copies,
    index: Option<Copies>,
    payload: Option<payload::Proof>,
    current: Option<current::Proof>,
    pub missing: Vec<usize>,
    pub repairs: Vec<repair::Patch>,
}

// A separate address table for PLANNING. Unlike the snapshot Runs,
// endpoints must cover the entire file, including addresses above u32.
#[derive(Clone)]
pub(in crate::journal::v5) struct Streams {
    rows: Rc<Vec<[usize; 2]>>,
    ends: [usize; 3],
}

impl Streams {
    pub fn runs(&self) -> [Runs; 3] {
        std::array::from_fn(|stream| {
            let first = if stream == 0 {
                0
            } else {
                self.ends[stream - 1]
            };
            let end = self.ends[stream];
            Runs {
                wide: Some((self.clone(), stream)),
                len: if first == end {
                    0
                } else {
                    self.rows[end - 1][0]
                },
                ..Runs::default()
            }
        })
    }

    pub fn exclusions(&self, h: &Header) -> Result<Vec<Range<usize>>> {
        let mut ranges = Vec::with_capacity(h.rows + 5);
        for (a, b) in bounded::Geometry::from(h).fixed()? {
            if a != h.control as u64 {
                ranges.push(a as usize..b as usize);
            }
        }
        let mut start = 0;
        for end in self.ends {
            let mut last = 0;
            for &[off, addr] in &self.rows[start..end] {
                ranges.push(addr - (off - last)..addr);
                last = off;
            }
            start = end;
        }
        ranges.sort_unstable_by_key(|r| r.start);
        ranges.dedup_by(|next, prev| {
            if prev.end != next.start {
                return false;
            }
            prev.end = next.end;
            true
        });
        Ok(ranges)
    }

    pub fn addr(&self, stream: usize, offset: usize) -> Result<usize> {
        let first = if stream == 0 {
            0
        } else {
            self.ends[stream - 1]
        };
        let rows = &self.rows[first..self.ends[stream]];
        let i = rows.partition_point(|r| r[0] <= offset);
        let &[logical, physical] = rows.get(i).ok_or("outside planning stream")?;
        Ok(physical - (logical - offset))
    }

    pub fn restore(
        &self,
        h: &Header,
        io: &impl block_io::BlockIo,
    ) -> Result<Option<planning::Saved>> {
        let scratch = self.rows.last().ok_or("missing scratch")?[0];
        planning::read_checkpoint(h, scratch, |s, i, out| {
            io.read_block(self.addr(s, i)? as u64, out)
        })
    }
}

impl Verified {
    fn add_missing(&mut self, h: &Header, failed: Vec<repair::Patch>) -> Result<()> {
        require(
            self.missing.len() + failed.len() <= 256,
            "too many unreadable blocks",
        )?;
        self.missing
            .extend(failed.iter().map(|p| h.physical(p.original)));
        self.repairs.extend(failed);
        Ok(())
    }

    // Keep the original D0, D1, S order for restart. The map walker
    // authenticates the entire copy only AFTER the final callback, so a
    // callback must never erase a range directly. The allocation pass
    // has already released its sorted list and the inventory indices.
    pub fn cleanup_ranges(
        &self,
        h: &Header,
        io: &impl block_io::BlockIo,
    ) -> Result<Vec<Range<usize>>> {
        require(h.terminal() && h.cleanup == 1, "no verified cleanup map")?;
        self.collect(h, io, |_, _, start, len| start..start + len)
    }

    pub fn planning_streams(&self, h: &Header, io: &impl block_io::BlockIo) -> Result<Streams> {
        require(h.phase == PLANNING, "not planning")?;
        // Header::decode restricts all PLANNING replacements to map pages.
        self.streams(h, io)
    }

    #[cfg(feature = "converter")]
    pub fn mirror_index(
        &self,
        h: &Header,
        io: &impl block_io::BlockIo,
    ) -> Result<(Streams, usize)> {
        let selected = self
            .index
            .as_ref()
            .ok_or("missing verified index")?
            .selected;
        Ok((self.streams(h, io)?, selected))
    }

    fn streams(&self, h: &Header, io: &impl block_io::BlockIo) -> Result<Streams> {
        let mut ends = [0; 3];
        let rows = self.collect(h, io, |s, offset, start, len| {
            ends[s] += 1;
            [offset + len, start + len]
        })?;
        ends[1] += ends[0];
        ends[2] += ends[1];
        Ok(Streams {
            rows: Rc::new(rows),
            ends,
        })
    }

    pub fn intact_maps(&self, h: &Header) -> bool {
        self.map.digests == [Some(h.map_hash); 2]
    }

    pub fn intact_plan(&self, h: &Header) -> bool {
        self.missing.is_empty()
            && self.intact_maps(h)
            && self
                .index
                .as_ref()
                .is_some_and(|i| i.digests == [Some(h.root); 2])
            && self
                .payload
                .as_ref()
                .is_some_and(|p| p.hashes[0] == p.hashes[1])
    }

    fn collect<T>(
        &self,
        h: &Header,
        io: &impl block_io::BlockIo,
        mut row: impl FnMut(usize, usize, usize, usize) -> T,
    ) -> Result<Vec<T>> {
        let selected = self.map.selected;
        require(
            self.map.digests[selected] == Some(h.map_hash),
            "no verified stream map",
        )?;
        let max = crate::inventory::proof::index_limit()? / size_of::<T>();
        require(h.rows <= max, "stream interval budget")?;
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(h.rows)
            .map_err(|_| "stream interval allocation")?;
        require(ranges.capacity() <= max, "stream interval budget")?;
        bounded::Geometry::from(h).walk(
            h.map_hash,
            |j, page| io.read_block(h.physical(h.maps[selected] + j as usize) as u64, page),
            |s, offset, start, len| {
                // Even an unauthenticated reread must not overflow.
                let fits = |a| a < h.blocks as u64 && len > 0 && len <= h.blocks as u64 - a;
                require(fits(start) && fits(offset), "stream range")?;
                ranges.push(row(s, offset as usize, start as usize, len as usize));
                Ok(())
            },
        )?;
        require(ranges.len() == h.rows, "stream interval count")?;
        Ok(ranges)
    }

    // Unrelated readable peers may already be degraded. For any
    // reconstructed multi-page object require both complete copies.
    pub fn check_repaired(&self, h: &Header, repairs: &[repair::Patch]) -> Result<()> {
        require(self.missing.is_empty(), "replacement read EIO")?;
        if repairs.iter().any(|p| p.kind == "map") {
            require(
                self.map.digests == [Some(h.map_hash); 2],
                "reconstructed map mismatch",
            )?;
        }
        if repairs.iter().any(|p| p.kind == "index") {
            require(
                self.index
                    .as_ref()
                    .is_some_and(|c| c.digests == [Some(h.root); 2]),
                "reconstructed index mismatch",
            )?;
        }
        Ok(())
    }

    pub fn unchanged(&self, h: &Header, disk: &[Block]) -> Result<()> {
        for (copy, expected) in self.map.digests.iter().enumerate() {
            if let Some(hash) = expected {
                let mut digest = Sha256::new()?;
                for j in 0..h.map_len() {
                    digest.update(&disk[h.physical(h.maps[copy] + j)])?;
                }
                require(digest.finish()? == *hash, "map changed during open")?;
            }
        }
        if let Some(index) = &self.index {
            let mut digests = [Sha256::new()?, Sha256::new()?];
            let mut data = payload::Digests::new()?;
            bounded::Geometry::from(h).walk(
                h.map_hash,
                |j, page| {
                    *page = disk[h.physical(h.maps[self.map.selected] + j as usize)];
                    Ok(())
                },
                |s, offset, start, len| {
                    if s < 2 && index.digests[s].is_some() {
                        let count = len.min((h.root_len as u64).saturating_sub(offset));
                        for j in 0..count {
                            digests[s].update(&disk[h.physical((start + j) as usize)])?;
                        }
                    }
                    if s < 2
                        && let Some(proof) = &self.payload
                    {
                        let first = offset.max(h.root_len as u64);
                        let end = (offset + len).min(proof.end as u64);
                        for j in first..end {
                            let addr = h.physical((start + (j - offset)) as usize);
                            if self.missing.binary_search(&addr).is_err() {
                                data.add(s, &crate::ffi::try_sha256(&disk[addr])?)?;
                            }
                        }
                    }
                    Ok(())
                },
            )?;
            if let Some(proof) = &self.payload {
                require(
                    data.finish()? == proof.hashes,
                    "payload changed during open",
                )?;
            }
            for (digest, expected) in digests.into_iter().zip(index.digests) {
                if let Some(hash) = expected {
                    require(digest.finish()? == hash, "index changed during open")?;
                }
            }
            if let Some(proof) = &self.current {
                proof.unchanged(h, disk, self.map.selected, index.selected)?;
            }
        }
        Ok(())
    }
}

// Pairwise comparison does not authorize choosing individual pages.
// Only a complete copy matching the header may be interpreted as rows.
fn compare(
    h: &Header,
    read: &impl Fn(usize, &mut Block, bool) -> Result<Page>,
    object: (&'static str, Range<usize>, Hash),
    original_at: &impl Fn(usize, usize) -> Result<usize>,
    retry: bool,
) -> Result<(Copies, Vec<repair::Patch>)> {
    let (kind, range, expected) = &object;
    let count = range.len();
    let mut result = Copies::default();
    let mut missing = Vec::new();
    let mut digest = [Sha256::new()?, Sha256::new()?];
    let mut complete = [true; 2];
    let mut same = true;
    let mut repeat = false;
    let mut pages = [[0; BS]; 2];
    for j in range.clone() {
        let mut failed = None;
        let mut physical = [0; 2];
        for copy in 0..2 {
            let original = original_at(copy, j)?;
            let addr = h.physical(original);
            physical[copy] = addr;
            match read(addr, &mut pages[copy], retry)? {
                Page::Exact => (),
                Page::Retried => repeat = true,
                Page::Missing => {
                    println!(
                        "error=EIO kind={kind} copy={copy} logical={j} original={original} physical={addr} retries=2"
                    );
                    complete[copy] = false;
                    require(missing.len() < 256, "too many unreadable blocks")?;
                    failed = Some((copy, original));
                    continue;
                }
            }
            digest[copy].update(&pages[copy])?;
        }
        // Retain the exact peer address and digest from this pass.
        // No patch escapes unless an entire copy authenticates below.
        if let Some((copy, original)) = failed {
            missing.push(repair::Patch {
                original,
                peer: physical[1 - copy],
                digest: crate::ffi::try_sha256(&pages[1 - copy])?,
                kind,
                copy,
                logical: j,
            });
        }
        same &= pages[0] == pages[1];
    }
    if repeat {
        // No second retry round, no partial object from the first pass.
        require(retry && missing.is_empty(), "inconsistent object reads")?;
        return compare(h, read, object, original_at, false);
    }
    for (copy, state) in digest.into_iter().enumerate() {
        if complete[copy] {
            let hash = state.finish()?;
            result.digests[copy] = Some(hash);
            if hash != *expected {
                println!(
                    "warning=hash_mismatch kind={kind} copy={copy} logical={} blocks={count}",
                    range.start
                );
            }
        }
    }
    let good = result.digests.map(|d| d == Some(*expected));
    result.selected = match good {
        [true, true] => {
            require(same, "copy conflict")?;
            0
        }
        [false, false] => return Err("both copies damaged".into()),
        [first, _] => usize::from(!first),
    };
    Ok((result, missing))
}

fn skipped(check: Check) {
    if check == Check::Actual {
        return;
    }
    if check != Check::Map {
        println!("index_check skipped=no_active_index");
    }
    if check.payloads() {
        println!("payload_check skipped=no_active_index");
    }
    if matches!(check, Check::State(_)) || check.projection() {
        println!("state_check skipped=no_active_index");
        if check.projection() {
            println!("overlay_check skipped=no_active_index");
        }
    }
}

fn open_map<F: Fn(u64, &mut Block) -> Result<()>>(
    h: &Header,
    read_map: F,
) -> Result<bounded::Checked<F>> {
    let mut pending: Vec<_> = h
        .original
        .iter()
        .copied()
        .filter(|&x| !h.map_page(x))
        .collect();
    let used = h.recipe.as_ref().map_or(h.blocks, |r| r.sizes().1) as u64;
    let checked = bounded::Checked::open_with(
        h.into(),
        h.map_hash,
        INTERVAL_BYTES,
        read_map,
        |stream, offset, start, len| {
            let a = start as usize;
            let end = a + len as usize; // Geometry::area checked the upper bound.
            require(
                !discovery::overlaps(h.volume_blocks, a, len as usize),
                "stream on search grid",
            )?;
            if let Some(r) = &h.recipe {
                let i = r.excluded.partition_point(|x| x.end <= a);
                require(
                    r.excluded.get(i).is_none_or(|x| x.start >= end),
                    "journal in exclusion",
                )?;
            }
            if stream < 2 && offset < used {
                let limit = a + len.min(used - offset) as usize;
                pending.retain(|&x| x < a || x >= limit);
            }
            Ok(())
        },
    )?;
    require(pending.is_empty(), "replacement outside journal body")?;
    let [d0, _, scratch] = checked.lengths;
    if h.recipe.is_some() {
        planning::capacities(h, d0 as usize, scratch as usize)?;
    }
    if !matches!(h.phase, PLANNING | CANCELLED) {
        require(h.root_len < d0 as usize, "index length")?;
    }
    Ok(checked)
}

// Visit only the active prefixes of D0 and D1. The callback may compare
// bytes but must not write anything until the final map hash is checked.
#[cfg(feature = "converter")]
pub(in crate::journal::v5) fn mirror_targets(
    h: &Header,
    read_map: impl Fn(u64, &mut Block) -> Result<()>,
    mut visit: impl FnMut(usize, usize) -> Result<()>,
) -> Result<()> {
    let checked = open_map(h, read_map)?;
    let used = h.staged()?.sizes().1 as u64;
    require(used <= checked.lengths[0], "plan outside journal")?;
    checked.walk(|stream, offset, start, len| {
        require(
            start < h.blocks as u64 && len <= h.blocks as u64 - start,
            "journal range",
        )?;
        if stream < 2 {
            for j in 0..len.min(used.saturating_sub(offset)) {
                visit(h.physical((start + j) as usize), (offset + j) as usize)?;
            }
        }
        Ok(())
    })
}

// Verify the proposed map before writing either copy. Read filesystem
// bytes from the actual volume, never through the proposed placement.
pub(in crate::journal::v5) fn initial_root(
    h: &Header,
    io: &impl block_io::BlockIo,
    page: impl Fn(usize) -> Block,
) -> Result<Hash> {
    let checked = open_map(h, |i, out| {
        *out = page(i as usize);
        Ok(())
    })?;
    let (root, _, _) = actual::measure(
        h,
        0,
        0,
        None,
        |limit| overlay::allocation::Journal::new(h, &checked, limit),
        &|a, out| {
            io.read_block(a as u64, out)?;
            Ok(None)
        },
    )?;
    Ok(root)
}

pub(in crate::journal::v5) fn verify_fixed(
    h: &Header,
    check: Check,
    read: impl Fn(usize, &mut Block, bool) -> Result<Page>,
) -> Result<()> {
    actual::verify(
        h,
        check,
        0,
        "fixed",
        |limit| overlay::allocation::Journal::fixed(h, limit),
        &read,
    )
}

pub(in crate::journal::v5) fn verify(
    h: &Header,
    check: Check,
    read: impl Fn(usize, &mut Block, bool) -> Result<Page>,
) -> Result<Verified> {
    // Header::decode and discovery already validated the fixed addresses.
    if h.cleanup == 2 {
        println!("map_check skipped=cleanup_step_2");
        skipped(check);
        verify_fixed(h, check, read)?;
        return Ok(Verified::default());
    }
    let (map, missing) = compare(
        h,
        &read,
        ("map", 0..h.map_len(), h.map_hash),
        &|copy, j| Ok(h.maps[copy] + j),
        true,
    )?;
    let selected = map.selected;
    let mut result = Verified {
        map,
        ..Verified::default()
    };
    result.add_missing(h, missing)?;
    let read_map = |j: u64, page: &mut Block| {
        let addr = h.physical(h.maps[selected] + j as usize);
        require(read(addr, page, false)? == Page::Exact, "map reread failed")
    };
    let checked = open_map(h, read_map)?;
    let [d0, d1, scratch] = checked.lengths;
    let copies = result
        .map
        .digests
        .iter()
        .filter(|&&hash| hash == Some(h.map_hash))
        .count();
    println!(
        "map_check pages={} rows={} copies={copies} selected={selected} missing={} d0={d0} d1={d1} scratch={scratch} passes={} interval_bytes={}",
        h.map_len(),
        h.rows,
        result.missing.len(),
        checked.scans,
        checked.bytes
    );
    if !matches!(check, Check::Map | Check::Actual) && h.phase != PLANNING && !h.terminal() {
        check_parameters(h)?;
        require(
            h.recipe.as_ref().is_none_or(|r| r.sizes().0 == h.root_len),
            "index length",
        )?;
        index::verify(h, &checked, read_map, &read, check, &mut result)?;
    } else {
        skipped(check);
    }
    result.missing.sort_unstable();
    actual::verify(
        h,
        check,
        result.replay.capacity() * size_of::<Patch>()
            + result.undo_ends.capacity() * size_of::<usize>(),
        "mapped",
        |limit| overlay::allocation::Journal::new(h, &checked, limit),
        &read,
    )?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn fixture() -> (Header, Block) {
        let mut page = [0; BS];
        for (s, start) in [301, 401].into_iter().enumerate() {
            put(&mut page, s * 32, s);
            put(&mut page, s * 32 + 16, start);
            put(&mut page, s * 32 + 24, 3);
        }
        let h = Header {
            rows: 2,
            map_hash: sha256(&page),
            ..test_header()
        };
        (h, page)
    }

    #[test]
    fn planning_rows_keep_wide_addresses_and_separate_stream_offsets() -> Result<()> {
        let high = (u32::MAX as usize) + 100;
        let streams = Streams {
            rows: vec![[1, high], [3, 13], [3, high + 3], [2, 25], [5, high + 6]].into(),
            ends: [2, 3, 5],
        };
        for (s, expected) in [
            vec![high - 1, 11, 12],
            vec![high, high + 1, high + 2],
            vec![23, 24, high + 3, high + 4, high + 5],
        ]
        .into_iter()
        .enumerate()
        {
            let run = &streams.runs()[s];
            assert!(run.iter().eq(expected.iter().copied()));
            assert!(
                run.slice(1..run.len())
                    .iter()
                    .eq(expected[1..].iter().copied())
            );
            assert!(run.get(run.len()).is_none());
            for (i, addr) in expected.iter().enumerate() {
                assert_eq!(streams.addr(s, i)?, *addr);
            }
            assert!(streams.addr(s, expected.len()).is_err());
        }
        Ok(())
    }

    #[test]
    fn active_index_never_fetches_payload_and_binds_both_mirror_copies() {
        let (mut h, mut map) = fixture();
        h.root_len = 2;
        h.phase = PREPARED;
        h.seq = 2;
        h.manifests = [[1; 32], [2; 32]];
        put(&mut map, 24, 16);
        put(&mut map, 56, 16);
        h.map_hash = sha256(&map);
        let mut index = [[0; BS]; 2];
        plan::prefix(&mut index[0], &h, [8, 0, 0], 8);
        for i in 0..8 {
            put(&mut index[1], i * 88, i + 500);
            put(&mut index[1], i * 88 + 8, i);
        }
        h.root = sha256(index.as_flattened());
        let mut disk = vec![[0; BS]; 403];
        for addr in h.maps {
            disk[addr] = map;
        }
        for start in [301, 401] {
            disk[start..start + 2].copy_from_slice(&index);
        }
        let check = |h: &Header, disk: &[Block]| {
            verify(h, Check::Index, |addr, buf, _| {
                assert!(
                    h.maps.contains(&addr) || matches!(addr, 301 | 302 | 401 | 402),
                    "unexpected I/O at {addr}"
                );
                *buf = disk[addr];
                Ok(Page::Exact)
            })
        };
        for phase in [PREPARED, APPLYING, ROLLBACK, VERIFIED] {
            h.phase = phase;
            let verified = check(&h, &disk).unwrap();
            assert!(verified.index.is_some());
            verified.unchanged(&h, &disk).unwrap();
        }
        disk[301][0] ^= 1;
        let verified = check(&h, &disk).unwrap();
        assert_eq!(verified.index.as_ref().unwrap().selected, 1);
        for addr in [301, 402] {
            disk[addr][0] ^= 1;
            assert_eq!(
                verified.unchanged(&h, &disk).unwrap_err(),
                "index changed during open"
            );
            disk[addr][0] ^= 1;
        }
        h.original.push(311); // Past the ten used pages of D0.
        assert_eq!(
            check(&h, &disk).err().as_deref(),
            Some("replacement outside plan")
        );
        h.original.clear();
        for phase in [PLANNING, COMMITTED, ROLLED_BACK, CANCELLED] {
            h.phase = phase;
            for check in [
                Check::Plan,
                Check::State(None),
                Check::Overlay(None),
                Check::Views(None),
                Check::Objects(None),
            ] {
                let verified = verify(&h, check, |addr, buf, _| {
                    assert!(h.maps.contains(&addr));
                    *buf = map;
                    Ok(Page::Exact)
                })
                .unwrap();
                assert!(verified.index.is_none());
                assert!(verified.payload.is_none());
                assert!(verified.current.is_none());
            }
        }
    }

    #[test]
    fn map_reads_only_selected_complete_copy_after_probe() {
        let (mut h, page) = fixture();
        let [a, b] = h.maps;
        let calls = RefCell::new(Vec::new());
        let verified = verify(&h, Check::Map, |addr, buf, retry| {
            calls.borrow_mut().push((addr, retry));
            if addr == a {
                return Ok(Page::Missing);
            }
            *buf = page;
            Ok(Page::Exact)
        })
        .unwrap();
        assert_eq!(verified.missing, [a]);
        assert_eq!(calls.take(), [(a, true), (b, true), (b, false)]);
        h.cleanup = 2;
        h.phase = COMMITTED;
        verify(&h, Check::Map, |_, _, _| {
            panic!("erased maps must not be read")
        })
        .unwrap();
    }

    #[test]
    fn transient_rechecks_whole_pair_and_detects_changes_on_reread() {
        let (h, page) = fixture();
        let [a, b] = h.maps;
        let calls = RefCell::new(Vec::new());
        for change in [false, true] {
            let result = verify(&h, Check::Map, |addr, buf, retry| {
                let mut trace = calls.borrow_mut();
                trace.push((addr, retry));
                *buf = page;
                if change && trace.len() == 5 {
                    put(buf, 16, 300);
                }
                Ok(if trace.len() == 2 {
                    Page::Retried
                } else {
                    Page::Exact
                })
            });
            assert_eq!(
                calls.take(),
                [(a, true), (b, true), (a, false), (b, false), (a, false)]
            );
            assert_eq!(
                result.err().as_deref(),
                change.then_some("map hash mismatch")
            );
        }
    }

    #[test]
    fn mirror_must_match_even_the_damaged_readable_peer() {
        let (mut h, page) = fixture();
        let [a, b] = h.maps;
        h.original.push(a);
        let spare = h.spare;
        let mut disk = vec![[0; BS]; spare + 1];
        disk[spare] = page;
        let verified = verify(&h, Check::Map, |addr, buf, _| {
            *buf = disk[addr];
            Ok(Page::Exact)
        })
        .unwrap();
        verified.unchanged(&h, &disk).unwrap();
        disk[a][0] ^= 1;
        verified.unchanged(&h, &disk).unwrap();
        for addr in [spare, b] {
            disk[addr][0] ^= 1;
            assert_eq!(
                verified.unchanged(&h, &disk).unwrap_err(),
                "map changed during open"
            );
            disk[addr][0] ^= 1;
        }
        h.original.push(304);
        assert_eq!(
            verify(&h, Check::Map, |_, buf, _| {
                *buf = page;
                Ok(Page::Exact)
            })
            .err()
            .as_deref(),
            Some("replacement outside journal body")
        );
    }
}
