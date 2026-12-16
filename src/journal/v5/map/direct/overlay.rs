// SPDX-License-Identifier: GPL-2.0-only
//! Random access to both filesystem versions, without loading the volume.
//! Only selected, verified journal addresses are indexed. Recheck bytes
//! on every access, never fall through to a torn W on a journal error.
pub(super) mod allocation;
mod inodes;
use super::*;
use crate::ffi::try_sha256;
use allocation::{CheckAllocation, Journal};

pub(super) struct Overlay {
    // Same order as the data streams: redo, then sparse undo.
    pub(super) patches: [Vec<Patch>; 2],
    pub(super) bytes: usize,
    limit: usize,
}

impl Overlay {
    pub(super) fn available(&self) -> usize {
        self.limit - self.bytes
    }

    pub fn new(n: usize, u: usize) -> Result<Self> {
        Self::allocate(n, u, crate::inventory::proof::index_limit()?)
    }

    fn allocate(n: usize, u: usize, limit: usize) -> Result<Self> {
        let mut patches = [Vec::new(), Vec::new()];
        let mut bytes = 0;
        for (v, count) in patches.iter_mut().zip([n, u]) {
            require(
                count <= (limit - bytes) / size_of::<Patch>(),
                "projection index budget",
            )?;
            v.try_reserve_exact(count)
                .map_err(|_| "projection allocation failed")?;
            bytes += v.capacity() * size_of::<Patch>();
            require(bytes <= limit, "projection index budget")?;
        }
        Ok(Self {
            patches,
            bytes,
            limit,
        })
    }

    pub fn push(&mut self, stream: usize, target: usize, physical: usize, hash: Hash) {
        self.patches[stream].push(Patch {
            target,
            physical,
            hash,
        });
    }

    fn sort(&mut self) -> Result<()> {
        for patches in &mut self.patches {
            patches.sort_unstable_by_key(|p| p.target);
            require(
                patches.windows(2).all(|p| p[0].target < p[1].target),
                "duplicate projection target",
            )?;
        }
        Ok(())
    }

    pub(super) fn block(
        &self,
        h: &Header,
        side: usize,
        addr: usize,
        out: &mut Block,
        read: &impl Fn(usize, &mut Block, bool) -> Result<Page>,
    ) -> Result<Option<BlockDigest>> {
        require(addr < h.blocks, "projection outside volume")?;
        // Source uses undo for protected W only. Formerly free W and
        // blocks outside the write set retain their actual bytes.
        let patches = &self.patches[1 - side];
        let patch = patches
            .binary_search_by_key(&addr, |p| p.target)
            .ok()
            .map(|i| &patches[i]);
        let physical = patch.map_or(addr, |p| p.physical);
        require(
            read(physical, out, false)? == Page::Exact,
            "projection read failed",
        )?;
        let Some(p) = patch else { return Ok(None) };
        let digest = BlockDigest::verify(out, &p.hash)?.ok_or_else(|| {
            format!("projection payload changed at block {physical} for target {addr}")
        })?;
        Ok(Some(digest))
    }

    fn reserve_offsets(&mut self, count: usize) -> Result<Vec<usize>> {
        require(
            count <= (self.limit - self.bytes) / size_of::<usize>(),
            "replay order budget",
        )?;
        let mut offsets = Vec::new();
        offsets
            .try_reserve_exact(count)
            .map_err(|_| "replay order allocation")?;
        self.bytes += offsets.capacity() * size_of::<usize>();
        require(self.bytes <= self.limit, "replay order budget")?;
        Ok(offsets)
    }

    pub fn undo_counts(&mut self, batches: usize) -> Result<Vec<usize>> {
        let mut counts = self.reserve_offsets(batches)?;
        counts.resize(batches, 0);
        Ok(counts)
    }

    // Most plans are ascending except for the final superblock. In
    // general only the rows WITHIN each batch are guaranteed to be
    // sorted. Save the inverse permutation before projection sorting.
    pub fn replay_order(&mut self, stream: usize) -> Result<Vec<usize>> {
        let writes = &self.patches[stream];
        let n = writes.len();
        let ordinary = n - usize::from(writes.last().is_some_and(|p| p.target == 0));
        if writes[..ordinary].is_sorted_by_key(|p| p.target) {
            return Ok(Vec::new());
        }
        let mut order = self.reserve_offsets(n)?;
        order.extend(0..n);
        order.sort_unstable_by_key(|&i| self.patches[stream][i].target);
        Ok(order)
    }

    pub fn into_replay(mut self, stream: usize, mut order: Vec<usize>) -> Vec<Patch> {
        let mut writes = std::mem::take(&mut self.patches[stream]);
        if order.is_empty() {
            if writes.first().is_some_and(|p| p.target == 0) {
                writes.rotate_left(1);
            }
        } else {
            // order[i] is the original position of the i-th sorted row.
            for i in 0..order.len() {
                while order[i] != i {
                    let dest = order[i];
                    writes.swap(i, dest);
                    order.swap(i, dest);
                }
            }
        }
        writes
    }

    pub fn check(
        &mut self,
        h: &Header,
        map: &bounded::Checked<impl Fn(u64, &mut Block) -> Result<()>>,
        check: Check,
        read: &impl Fn(usize, &mut Block, bool) -> Result<Page>,
        pairs: usize,
        fetch: impl Fn(u64, &mut Block) -> Result<()>,
    ) -> Result<()> {
        self.sort()?;
        let mut block = [0; BS];
        require(
            read(h.control, &mut block, false)? == Page::Exact
                && try_sha256(&block)? == h.control_hash,
            "projection control mismatch",
        )?;
        let available = self.available();
        let [writes, undo] = &self.patches;
        let n = writes.len();
        let u = undo.len();
        let names = ["source", "target"];
        if matches!(check, Check::Overlay(_)) {
            // Independent sparse fixtures need no valid superblock.
            println!(
                "overlay_check targets={n} protected={u} bytes={} journal_bytes=0 inode_bytes=0 inventory_limit={available}",
                self.bytes
            );
            for (side, name) in names.into_iter().enumerate() {
                let mut digest = Sha256::new()?;
                for addr in writes.iter().map(|p| p.target).chain([h.control]) {
                    self.block(h, side, addr, &mut block, read)?;
                    digest.update(&(addr as u64).to_le_bytes())?;
                    digest.update(&block)?;
                }
                println!(
                    "overlay_digest side={name} hash={}",
                    binding::hex(&digest.finish()?)
                );
            }
            return Ok(());
        }

        let journal = Journal::new(h, map, available)?;
        let journal_bytes = journal.bytes();
        let mut geometry = |side| {
            self.block(h, side, 0, &mut block, read)?;
            let geo = crate::image::Header::snapshot(&block, h.blocks as u64 * BS as u64)?;
            plan::check_geometry(&geo, h, side)?;
            Ok::<_, String>(geo)
        };
        let views = [geometry(0)?, geometry(1)?];
        require(views[0].bpg == views[1].bpg, "changed blocks per group")?;
        let [pins, other] = views.each_ref().map(|g| plan::Pins {
            lpf: g.lpf,
            orphan: g.orphan,
            stable: g.stable,
        });
        pins.check(other, h, pairs)?;
        let mut sets = inodes::Sets::new(views[0].groups, h.ipg, available - journal_bytes)?;
        let limit = available - journal_bytes - sets.bytes;
        println!(
            "overlay_check targets={n} protected={u} bytes={} journal_bytes={journal_bytes} inode_bytes={} inventory_limit={limit}",
            self.bytes, sets.bytes
        );
        let get = |side| {
            let overlay = &self;
            move |addr: u64, buf: &mut Block| {
                overlay.block(
                    h,
                    side,
                    usize::try_from(addr).map_err(|_| "projection address overflow")?,
                    buf,
                    read,
                )
            }
        };
        // The staged plan has its own verify_plan timer. Only split the
        // active recovery check, including forward and undo preflight.
        let recovery = matches!(check, Check::Recovery(_));
        for (side, name) in names.into_iter().enumerate() {
            if recovery {
                meter::phase(["verify_views_source", "verify_views_target"][side])?;
            }
            let geo = &views[side];
            let mut allocation = CheckAllocation::new(h, self, &journal, side == 1);
            let root = crate::ffi::view::stream::root(
                geo,
                limit,
                crate::inventory::bounded::Observe {
                    inodes: Some(&mut sets.bits[side]),
                    allocated: &mut |span| allocation.visit(span),
                    phases: recovery.then_some(&crate::inventory::bounded::VIEWS[side]),
                },
                h.verify,
                h.op,
                get(side),
            )?;
            let occupied = allocation.finish(h.blocks)?;
            println!(
                "allocation_check side={name} occupied_targets={occupied} free_targets={} control={} journal_free=true exclusions_free=true",
                self.patches[0].len() - occupied,
                h.control
            );
            if root != h.manifests[side] {
                return Err(format!("{name} projection manifest mismatch"));
            }
            println!(
                "view_check side={name} ipg={} root={} matched=true",
                geo.ipg,
                binding::hex(&root)
            );
        }
        drop(journal);
        if recovery {
            meter::phase("verify_views_pairs")?;
        }
        let budget = matches!(check, Check::Objects(_) | Check::Recovery(_))
            .then_some(available - sets.bytes);
        if let Some(mapping) = sets.verify(h, pins, n, pairs, fetch, budget)? {
            if recovery {
                meter::phase("verify_views_objects")?;
            }
            let rows = plan::Pairs::new(pairs, |i| mapping.moves[i]);
            let counts = crate::inventory::proof::objects::compare(
                &views,
                [&get(0), &get(1)],
                mapping.numbers(),
                |n| rows.forward(n),
            )?;
            require(counts.objects == mapping.occupied, "object count mismatch")?;
            println!(
                "object_check occupied={} references={} pair_bytes={} matched=true",
                counts.objects,
                counts.references,
                mapping.moves.capacity() * size_of::<(u32, u32)>()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_keeps_journal_order_and_accounts_for_the_permutation() {
        for (targets, extra) in [
            (&[0][..], false),
            (&[2, 5, 8], false),
            (&[2, 5, 8, 0], false),
            (&[9, 11, 3, 7, 8, 1, 2], true),
            (&[9, 11, 3, 7, 8, 1, 2, 0], true),
        ] {
            let bytes =
                targets.len() * (size_of::<Patch>() + usize::from(extra) * size_of::<usize>());
            let make = |limit| {
                let mut view = Overlay::allocate(targets.len(), 0, limit).unwrap();
                for (i, &target) in targets.iter().enumerate() {
                    view.push(0, target, 100 + i, [i as u8; 32]);
                }
                view
            };
            if extra {
                assert_eq!(
                    make(bytes - 1).replay_order(0).unwrap_err(),
                    "replay order budget"
                );
            }
            let mut view = make(bytes);
            let order = view.replay_order(0).unwrap();
            assert_eq!(view.bytes, bytes);
            view.sort().unwrap();
            let rows = view.into_replay(0, order);
            assert_eq!(rows.len(), targets.len());
            for (i, row) in rows.iter().enumerate() {
                assert_eq!(
                    (row.target, row.physical, row.hash),
                    (targets[i], 100 + i, [i as u8; 32])
                );
            }
        }
    }

    #[test]
    fn compare_every_block_with_the_snapshot_overlay() {
        let h = Header {
            blocks: 64,
            ..test_header()
        };
        let disk: Vec<Block> = (0..64).map(|i| [i; BS]).collect();
        let mut overlay = Overlay::allocate(3, 2, 4096).unwrap();
        let redo = [(39, 61), (12, 59), (0, 60)];
        let undo = [(39, 62), (0, 63)];
        for (stream, rows) in [redo.as_slice(), undo.as_slice()].into_iter().enumerate() {
            for &(addr, physical) in rows {
                overlay.push(stream, addr, physical, sha256(&disk[physical]));
            }
        }
        overlay.sort().unwrap();
        for (side, rows) in [undo.as_slice(), redo.as_slice()].into_iter().enumerate() {
            let view = crate::ffi::view::View::new(
                &disk,
                rows.iter().map(|&(a, p)| (a, &disk[p])).collect(),
            )
            .unwrap();
            let mut out = [0; BS];
            for addr in (0..h.blocks).rev() {
                let digest = overlay
                    .block(&h, side, addr, &mut out, &|physical, block, retry| {
                        assert!(!retry);
                        *block = disk[physical];
                        Ok(Page::Exact)
                    })
                    .unwrap();
                assert_eq!(&out, view.block(addr).unwrap());
                assert_eq!(digest.is_some(), rows.iter().any(|&(a, _)| a == addr));
            }
            assert!(
                overlay
                    .block(&h, side, h.blocks, &mut out, &|_, _, _| unreachable!())
                    .is_err()
            );
        }
    }

    #[test]
    fn never_substitute_live_bytes_for_a_failed_journal_reread() {
        let h = test_header();
        let mut overlay = Overlay::allocate(1, 0, 1024).unwrap();
        overlay.push(0, 3, 150, sha256(&[1; BS]));
        let mut out = [0; BS];
        for (missing, why) in [
            (true, "projection read failed"),
            (
                false,
                "projection payload changed at block 150 for target 3",
            ),
        ] {
            let err = overlay.block(&h, 1, 3, &mut out, &|physical, buf, _| {
                assert_eq!(physical, 150);
                buf.fill(2);
                Ok(if missing { Page::Missing } else { Page::Exact })
            });
            assert_eq!(err.unwrap_err(), why);
        }
    }

    #[test]
    fn projection_shares_index_budget_with_inventory() {
        let size = 5 * size_of::<Patch>();
        assert_eq!(Overlay::allocate(3, 2, size).unwrap().bytes, size);
        assert!(Overlay::allocate(3, 2, size - 1).is_err());
        assert!(Overlay::allocate(usize::MAX, 0, size).is_err());
        let mut overlay = Overlay::allocate(2, 0, size).unwrap();
        overlay.push(0, 4, 1, [0; 32]);
        overlay.push(0, 4, 2, [1; 32]);
        assert_eq!(overlay.sort().unwrap_err(), "duplicate projection target");
    }
}
