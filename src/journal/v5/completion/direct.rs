// SPDX-License-Identifier: GPL-2.0-only
//! Replay the forward or undo batches, verify, decide and clean up on the
//! same locked file or guest disk.
pub(in crate::journal::v5) mod batch;
pub(in crate::journal::v5) mod decision;
mod mapped;
pub(in crate::journal::v5) mod prepare;
mod relocation;
use super::*;
use block_io::{BlockIo, FileBlocks};

const ZERO: Block = [0; BS];

fn expect(io: &impl BlockIo, addr: usize, expected: &Block) -> Result<()> {
    let mut page = [0; BS];
    io.read_block(addr as u64, &mut page)?;
    check_block(addr, &page, expected)
}

fn check_block(addr: usize, page: &Block, expected: &Block) -> Result<()> {
    if page != expected {
        return Err(format!("cleanup verification failed at block {addr}"));
    }
    Ok(())
}

// Own the read-only descriptor for one cleanup step. The locked handle
// stays available for writes, barriers and header validation.
fn cleanup_verifier(
    _file: &FileBlocks,
) -> Result<impl Fn(&FileBlocks, usize, &Block) -> Result<()> + use<>> {
    #[cfg(any(e4gr_qemu, e4gr_device))]
    let reader = _file.cleanup_reader()?;
    Ok(move |io: &FileBlocks, addr, expected: &Block| {
        #[cfg(any(e4gr_qemu, e4gr_device))]
        if let Some(reader) = &reader {
            return check_block(addr, &io.read_direct(reader, addr as u64)?, expected);
        }
        expect(io, addr, expected)
    })
}

// Check the two physical pairs again after the long verification. A
// missing copy may have lost even its magic in a torn write.
pub(in crate::journal::v5) fn inspect(
    io: &impl BlockIo,
    found: &discovery::Found,
) -> Result<Option<usize>> {
    let h = &found.header;
    require(
        h.terminal()
            || matches!(h.phase, PREPARED | APPLYING | ROLLBACK | VERIFIED)
            || (h.phase == PLANNING && h.recipe.is_some()),
        "not at completion",
    )?;
    require(
        io.blocks() == h.volume_blocks as u64,
        "volume length changed",
    )?;
    let mut missing = None;
    let mut pair = [[0; BS]; 2];
    let encoded = h.encode();
    for x in h.slots {
        for (i, page) in pair.iter_mut().enumerate() {
            io.read_block((x + i) as u64, page)?;
        }
        found.check_pair(x, &pair)?;
        if pair[h.seq % 2] != encoded {
            require(missing.is_none(), "no surviving completion header")?;
            missing = Some(x + h.seq % 2);
        }
    }
    require(
        found.copies == 2 - usize::from(missing.is_some()),
        "header copies changed",
    )?;
    Ok(missing)
}

fn confirm(io: &impl BlockIo, h: &Header) -> Result<()> {
    let encoded = h.encode();
    for addr in h.positions() {
        expect(io, addr, &encoded)?;
    }
    Ok(())
}

pub(in crate::journal::v5) fn restore_pair(
    io: &mut impl BlockIo,
    found: &discovery::Found,
) -> Result<bool> {
    let repair = inspect(io, found)?;
    io.before_pair(&found.header)?;
    if let Some(addr) = repair {
        io.store(addr as u64, &found.header.encode())?;
    }
    confirm(io, &found.header)?;
    io.confirmed(&found.header)?;
    Ok(repair.is_some())
}

pub(in crate::journal::v5) fn validate_next(h: &Header, next: &Header) -> Result<()> {
    require(next.follows(h), "invalid completion transition")?;
    Header::decode(&next.encode(), h.volume_blocks, h.slots, next.seq % 2)?;
    Ok(())
}

pub(in crate::journal::v5) fn publish(
    io: &mut impl BlockIo,
    h: &Header,
    next: &mut Header,
) -> Result<()> {
    confirm(io, h)?;
    // Sample exactly once, after the work being acknowledged. All copies
    // and subsequent comparisons must use this one immutable generation.
    if let Some(p) = &mut next.provenance {
        p.update()?;
    }
    let encoded = next.encode();
    for addr in next.positions() {
        io.store(addr as u64, &encoded)?;
    }
    confirm(io, next)?;
    io.confirmed(next)
}

fn published(file: &FileBlocks, next: &Header) -> Result<discovery::Found> {
    let found = file.discover()?.ok_or("missing completion publication")?;
    require(
        found.copies == 2 && found.header == *next,
        "unconfirmed completion publication",
    )?;
    Ok(found)
}

// This command may only restore and publish header pairs. Never enter
// recovery, even when a damaged checkpoint would normally cause cancellation.
pub(in crate::journal::v5) fn bind(
    mut file: FileBlocks,
    access: &binding::Access,
    copy: bool,
    fields: &[&str],
    pause: Option<usize>,
) -> Result<()> {
    let (found, mut next) = file.stable(|| {
        let found = file
            .selected_journal(access, false)?
            .ok_or("no verified header")?;
        let h = &found.header;
        let next = access.transition(h, found.copies, copy, fields)?;
        #[cfg(all(e4gr_qemu, not(test)))]
        FileBlocks::check_guest_pauses(h)?;
        Io::default().opened(h)?;
        let verified = file.preflight(h, Check::Recovery(found.rollback_start))?;
        require(
            verified.missing.is_empty(),
            "binding requires separate repair",
        )?;
        if h.phase == PLANNING {
            require(
                !matches!(
                    prepare::inspect_checkpoint(&file, h, &verified)?,
                    prepare::Restart::Cancel(_)
                ),
                "damaged checkpoint",
            )?;
        }
        if !matches!(h.phase, APPLYING | ROLLBACK) || h.progress == h.batches() {
            check(&file.descriptor_path())?;
        }
        file.persist()?;
        Ok((found, next))
    })?;
    file.arm(pause)?;
    let repaired = restore_pair(&mut file, &found)?;
    if let Some(candidate) = &mut next {
        publish(&mut file, &found.header, candidate)?;
    }
    let result = next.as_ref().unwrap_or(&found.header);
    published(&file, result)?;
    println!(
        "direct_binding repaired={} new={}",
        usize::from(repaired),
        next.is_some()
    );
    binding::Access::stopped(result);
    Ok(())
}

// Never skip an erase based on a cached zero.
fn erase_fixed<T: BlockIo>(
    io: &mut T,
    found: &discovery::Found,
    verify: impl Fn(&T, usize, &Block) -> Result<()>,
    verify_fs: impl FnOnce(&T) -> Result<()>,
) -> Result<()> {
    let h = &found.header;
    require(h.cleanup == 2, "not final cleanup")?;
    let encoded = h.encode();
    let repaired = restore_pair(io, found)?;
    println!(
        "direct_cleanup phase={} seq={} repaired={} map_pages={} spare_blocks={}",
        h.phase,
        h.seq,
        usize::from(repaired),
        h.map_len(),
        h.capacity
    );
    meter::blocks("erase_fixed", 0, 2 * h.map_len() + h.capacity as usize + 2)?;
    let erase = |io: &mut T, addr: usize| -> Result<()> {
        // Keep store's single-page barrier, using the same readback
        // as stream erasure instead of reading the just-dirtied cache.
        require((addr as u64) < io.blocks(), "write outside image")?;
        io.write_block(addr as u64, &ZERO)?;
        io.sync()?;
        verify(io, addr, &ZERO)
    };
    for addr in h.fixed_body() {
        erase(io, addr)?;
        meter::advance(1)?;
    }
    confirm(io, h)?;
    for addr in h.previous_positions() {
        erase(io, addr)?;
        meter::advance(1)?;
    }
    verify_fs(io)?;
    for addr in h.fixed_body().chain(h.previous_positions()) {
        verify(io, addr, &ZERO)?;
    }
    for addr in h.positions() {
        verify(io, addr, &encoded)?;
    }
    let [a, b] = h.positions();
    #[cfg(all(feature = "converter", not(e4gr_qemu), not(test)))]
    boundary::emit(h)?;
    meter::blocks("erase_headers", 0, 2)?;
    erase(io, a)?;
    meter::advance(1)?;
    verify(io, b, &encoded)?;
    erase(io, b)?;
    for addr in h.previous_positions().into_iter().chain(h.positions()) {
        verify(io, addr, &ZERO)?;
    }
    meter::advance(1)?;
    Ok(())
}

pub(in crate::journal::v5) fn resume(
    mut file: FileBlocks,
    found: &discovery::Found,
    pause: Option<usize>,
    action: &str,
) -> Result<()> {
    file.arm(pause)?;
    run_armed(file, found, action)
}

fn run_armed(mut file: FileBlocks, found: &discovery::Found, action: &str) -> Result<()> {
    let h = &found.header;
    if h.phase == PREPARED && h.pause_prepared() && action == "resume" {
        let mode = Check::Recovery(found.rollback_start);
        let (verified, mut repair) = file.stable(|| {
            let proof = file.preflight(h, mode)?;
            let repair = relocation::propose(h, &proof.repairs)?;
            file.persist()?;
            Ok((proof, repair))
        })?;
        restore_pair(&mut file, found)?;
        if let Some(next) = &mut repair {
            relocation::install(&mut file, h, next, &verified.repairs, mode)?;
        }
        meter::phase("paused_prepared")?;
        println!(
            "paused PREPARED seq={} direct=true",
            repair.as_ref().unwrap_or(h).seq
        );
        return Ok(());
    }
    let stop_verified = action == "verify"
        || (h.pause_verified()
            && matches!(h.phase, PREPARED | APPLYING | VERIFIED)
            && matches!(action, "apply" | "resume"));
    let undo = action == "rollback" || h.phase == ROLLBACK;
    let pending = if undo {
        h.phase != ROLLBACK || h.progress < h.batches()
    } else {
        batch::forward(h) && h.progress < h.batches()
    };
    let applied = if pending {
        Some(batch::apply(&mut file, found, undo)?)
    } else {
        None
    };
    let found = applied.as_ref().unwrap_or(found);
    let decision = if found.header.terminal() {
        None
    } else {
        Some(decision::finish(&mut file, found, stop_verified)?)
    };
    let found = decision.as_ref().unwrap_or(found);
    if stop_verified {
        require(
            found.header.phase == VERIFIED && found.copies == 2,
            "unconfirmed VERIFIED",
        )?;
        meter::phase("paused_verified")?;
        println!("paused VERIFIED seq={} direct=true", found.header.seq);
        return Ok(());
    }
    let advanced = if found.header.cleanup == 1 {
        Some(mapped::advance(&mut file, found, decision.is_some())?)
    } else {
        None
    };
    let found = advanced.as_ref().unwrap_or(found);
    let h = &found.header;
    file.stable(|| {
        file.preflight(h, Check::Actual)?;
        if advanced.is_none() {
            check(&file.descriptor_path())?;
        }
        // Old contents have no semantic value, but a known read error
        // must hold the journal even on a retired or unused spare.
        let mut page = [0; BS];
        for addr in h.fixed_body() {
            file.read_block(addr as u64, &mut page)?;
        }
        file.persist()
    })?;
    let verify = cleanup_verifier(&file)?;
    erase_fixed(&mut file, found, verify, |file| {
        file.stable(|| file.preflight(h, Check::Actual).map(|_| ()))
    })?;
    file.stable(|| {
        require(file.discover()?.is_none(), "remaining grid record")?;
        file.preflight(h, Check::Actual)?;
        check(&file.descriptor_path())
    })?;
    #[cfg(feature = "converter")]
    if let Some(mut m) = file.mirror.take() {
        m.record(&file, h, true)
            .map_err(|e| format!("image already cleaned, journal mirror receipt: {e}"))?;
    }
    meter::phase("cleaned")?;
    println!("cleaned phase={} seq={} direct=true", h.phase, h.seq);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // All writes in a batch must be flushed and read back in order.
    // Only explicit replay and stream erasure batches may share a barrier.
    struct Disk {
        blocks: u64,
        pages: BTreeMap<usize, Block>,
        writes: Vec<usize>,
        synced: usize,
        pending: std::cell::Cell<usize>,
        batch_limit: usize,
        sources: std::ops::Range<usize>,
        tear: usize,
        corrupt_on_write: Option<(usize, usize)>,
    }

    impl BlockIo for Disk {
        fn blocks(&self) -> u64 {
            self.blocks
        }
        fn read_block(&self, n: u64, out: &mut Block) -> Result<()> {
            assert!(n < self.blocks);
            let pending = self.pending.get();
            if pending != 0 && self.synced < self.writes.len() {
                // Only the next journal source may be read before the barrier.
                assert!(self.sources.contains(&(n as usize)));
                assert_eq!(n as usize, self.sources.start + pending);
            } else if pending != 0 {
                assert_eq!(n as usize, self.writes[self.synced - pending]);
                self.pending.set(pending - 1);
            }
            *out = self.pages.get(&(n as usize)).copied().unwrap_or(ZERO);
            Ok(())
        }
        fn write_block(&mut self, n: u64, data: &Block) -> Result<()> {
            assert!(self.pending.get() < self.batch_limit && n < self.blocks);
            assert_eq!(self.synced + self.pending.get(), self.writes.len());
            self.writes.push(n as usize);
            let page = self
                .pages
                .get_mut(&(n as usize))
                .expect("write outside fixed ranges");
            if self.writes.len() == self.tear {
                page[..512].copy_from_slice(&data[..512]);
                return Err("torn sector".into());
            }
            *page = *data;
            if let Some((trigger, victim)) = self.corrupt_on_write
                && n as usize == trigger
            {
                self.pages.get_mut(&victim).unwrap()[BS - 1] ^= 1;
            }
            self.pending.set(self.pending.get() + 1);
            Ok(())
        }
        fn sync(&mut self) -> Result<()> {
            assert!(self.pending.get() > 0);
            assert_eq!(self.synced + self.pending.get(), self.writes.len());
            self.synced = self.writes.len();
            Ok(())
        }
    }

    impl Disk {
        fn find(&self) -> Option<discovery::Found> {
            self.try_find().unwrap()
        }

        fn try_find(&self) -> Result<Option<discovery::Found>> {
            discovery::search(self.blocks, |addr, out| {
                for (i, b) in out.chunks_exact_mut(BS).enumerate() {
                    self.read_block(addr + i as u64, b.try_into().unwrap())?;
                }
                Ok(())
            })
        }
    }

    fn fixture(tear: usize) -> (Disk, Header) {
        let step = crate::image::GRID_STEP as usize;
        let blocks = 3 * step + 5;
        let first = Header {
            volume_blocks: blocks,
            blocks,
            slots: [1, blocks - step + 209715],
            phase: COMMITTED,
            cleanup: 1,
            seq: 13,
            root_len: 4,
            root: [7; 32],
            manifests: [[1; 32], [2; 32]],
            ..test_header()
        };
        let h = first.next(COMMITTED, 0);
        let mut pages = BTreeMap::new();
        for n in h.fixed_body() {
            pages.insert(n, [0x71; BS]);
        }
        for n in first.positions() {
            pages.insert(n, first.encode());
        }
        pages.insert(h.positions()[0], h.encode());
        pages.insert(h.positions()[1], [0x39; BS]);
        let disk = Disk {
            blocks: blocks as u64,
            pages,
            writes: Vec::new(),
            synced: 0,
            pending: std::cell::Cell::new(0),
            batch_limit: 1,
            sources: 0..0,
            tear,
            corrupt_on_write: None,
        };
        (disk, h)
    }

    #[test]
    fn final_batch_rechecks_sources_and_all_destinations_before_progress() {
        use map::direct::Patch;

        let (mut io, template) = fixture(0);
        io.batch_limit = 2;
        io.sources = 500..502;
        let ipg = [512, 512];
        let recipe = Recipe::new(ipg, [0, 1, 4, 6, 6, 0]).unwrap();
        let h = Header {
            ipg,
            root_len: recipe.sizes().0,
            recipe: Some(recipe),
            phase: APPLYING,
            progress: 1,
            seq: 6,
            cleanup: 0,
            ..template
        };
        for slot in h.positions() {
            io.pages.insert(slot, h.encode());
        }
        let rows = [0, 1].map(|i| {
            let data = [i as u8 + 1; BS];
            io.pages.insert(500 + i, data);
            io.pages.insert(600 + i, ZERO);
            Patch {
                target: 600 + i,
                physical: 500 + i,
                hash: sha256(&data),
            }
        });
        assert!(batch::validate(&h, h.progress, &rows[1..]).is_err());
        assert!(batch::validate(&h, h.progress, &[rows[1], rows[0]]).is_err());
        for target in [0, h.control, h.blocks, rows[0].physical, rows[1].target] {
            assert!(
                batch::validate(&h, h.progress, &[Patch { target, ..rows[0] }, rows[1]]).is_err()
            );
        }
        batch::validate(&h, h.progress, &rows).unwrap();
        let mut next = h.next(APPLYING, 2);
        io.pages.insert(500, ZERO);
        assert_eq!(
            batch::replay(&mut io, &h, &rows, &mut next).unwrap_err(),
            "redo changed"
        );
        assert!(io.writes.is_empty());

        io.pages.insert(500, [1; BS]);
        io.pages.insert(501, ZERO);
        assert_eq!(
            batch::replay(&mut io, &h, &rows, &mut next).unwrap_err(),
            "redo changed"
        );
        assert_eq!(io.writes, [600]);
        assert_eq!(io.synced, 0);
        io.writes.clear();
        io.pending.set(0);
        io.pages.insert(501, [2; BS]);
        io.corrupt_on_write = Some((601, 600));
        assert_eq!(
            batch::replay(&mut io, &h, &rows, &mut next).unwrap_err(),
            "batch verification failed"
        );
        assert_eq!(io.writes, [600, 601]);
        // Reopen after a failed readback, discarding outstanding checks.
        io.pending.set(0);
        io.corrupt_on_write = None;
        batch::replay(&mut io, &h, &rows, &mut next).unwrap();
        let [a, b] = next.positions();
        assert_eq!(io.writes, [600, 601, 600, 601, a, b]);
        assert_eq!(io.pages[&600], io.pages[&500]);
        assert_eq!(io.pages[&601], io.pages[&501]);
        assert_eq!(io.pages[&a], next.encode());
        assert_eq!(io.pages[&b], next.encode());
    }

    #[test]
    fn last_map_page_must_authenticate_before_first_erase() {
        let (mut io, mut h) = fixture(0);
        h.cleanup = 1;
        let [a, b] = h.maps;
        h.original.push(a + 1);
        let mut pages = [[0; BS]; 2];
        for i in 0..129 {
            let row = &mut pages[i / 128][(i % 128) * 32..];
            put(row, 0, i / 64);
            put(row, 8, i % 64);
            put(row, 16, 500 + 2 * i);
            put(row, 24, 1);
        }
        h.map_hash = sha256(pages.as_flattened());
        for base in [a, b] {
            io.pages.insert(base, pages[0]);
            io.pages.insert(h.physical(base + 1), pages[1]);
        }
        let verified = map::direct::verify(&h, Check::Map, |addr, out, _| {
            io.read_block(addr as u64, out)?;
            Ok(block_io::Page::Exact)
        })
        .unwrap();
        let ranges = verified.cleanup_ranges(&h, &io).unwrap();
        assert_eq!(ranges.len(), 129);
        assert_eq!(ranges[128], 756..757);
        // Point the last scratch run at a different, in-bounds block.
        // Even if the peer is still good, the selected copy changed.
        put(io.pages.get_mut(&h.spare).unwrap(), 16, 757);
        assert_eq!(
            verified.cleanup_ranges(&h, &io).unwrap_err(),
            "map hash mismatch"
        );
        assert!(io.writes.is_empty());
    }

    #[test]
    fn decision_requires_a_complete_checkpoint_and_two_publications() {
        for (phase, terminal) in [(VERIFIED, COMMITTED), (ROLLBACK, ROLLED_BACK)] {
            let (mut io, template) = fixture(0);
            let checkpoint = Header {
                seq: 12,
                phase,
                cleanup: 0,
                progress: if phase == ROLLBACK {
                    template.batches()
                } else {
                    0
                },
                ..template
            };
            let previous = Header {
                seq: 11,
                phase: if phase == ROLLBACK {
                    ROLLBACK
                } else {
                    APPLYING
                },
                progress: checkpoint.batches() - usize::from(phase == ROLLBACK),
                ..checkpoint.clone()
            };
            assert!(!decision::ready(&previous));
            let mut next = checkpoint.next(terminal, 0);
            let [a, b] = next.positions();
            let [first, missing] = checkpoint.positions();
            for cut in 1..=3 {
                io.tear = cut;
                io.writes.clear();
                io.synced = 0;
                io.pages.insert(first, checkpoint.encode());
                io.pages.insert(missing, ZERO);
                for slot in [a, b] {
                    io.pages.insert(slot, previous.encode());
                }
                let found = io.find().unwrap();
                assert!(decision::ready(&found.header));
                let result = restore_pair(&mut io, &found)
                    .and_then(|_| publish(&mut io, &checkpoint, &mut next));
                assert_eq!(result.unwrap_err(), "torn sector");
                assert_eq!(io.writes, [missing, a, b][..cut]);
                let recovered = io.find().unwrap();
                assert_eq!(
                    recovered.header,
                    if cut < 3 {
                        checkpoint.clone()
                    } else {
                        next.clone()
                    }
                );
                io.tear = 0;
                io.writes.clear();
                io.synced = 0;
                restore_pair(&mut io, &recovered).unwrap();
                if !recovered.header.terminal() {
                    publish(&mut io, &checkpoint, &mut next).unwrap();
                }
                let result = io.find().unwrap();
                assert_eq!(result.header, next);
                assert_eq!(result.copies, 2);
                assert!(next.fixed_body().all(|n| io.pages[&n] == [0x71; BS]));
            }
        }
    }

    #[test]
    fn stream_erasure_checks_first_mib_then_full_batches_and_tail() {
        // Cross noncontiguous ranges in both the initial and larger batches.
        let ranges = [10000..10255, 4000..8000, 20000..24194];
        let addresses: Vec<_> = ranges.iter().cloned().flatten().collect();
        assert_eq!(addresses.len(), 8449);
        let (mut io, mut next) = fixture(0);
        io.batch_limit = 4096;
        let h = Header {
            seq: next.seq - 1,
            cleanup: 1,
            ..next.clone()
        };
        for &addr in &addresses {
            io.pages.insert(addr, [0x42; BS]);
        }
        let reads = std::cell::Cell::new(0);
        mapped::erase_streams(&mut io, &h, &ranges, &mut next, |disk, addr, zero| {
            let i = reads.get();
            assert_eq!(addr, addresses[i % addresses.len()]);
            let end = match i {
                0..256 => 256,
                256..4352 => 4352,
                4352..8448 => 8448,
                _ => 8449, // Last page, then the full second pass.
            };
            assert_eq!(disk.synced, end);
            assert_eq!(disk.writes.len(), end);
            reads.set(i + 1);
            expect(disk, addr, zero)
        })
        .unwrap();
        assert_eq!(reads.get(), 2 * addresses.len());
        assert_eq!(io.writes[..addresses.len()], addresses);
        assert_eq!(io.writes[addresses.len()..], next.positions());
        assert!(h.fixed_body().all(|n| io.pages[&n] == [0x71; BS]));
    }

    #[test]
    fn stream_erasure_checks_each_batch_then_all_ranges_before_publication() {
        // The first batch crosses a gap, the second has just one page.
        let ranges = [500..755, 900..902];
        for trigger in [900, 901] {
            let (mut io, mut next) = fixture(0);
            io.batch_limit = 256;
            let h = Header {
                seq: next.seq - 1,
                cleanup: 1,
                ..next.clone()
            };
            for n in ranges.iter().cloned().flatten() {
                io.pages.insert(n, [0x42; BS]);
            }
            // Damage the first page either before or after its readback.
            io.corrupt_on_write = Some((trigger, 500));
            let error = mapped::erase_streams(&mut io, &h, &ranges, &mut next, expect).unwrap_err();
            assert_eq!(error, "cleanup verification failed at block 500");
            assert_eq!(io.writes.last(), Some(&trigger));
            assert_eq!(io.synced, if trigger == 900 { 256 } else { 257 });
            assert!(h.positions().iter().all(|n| io.pages[n] == h.encode()));
            assert!(h.fixed_body().all(|n| io.pages[&n] == [0x71; BS]));
        }
    }

    #[test]
    fn interrupt_every_stream_write_and_publication() {
        let ranges = [500..502, 900..902, 300..302];
        for cut in 1..=9 {
            let (mut io, mut next) = fixture(cut);
            io.batch_limit = 256;
            let h = Header {
                seq: next.seq - 1,
                cleanup: 1,
                ..next.clone()
            };
            let previous = Header {
                seq: h.seq - 1,
                cleanup: 0,
                phase: VERIFIED,
                ..h.clone()
            };
            for n in previous.positions() {
                io.pages.insert(n, previous.encode());
            }
            let missing = h.positions()[1];
            io.pages.insert(missing, ZERO);
            for n in ranges.iter().cloned().flatten() {
                io.pages.insert(n, [0x42; BS]);
            }
            let found = io.find().unwrap();
            assert_eq!(found.header, h);
            let order: Vec<_> = [missing]
                .into_iter()
                .chain(ranges.iter().cloned().flatten())
                .chain(next.positions())
                .collect();
            let result = restore_pair(&mut io, &found)
                .and_then(|_| mapped::erase_streams(&mut io, &h, &ranges, &mut next, expect));
            assert_eq!(result.unwrap_err(), "torn sector");
            assert_eq!(io.writes, order[..cut]);
            assert!(h.fixed_body().all(|n| io.pages[&n] == [0x71; BS]));
            io.writes.clear();
            io.synced = 0;
            io.pending.set(0);
            io.tear = 0;
            let found = io.find().unwrap();
            if cut < order.len() {
                assert_eq!(found.header, h);
                restore_pair(&mut io, &found).unwrap();
                mapped::erase_streams(&mut io, &h, &ranges, &mut next, expect).unwrap();
            } else {
                assert_eq!(found.header, next);
                assert_eq!(found.copies, 1);
            }
            assert!(
                ranges
                    .iter()
                    .cloned()
                    .flatten()
                    .all(|n| io.pages[&n] == ZERO)
            );
            let found = io.find().unwrap();
            erase_fixed(&mut io, &found, expect, |_| Ok(())).unwrap();
            assert!(io.pages.values().all(|p| *p == ZERO));
        }
    }

    #[test]
    fn interrupt_every_final_write_across_grid_windows() {
        let (_, h) = fixture(0);
        let [a, b] = h.positions();
        let order: Vec<_> = [b]
            .into_iter()
            .chain(h.fixed_body())
            .chain(h.previous_positions())
            .chain([a, b])
            .collect();
        for cut in 1..=order.len() {
            let (mut io, _) = fixture(cut);
            let selected = io.find().unwrap();
            assert_eq!(selected.copies, 1);
            assert_eq!(
                erase_fixed(&mut io, &selected, expect, |_| Ok(())).unwrap_err(),
                "torn sector"
            );
            assert_eq!(io.writes, order[..cut]);
            if cut == order.len() {
                // No sealed decision can be rediscovered after the last
                // signature disappears. Do not infer a successful erase.
                assert!(io.find().is_none());
                assert_ne!(io.pages[&b], ZERO);
                continue;
            }
            let selected = io.find().unwrap();
            assert_eq!(selected.header, h);
            io.writes.clear();
            io.synced = 0;
            io.tear = 0;
            erase_fixed(&mut io, &selected, expect, |_| Ok(())).unwrap();
            assert!(io.pages.values().all(|p| *p == ZERO));
            assert_eq!(io.pending.get(), 0);
            assert!(io.find().is_none());
        }
    }

    #[test]
    fn failed_fixed_readback_keeps_both_step_two_headers() {
        let (_, h) = fixture(0);
        let fixed: Vec<_> = h.fixed_body().collect();
        let mut order = vec![h.positions()[1]]; // repair the missing copy first
        order.extend_from_slice(&fixed);
        order.extend(h.previous_positions());
        for fail in 0..2 * fixed.len() {
            let (mut io, _) = fixture(0);
            let found = io.find().unwrap();
            let reads = std::cell::Cell::new(0);
            let verify = |disk: &Disk, addr, expected: &Block| {
                if !fixed.contains(&addr) {
                    return expect(disk, addr, expected);
                }
                let i = reads.get();
                assert_eq!(addr, fixed[i % fixed.len()]);
                assert_eq!(disk.synced, disk.writes.len());
                if i == fail {
                    return Err("read EIO".into());
                }
                reads.set(i + 1);
                expect(disk, addr, expected)
            };
            let err = erase_fixed(&mut io, &found, verify, |_| Ok(())).unwrap_err();
            assert_eq!(err, "read EIO");
            let end = if fail < fixed.len() {
                fail + 2
            } else {
                order.len()
            };
            assert_eq!(io.writes, order[..end]);

            // Restart with only the durable pages and rediscover the decision.
            io.pending.set(0);
            io.writes.clear();
            io.synced = 0;
            let recovered = io.find().unwrap();
            assert_eq!(recovered.header, h);
            assert_eq!(recovered.copies, 2);
            erase_fixed(&mut io, &recovered, expect, |_| Ok(())).unwrap();
            assert!(io.pages.values().all(|page| *page == ZERO));
        }
    }

    #[test]
    fn late_corruption_blocks_header_retirement() {
        let (mut io, h) = fixture(0);
        let old = h.previous_positions()[1];
        let [a, b] = h.positions();
        let found = io.find().unwrap();
        // The map page already passed its own readback. A second pass
        // must catch corruption before either current slot is erased.
        io.corrupt_on_write = Some((old, h.maps[0]));
        let err = erase_fixed(&mut io, &found, expect, |_| Ok(())).unwrap_err();
        assert_eq!(
            err,
            format!("cleanup verification failed at block {}", h.maps[0])
        );
        assert_eq!(io.writes.last(), Some(&old));
        assert_eq!(io.find().unwrap().copies, 2);

        // If the last copy has changed while erasing A, leave B alone.
        let (mut io, _) = fixture(0);
        io.corrupt_on_write = Some((a, b));
        let err = erase_fixed(&mut io, &found, expect, |_| Ok(())).unwrap_err();
        assert_eq!(err, format!("cleanup verification failed at block {b}"));
        assert_eq!(io.writes.last(), Some(&a));
        assert_ne!(io.pages[&b], ZERO);
        assert_eq!(io.try_find().err().as_deref(), Some("no verified header"));
    }

    #[test]
    fn stale_decision_or_failed_manifest_holds_the_pointers() {
        let (mut io, h) = fixture(0);
        let found = io.find().unwrap();
        let n = h.positions()[0];
        io.pages.get_mut(&n).unwrap()[17] ^= 1;
        assert_eq!(
            erase_fixed(&mut io, &found, expect, |_| Ok(())).unwrap_err(),
            "journal changed during open"
        );
        assert!(io.writes.is_empty());
        io.pages.insert(n, h.encode());
        let err = erase_fixed(&mut io, &found, expect, |_| Err("changed manifest".into()));
        assert_eq!(err.unwrap_err(), "changed manifest");
        assert_eq!(io.find().unwrap().copies, 2);
        assert!(
            h.fixed_body()
                .chain(h.previous_positions())
                .all(|i| io.pages[&i] == ZERO)
        );
    }
}
