// SPDX-License-Identifier: GPL-2.0-only
//! The plan may already be gone. Only the authenticated map authorizes
//! the original physical ranges. Spares survive until both step-two slots.
use super::*;
use block_io::Page;
use std::ops::Range;

const HELD: &str = "cleanup held: unreadable image, pointers retained";
// Only disposable stream pages share a barrier. No progress is published
// within step one, so any incomplete batch can be erased again on restart.
// Keep the first readback early (1 MiB). Once it succeeds, allow up to
// 16 MiB between barriers without buffering the pages or their addresses.
const FIRST_ERASE_BATCH: usize = 256;
const ERASE_BATCH: usize = 4096;

fn readable(
    file: &FileBlocks,
    h: &Header,
    ranges: &[Range<usize>],
    missing: &[usize],
) -> Result<()> {
    let mut page = [0; BS];
    for retry in [true, false] {
        let mut repeat = false;
        for addr in ranges.iter().cloned().flatten().chain(h.fixed_body()) {
            if missing.binary_search(&addr).is_ok() {
                continue; // active map page, repaired separately
            }
            match file.page(addr, &mut page, retry)? {
                Page::Exact => (),
                Page::Retried => repeat = true,
                Page::Missing => {
                    println!("read block {addr}: EIO confirmed retries=2");
                    return Err(HELD.into());
                }
            }
        }
        if !repeat {
            return Ok(());
        }
    }
    Err("inconsistent cleanup reads".into())
}

pub(super) fn erase_streams<T: BlockIo>(
    io: &mut T,
    h: &Header,
    ranges: &[Range<usize>],
    next: &mut Header,
    verify: impl Fn(&T, usize, &Block) -> Result<()>,
) -> Result<()> {
    confirm(io, h)?;
    meter::blocks("erase_streams", 0, ranges.iter().map(Range::len).sum())?;
    let mut addresses = ranges.iter().cloned().flatten().peekable();
    let mut limit = FIRST_ERASE_BATCH;
    while addresses.peek().is_some() {
        // Clone the iterator, not the map. Always replay the exact physical
        // addresses, including when a batch crosses a gap or a stream end.
        let checked = addresses.clone().take(limit);
        for addr in addresses.by_ref().take(limit) {
            io.write_block(addr as u64, &ZERO)?;
        }
        io.sync()?;
        let mut count = 0;
        for addr in checked {
            verify(io, addr, &ZERO)?;
            count += 1;
        }
        meter::advance(count)?;
        limit = ERASE_BATCH;
    }
    // Detect damage to an earlier batch before releasing the last map.
    meter::phase("verify_erasure")?;
    for addr in ranges.iter().cloned().flatten() {
        verify(io, addr, &ZERO)?;
    }
    publish(io, h, next)
}

pub(super) fn advance(
    file: &mut FileBlocks,
    found: &discovery::Found,
    checked: bool,
) -> Result<discovery::Found> {
    let h = &found.header;
    let (ranges, verified, repair) = file.stable(|| {
        let verified = file.preflight(h, Check::Actual)?;
        if !checked {
            check(&file.descriptor_path())?;
        }
        let ranges = verified.cleanup_ranges(h, file)?;
        let repair = relocation::propose(h, &verified.repairs)?;
        file.persist()?;
        Ok((ranges, verified, repair))
    })?;
    let mut next = h.next(h.phase, 0);
    validate_next(h, &next)?;
    // A crash can leave only the first publication of a replacement.
    // Its retired address may still be unreadable. Finish the pair before
    // checking whether the physical pages are ready for erasure.
    let repaired = restore_pair(file, found)?;
    meter::phase("check_cleanup")?;
    file.stable(|| readable(file, h, &ranges, &verified.missing))?;
    println!(
        "direct_streams phase={} seq={} repaired={} ranges={} blocks={} replacements={}",
        h.phase,
        h.seq,
        usize::from(repaired),
        ranges.len(),
        ranges.iter().map(Range::len).sum::<usize>(),
        h.original.len()
    );
    if let Some(mut new_map) = repair {
        relocation::install(file, h, &mut new_map, &verified.repairs, Check::Map)?;
        // The original physical address still failed its read probes.
        return Err(HELD.into());
    }
    let verify = cleanup_verifier(file)?;
    erase_streams(file, h, &ranges, &mut next, verify)?;
    file.stable(|| published(file, &next))
}
