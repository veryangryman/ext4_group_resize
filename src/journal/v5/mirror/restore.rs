// SPDX-License-Identifier: GPL-2.0-only
//! Repair only the active journal. A valid current slot on the image is
//! mandatory. Never replay a decision, a target or scratch from the mirror.
use super::*;
use block_io::Page;
use completion::direct;

struct Change {
    addr: usize,
    offset: u64,
    before: Hash,
    after: Hash,
}

impl Change {
    fn load(&self, mirror: &File, page: &mut Block) -> Result<()> {
        mirror.read_exact_at(page, self.offset).map_err(io)?;
        require(try_sha256(page)? == self.after, "mirror page changed")
    }
}

fn active_plan(h: &Header) -> bool {
    h.phase != PLANNING && !h.terminal()
}

fn offset(start: u64, page: u64) -> Result<u64> {
    page.checked_mul(BS as u64)
        .and_then(|n| start.checked_add(n))
        .ok_or_else(|| "mirror offset overflow".into())
}

// Compare only pages named by the current header and its authenticated
// map. Replacements use the last spare. Never revisit a retired address.
fn differences(
    image: &FileBlocks,
    mirror: &File,
    tail: &Tail,
    h: &Header,
) -> Result<Box<[Change]>> {
    let mut changes = Vec::new();
    if h.cleanup == 2 {
        return Ok(Box::default()); // even the maps may have been erased
    }
    let map = tail.map_start.ok_or("no mirror map")?;
    let limit = crate::inventory::proof::index_limit()? / size_of::<Change>();
    let mut actual = [0; BS];
    let mut expected = [0; BS];
    let mut compare = |addr: usize, pos: u64| -> Result<()> {
        // An unreadable block needs the distinct relocation protocol.
        image.read_block(addr as u64, &mut actual)?;
        mirror.read_exact_at(&mut expected, pos).map_err(io)?;
        if actual != expected {
            require(changes.len() < limit, "repair index budget")?;
            changes
                .try_reserve(1)
                .map_err(|_| "repair index allocation")?;
            require(changes.capacity() <= limit, "repair index budget")?;
            changes.push(Change {
                addr,
                offset: pos,
                before: try_sha256(&actual)?,
                after: try_sha256(&expected)?,
            });
        }
        Ok(())
    };
    for base in h.maps {
        for i in 0..h.map_len() {
            compare(h.physical(base + i), offset(map, i as u64)?)?;
        }
    }
    if active_plan(h) {
        let plan = tail.plan_start.ok_or("no mirror plan")?;
        map::direct::mirror_targets(
            h,
            |i, page| mirror.read_exact_at(page, offset(map, i)?).map_err(io),
            |addr, i| compare(addr, offset(plan, i as u64)?),
        )?;
    }
    changes.sort_unstable_by_key(|c| c.addr);
    require(
        changes.windows(2).all(|w| w[0].addr != w[1].addr),
        "duplicate repair address",
    )?;
    Ok(changes.into_boxed_slice())
}

// Source offsets are inside two disjoint, sealed bodies. Classify even
// relocated pages by logical position, independently of the spare used.
fn counts(changes: &[Change], tail: &Tail, h: &Header) -> Result<[usize; 4]> {
    let mut counts = [0; 4];
    let Some(plan) = tail.plan_start else {
        counts[0] = changes.len();
        return Ok(counts);
    };
    let redo = offset(plan, h.root_len as u64)?;
    let undo = offset(redo, h.staged()?.counts()[0] as u64)?;
    for c in changes {
        let kind = [plan, redo, undo].partition_point(|&start| start <= c.offset);
        counts[kind] += 1;
    }
    Ok(counts)
}

fn check_copies(h: &Header, proof: map::direct::Verified) -> Result<()> {
    require(
        h.cleanup == 2 || proof.intact_maps(h),
        "incomplete journal maps",
    )?;
    require(
        !active_plan(h) || proof.intact_plan(h),
        "incomplete journal plan",
    )
}

// Validate the exact hypothetical result, including the actual W state,
// ownership and both projected manifests, before touching either slot.
fn preflight(
    image: &FileBlocks,
    mirror: &File,
    found: &discovery::Found,
    changes: &[Change],
) -> Result<()> {
    let h = &found.header;
    let reserved = std::mem::size_of_val(changes);
    let budget = crate::inventory::proof::index_limit()?
        .checked_sub(reserved)
        .ok_or("repair index budget")?;
    // The inventory normally receives three quarters of its memory target.
    let target = crate::Memory {
        bytes: budget + budget / 3,
    };
    crate::memory::with_target(Some(target), || {
        let proof = map::direct::verify(
            h,
            Check::Recovery(found.rollback_start),
            |addr, page, retry| match changes.binary_search_by_key(&addr, |c| c.addr) {
                Ok(i) => {
                    changes[i].load(mirror, page)?;
                    Ok(Page::Exact)
                }
                Err(_) => image.page(addr, page, retry),
            },
        )?;
        check_copies(h, proof)
    })?;
    if !matches!(h.phase, APPLYING | ROLLBACK) || h.progress == h.batches() {
        completion::check(&image.descriptor_path())?;
    }
    Ok(())
}

pub(in crate::journal::v5) fn repair_journal(
    image: &mut FileBlocks,
    access: &binding::Access,
    path: &Path,
    dry_run: bool,
) -> Result<()> {
    let mirror = open(path, false, true).map_err(error)?;
    let stamp = Stamp::read(&mirror)?;
    let unchanged = || {
        same_file(path, &mirror)?;
        require(
            Stamp::read(&mirror)? == stamp,
            "mirror changed during repair",
        )
    };
    let (found, changes, header, [maps, index, redo, undo]) = image.stable(|| {
        let found = image
            .selected_journal(access, false)?
            .ok_or("no verified header")?;
        let h = &found.header;
        access.authorize(h, found.copies)?;
        #[cfg(all(e4gr_qemu, not(test)))]
        FileBlocks::check_guest_pauses(h)?;
        let tail = Tail::scan(&mirror).map_err(error)?;
        require(
            tail.event == PAIR && tail.last.as_ref() == Some(h),
            "repair requires an exact confirmed mirror header",
        )?;
        let changes = differences(image, &mirror, &tail, h)?;
        preflight(image, &mirror, &found, &changes)?;
        let header = direct::inspect(image, &found)?;
        unchanged()?;
        let breakdown = counts(&changes, &tail, h)?;
        Ok((found, changes, header, breakdown))
    })?;
    let h = &found.header;
    let count = changes.len() + usize::from(header.is_some());
    reportln!(
        "journal_repair op={} seq={} phase={} progress={} cleanup={} dry_run={dry_run} header_pages={} body_pages={} maps={maps} index={index} redo={redo} undo={undo} total={count}",
        binding::hex(&h.op),
        h.seq,
        h.phase,
        h.progress,
        h.cleanup,
        usize::from(header.is_some()),
        changes.len()
    )?;
    if dry_run || count == 0 {
        return reportln!("journal_repair stopped=true written=0");
    }

    image.persist()?;
    unchanged()?;
    // Use the surviving on-image header. The mirror is opened read-only
    // and is never attached to the normal publication callbacks.
    direct::restore_pair(image, &found)?;
    let mut page = [0; BS];
    meter::blocks("repair", 0, changes.len())?;
    for change in changes.into_vec() {
        unchanged()?;
        image.read_block(change.addr as u64, &mut page)?;
        require(
            try_sha256(&page)? == change.before,
            "repair destination changed",
        )?;
        change.load(&mirror, &mut page)?;
        image.store(change.addr as u64, &page)?;
        meter::advance(1)?;
    }
    // Drop the repair index and verify exclusively from the image.
    image.stable(|| {
        let actual = image.discover()?.ok_or("missing repaired journal")?;
        require(
            actual.header == *h && actual.copies == 2,
            "repaired header mismatch",
        )?;
        check_copies(
            h,
            image.preflight(h, Check::Recovery(actual.rollback_start))?,
        )?;
        unchanged()
    })?;
    reportln!(
        "journal_repair stopped=true written={count} verified=true seq={} phase={} progress={}",
        h.seq,
        h.phase,
        h.progress
    )
}
