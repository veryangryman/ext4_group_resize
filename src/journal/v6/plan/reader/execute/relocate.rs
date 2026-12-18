// SPDX-License-Identifier: GPL-2.0-only
//! The probe is disabled before the first write. Readback and subsequent
//! execution can never satisfy a failed read from a provisional page.
use super::*;
use crate::journal::v6::{body::Batch, fixed::Loaded};

fn authenticate(
    image: &Image,
    h: &Header,
    loaded: Option<&Loaded>,
) -> Result<(Option<Index>, [bool; 6])> {
    let mut good = [true; 6];
    let fixed = loaded.map(|l| {
        good[0] = l.copies[0] == 3;
        good[1] = l.copies[1] == 3;
        &l.fixed
    });
    if matches!(
        h.phase,
        Phase::Prepared | Phase::Applying | Phase::Verified | Phase::Rollback
    ) {
        let store = Store {
            image,
            fixed: fixed.ok_or("missing active map")?,
        };
        let (index, damage) = scan(&store, h)?;
        for i in 0..2 {
            good[i + 2] = index.masks[i] == 3;
            good[i + 4] = damage[i] == [0, 0];
        }
        Ok((Some(index), good))
    } else {
        verify_fs(
            &image.file,
            h,
            fixed,
            h.outcome == Phase::Committed.outcome(),
        )?;
        Ok((None, good))
    }
}

fn complete(batch: &Batch, good: [bool; 6], h: &Header, index: Option<&Index>) -> Result<()> {
    // A hash mismatch in another payload must not veto recovery of an
    // independently authenticated page. Check the actual candidate bytes
    // against the original ROWS before staging them, in one ordered walk.
    let mut pending = std::collections::BTreeMap::new();
    for p in batch.pages.values() {
        if p.object < 4 {
            require(good[p.object], "incomplete object during relocation")?;
        } else {
            require(
                pending.insert((p.object, p.logical), p).is_none(),
                "duplicate payload replacement",
            )?;
        }
    }
    if pending.is_empty() {
        return Ok(());
    }
    let index = index.ok_or("payload without ROWS")?;
    for row in index.rows(0..h.streams[2].sealed as usize) {
        let ordinal = word(row, 8);
        for (object, rank, at) in [(4, ordinal, 32), (5, word(row, 16), 64)] {
            if let Some(p) = pending.remove(&(object, rank)) {
                require(
                    codec::version(h, object as u32 + 1, ordinal, word(row, 0), &p.bytes)?
                        == row[at..at + 32],
                    "invalid replacement payload",
                )?;
            }
        }
        if pending.is_empty() {
            return Ok(());
        }
    }
    Err("replacement not in ROWS".into())
}

impl<F: FnMut(&Header, Event<'_>) -> Result<()>> Session<'_, F> {
    pub(super) fn admit(&mut self, loaded: Option<&Loaded>) -> Result<Option<Index>> {
        use Phase::*;
        let (index, good) = authenticate(self.image, &self.h, loaded)?;
        let batch = self.image.reads.finish()?;
        complete(&batch, good, &self.h, index.as_ref())?;
        if good.contains(&false) {
            (self.event)(&self.h, Event::Degraded)?;
        }
        if batch.transient > 0 {
            (self.event)(&self.h, Event::Transient(batch.transient))?;
        }
        for (i, &original) in self.h.replacements.iter().enumerate() {
            let spare = self.h.fixed[4][0] + i as u64;
            (self.event)(
                &self.h,
                Event::Mapping {
                    original,
                    spare,
                    active: self.h.physical(original) == spare,
                },
            )?;
        }
        self.image.repair_slots(&self.h)?;
        if batch.pages.is_empty() {
            return Ok(index);
        }
        drop(index);
        let fixed = &loaded.ok_or("missing relocation map")?.fixed;
        if matches!(self.h.phase, Committed | RolledBack | Cancelled) {
            // Terminal decisions are immutable. Only ERASE_BODY can
            // publish a replacement for a still needed MAP or PARAMS.
            self.transition(EraseBody)?;
        }
        let mut candidate = self.h.clone();
        for p in batch.pages.values() {
            let mut next = candidate.successor(candidate.phase)?;
            next.replacements.push(p.original);
            next.follows(&candidate)?;
            fixed.validate(&next)?;
            candidate = next;
        }
        self.fence()?;
        let base = self.h.fixed[4][0] + self.h.replacements.len() as u64;
        for p in batch.pages.values() {
            require(
                self.image.exact_page(p.peer)? == *p.bytes,
                "relocation peer changed",
            )?;
        }
        for (i, p) in batch.pages.values().enumerate() {
            self.image
                .file
                .write_all_at(p.bytes.as_ref(), (base + i as u64) * BLOCK)
                .map_err(|e| e.to_string())?;
        }
        self.image.file.sync_data().map_err(|e| e.to_string())?;
        (self.event)(&self.h, Event::SpareSynced)?;
        for (i, p) in batch.pages.values().enumerate() {
            require(
                self.image.exact_page(base + i as u64)? == *p.bytes,
                "spare readback mismatch",
            )?;
        }
        // Verify the whole set before publishing even its first member.
        drop(self.recheck(&candidate, fixed, &batch)?);
        for (i, p) in batch.pages.values().enumerate() {
            self.fence()?;
            let mut next = self.h.successor(self.h.phase)?;
            next.replacements.push(p.original);
            self.image
                .publish_between(&next, || (self.event)(&next, Event::SpareFirstSlot))?;
            self.h = next;
            (self.event)(
                &self.h,
                Event::Relocated {
                    object: p.object,
                    copy: p.copy,
                    logical: p.logical,
                    peer: p.peer,
                    original: p.original,
                    failed: p.failed,
                    spare: base + i as u64,
                },
            )?;
        }
        self.fence()?;
        require(self.h == candidate, "unexpected relocation history")?;
        self.recheck(&self.h, fixed, &batch)
    }

    fn recheck(&self, h: &Header, fixed: &Fixed, batch: &Batch) -> Result<Option<Index>> {
        let loaded = self.image.read_objects(h)?;
        require(&loaded.fixed == fixed, "changed relocation map")?;
        let (index, good) = authenticate(self.image, h, Some(&loaded))?;
        complete(batch, good, h, index.as_ref())?;
        for p in batch.pages.values() {
            require(
                self.image.exact_page(h.physical(p.original))? == *p.bytes,
                "relocation readback changed",
            )?;
        }
        Ok(index)
    }
}
