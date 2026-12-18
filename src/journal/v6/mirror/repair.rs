// SPDX-License-Identifier: GPL-2.0-only
use super::*;

fn restore(image: &Image, block: u64, expected: &Page, dry_run: bool) -> Result<u64> {
    let mut page = [0; 4096];
    let at = block * BLOCK;
    image.file.read_exact_at(&mut page, at).map_err(io)?;
    if &page == expected {
        return Ok(0);
    }
    if !dry_run {
        image.file.write_all_at(expected, at).map_err(io)?;
    }
    Ok(1)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::journal::v6) struct Repair {
    pub fixed: u64,
    pub streams: u64,
}

impl Image {
    #[cfg(test)]
    pub(in crate::journal::v6) fn repair_mirrored(
        file: &File,
        h: &Header,
        path: &Path,
    ) -> Result<Repair> {
        let (image, _) = Self::from_snapshot(file, Audit::Ext4)?;
        image.repair_from(h, &Mirror::inspect(path)?, false)
    }

    // No admission via a mirror-only header. Neither an interrupted stage
    // nor a single surviving slot constitutes a confirmed pair.
    pub(in crate::journal::v6) fn repair_from(
        &self,
        h: &Header,
        m: &Mirror,
        dry_run: bool,
    ) -> Result<Repair> {
        require(
            self.audit == Audit::Ext4 && self.external.is_none(),
            "expected primary ext4 volume",
        )?;
        self.confirm(h)?;
        require(
            matches!(
                h.phase,
                Phase::Prepared | Phase::Applying | Phase::Verified | Phase::Rollback
            ),
            "repair requires active plan",
        )?;
        m.check(h)?;
        let view = m.view(self, h)?;
        let objects = m.fixed.pages(h)?;
        let store = Store {
            image: &view,
            fixed: &m.fixed,
        };
        let mut report = Repair::default();
        let fence = || {
            self.confirm(h)?;
            m.log.check()?;
            crate::output::meter::check()
        };
        reader::mirror_pages(&store, h, |stream, first, pages| {
            fence()?;
            for (i, page) in pages.iter().enumerate() {
                for copy in 0..2 {
                    let (block, _) = store.span(h, stream + copy * 4, first + i as u64)?;
                    report.streams += restore(self, block, page, dry_run)?;
                }
            }
            Ok(())
        })?;
        for (i, [start, _]) in h.fixed[..4].iter().enumerate() {
            fence()?;
            for (j, page) in objects[i / 2].iter().enumerate() {
                let x = *start + j as u64;
                let block = h.physical(x);
                report.fixed += restore(self, block, page, dry_run)?;
            }
        }
        fence()?;
        if dry_run {
            return Ok(report);
        }
        self.file.sync_data().map_err(io)?;
        let checked = self.read_objects(h)?;
        require(
            checked.copies == [3, 3] && checked.fixed == m.fixed,
            "fixed repair readback",
        )?;
        reader::verify(self, h, &checked.fixed, true)?;
        fence()?;
        Ok(report)
    }
}
