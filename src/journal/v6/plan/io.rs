// SPDX-License-Identifier: GPL-2.0-only
//! Translate only through the validated immutable MAP for this session.
use super::*;
use std::os::unix::fs::FileExt;

#[derive(Clone, Copy)]
pub(in crate::journal::v6) struct Store<'a> {
    pub image: &'a Image,
    pub fixed: &'a Fixed,
}

impl Store<'_> {
    pub(super) fn read_x(&self, h: &Header, offset: u64) -> Result<Page> {
        let block = self.x_block(h, offset)?;
        let mut page = [0; 4096];
        self.image
            .file
            .read_exact_at(&mut page, block * BLOCK)
            .map_err(|e| e.to_string())?;
        Ok(page)
    }

    pub(super) fn x_block(&self, h: &Header, offset: u64) -> Result<u64> {
        require(
            h.phase == Phase::Planning && offset < h.streams[0].high,
            "outside granted X",
        )?;
        Ok(self.span(h, 0, offset)?.0)
    }

    // The caller must authenticate each copy before using its contents.
    pub(in crate::journal::v6) fn read_sealed(
        &self,
        h: &Header,
        stream: usize,
        copy: usize,
        start: u64,
        pages: &mut [Page],
    ) -> Result<()> {
        let length = pages.len() as u64;
        require(
            (1..=4).contains(&stream)
                && copy < 2
                && start <= h.streams[stream].sealed
                && length <= h.streams[stream].sealed - start,
            "read past seal",
        )?;
        // A private verification view. Both reads must authenticate the
        // same external bytes, with no fallback to the damaged volume.
        if let Some((file, base)) = &self.image.external {
            let pos = start + h.streams[1..stream].iter().map(|s| s.sealed).sum::<u64>();
            let at = base.checked_add(pos * BLOCK).ok_or("mirror offset")?;
            return file
                .read_exact_at(pages.as_flattened_mut(), at)
                .map_err(|e| e.to_string());
        }
        let mut done = 0;
        while done < length {
            let (block, available) = self.span(h, stream + 4 * copy, start + done)?;
            let n = available.min(length - done);
            let buf = &mut pages[done as usize..(done + n) as usize];
            self.image.read_body(h, block, buf, stream + 1, copy, |i| {
                let logical = start + done + i;
                Ok((logical, self.span(h, stream + 4 * (copy ^ 1), logical)?.0))
            })?;
            done += n;
        }
        Ok(())
    }

    // A request stops at the end of the run or before a redirected page.
    pub(in crate::journal::v6) fn span(
        &self,
        h: &Header,
        id: usize,
        offset: u64,
    ) -> Result<(u64, u64)> {
        let index = self
            .fixed
            .runs
            .partition_point(|r| (r.stream, r.logical) <= (id as u64, offset));
        let run = index
            .checked_sub(1)
            .and_then(|i| self.fixed.runs.get(i))
            .ok_or("unmapped stream")?;
        require(
            run.stream == id as u64 && offset - run.logical < run.len,
            "unmapped page",
        )?;
        let block = run.physical + (offset - run.logical);
        let mut end = run.physical + run.len;
        for (i, &x) in h.replacements.iter().enumerate().rev() {
            if x == block {
                return Ok((h.fixed[4][0] + i as u64, 1));
            }
            if x > block {
                end = end.min(x);
            }
        }
        Ok((block, end - block))
    }

    fn transfer(
        &self,
        h: &Header,
        id: usize,
        mut offset: u64,
        mut pages: &[Page],
        write: bool,
    ) -> Result<()> {
        let stream = if id == 0 { 0 } else { 1 + (id - 1) % 4 };
        let s = h.streams[stream];
        let end = offset
            .checked_add(pages.len() as u64)
            .ok_or("page range overflow")?;
        require(
            h.phase == Phase::Planning && id <= 8 && end <= s.high,
            "outside granted range",
        )?;
        if write {
            self.image.check_mirror(h)?;
            // Only the next packet may append. In X only the inactive root is writable.
            require(
                if id == 0 {
                    pages.len() == 1 && offset == (h.built + 1) % 2
                } else {
                    offset == s.sealed
                },
                "attempt to overwrite a sealed page",
            )?;
        }
        let mut scratch = if write {
            Vec::new()
        } else {
            vec![0; pages.len().min(64) * 4096]
        };
        while !pages.is_empty() {
            let (block, available) = self.span(h, id, offset)?;
            let n = available.min(pages.len() as u64) as usize;
            let bytes = pages[..n].as_flattened();
            if write {
                self.image
                    .file
                    .write_all_at(bytes, block * BLOCK)
                    .map_err(|e| e.to_string())?;
            } else {
                for (i, expected) in bytes.chunks(scratch.len()).enumerate() {
                    let pos = block * BLOCK + (i * scratch.len()) as u64;
                    let actual = &mut scratch[..expected.len()];
                    self.image
                        .file
                        .read_exact_at(actual, pos)
                        .map_err(|e| e.to_string())?;
                    require(actual == expected, "journal packet readback mismatch")?;
                }
            }
            offset += n as u64;
            pages = &pages[n..];
        }
        Ok(())
    }

    pub(super) fn copy(
        &self,
        h: &Header,
        copy: usize,
        start: [u64; 4],
        packet: &Packet,
        write: bool,
    ) -> Result<()> {
        for (i, pages) in packet.pages.iter().enumerate() {
            if !pages.is_empty() {
                self.transfer(h, 1 + copy * 4 + i, start[i], pages, write)?;
            }
        }
        Ok(())
    }

    pub(super) fn checkpoint(&self, h: &Header, slot: u64, page: &Page, write: bool) -> Result<()> {
        self.transfer(h, 0, slot, std::slice::from_ref(page), write)
    }
}
