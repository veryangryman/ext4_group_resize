// SPDX-License-Identifier: GPL-2.0-only
//! Canonical PARAMS records. Tags 1..4 occur once, then one tag 5 per exclusion.
use super::*;
use crate::{geometry::groups, inventory::manifest::Verify};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::journal::v6) struct Params {
    pub bpg: u64,
    pub strategy: u64,
    pub full: bool,
    pub stable: bool,
    pub pauses: u64,
    pub verify: Verify,
    pub seed: [u8; 16],
    pub sort_mib: u64,
    pub run_limit: u64,
    pub scratch: u64,
    pub saved: u64,
    pub excluded: Vec<Range<u64>>,
}

impl Params {
    pub(super) fn validate(&self, h: &Header) -> Result<()> {
        require(
            (16..=32768).contains(&self.bpg) && self.bpg.is_multiple_of(8),
            "blocks per group",
        )?;
        let groups = groups(h.blocks, self.bpg as u32);
        require(
            h.ipg.iter().all(|p| groups * p <= u32::MAX as u64),
            "inode number overflow",
        )?;
        require(
            self.pauses <= 3
                && !(self.stable && (self.full || h.moves != 0))
                && if h.ipg[0] == h.ipg[1] {
                    self.strategy == 0 && self.full
                } else {
                    (1..=3).contains(&self.strategy)
                },
            "unsupported layout policy",
        )?;
        Verify::new(self.verify.mode, self.verify.argument)?;
        require(
            (1..=64).contains(&self.sort_mib)
                && (1..=u32::MAX as u64).contains(&self.run_limit)
                && self
                    .scratch
                    .checked_add(self.saved)
                    .and_then(|n| n.checked_add(2))
                    == Some(h.streams[0].cap),
            "sort budget",
        )?;
        let mut last = 0;
        for r in &self.excluded {
            require(
                last < r.start && r.start < r.end && r.end <= h.bytes / BLOCK,
                "invalid exclusion order or bounds",
            )?;
            last = r.end;
        }
        Ok(())
    }

    pub(in crate::journal::v6) fn encode(&self, h: &Header) -> Result<Vec<Page>> {
        let mut out = Builder::new(h, PARAMS);
        let mut field = |tag: u32, values: &[u64]| {
            let mut buf = [0; 64];
            let len = std::mem::size_of_val(values);
            buf[..4].copy_from_slice(&tag.to_le_bytes());
            buf[4..8].copy_from_slice(&(len as u32).to_le_bytes());
            for (dst, value) in buf[8..].chunks_exact_mut(8).zip(values) {
                dst.copy_from_slice(&value.to_le_bytes());
            }
            out.push(&buf[..8 + len])
        };
        field(
            1,
            &[h.blocks, BLOCK, self.bpg, 256, h.ipg[0], h.ipg[1], h.batch],
        )?;
        field(
            2,
            &[
                1,
                self.strategy,
                self.full as u64,
                self.stable as u64,
                self.pauses,
            ],
        )?;
        field(
            3,
            &[
                self.verify.mode.into(),
                self.verify.argument,
                word(&self.seed, 0),
                word(&self.seed, 8),
            ],
        )?;
        field(
            4,
            &[self.sort_mib, self.run_limit, self.scratch, self.saved],
        )?;
        for r in &self.excluded {
            field(5, &[r.start, r.end])?;
        }
        Ok(out.pages)
    }

    pub(super) fn parse(h: &Header, pages: &[Page]) -> Result<Self> {
        // All four mandatory fields fit in page zero. Exact re-encoding
        // below also binds geometry, profile version and every reserved byte.
        let first = pages.first().ok_or("missing passport")?;
        let mut excluded = Vec::new();
        for (index, page) in pages.iter().enumerate() {
            let mut at = 64;
            for i in 0..count(page) {
                let tag = if index == 0 && i < 4 { i + 1 } else { 5 };
                let len = [56, 40, 32, 32, 16][tag - 1];
                require(at + 8 + len <= page.len(), "passport record overflow")?;
                require(
                    word(page, at) == tag as u64 | ((len as u64) << 32),
                    "passport tag or length",
                )?;
                if tag == 5 {
                    excluded.push(word(page, at + 8)..word(page, at + 16));
                }
                at += 8 + len;
            }
        }
        let q = |at| word(first, at);
        let params = Self {
            bpg: q(88),
            strategy: q(144),
            full: q(152) == 1,
            stable: q(160) == 1,
            pauses: q(168),
            verify: Verify::new(q(184).try_into().map_err(|_| "verification mode")?, q(192))?,
            seed: first[200..216].try_into().unwrap(),
            sort_mib: q(224),
            run_limit: q(232),
            scratch: q(240),
            saved: q(248),
            excluded,
        };
        params.validate(h)?;
        require(
            params.encode(h)? == pages,
            "noncanonical or inconsistent passport",
        )?;
        Ok(params)
    }
}
