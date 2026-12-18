// SPDX-License-Identifier: GPL-2.0-only
//! Two independently verifiable, immutable objects addressed by INIT.
mod params;
#[cfg(test)]
pub(super) mod tests;

use super::{
    slots::{Image, Selected},
    *,
};
use crate::ffi::Sha256;
pub(super) use params::Params;
use std::{ops::Range, os::unix::fs::FileExt};

const MAP: u32 = 1;
const PARAMS: u32 = 2;
// Test-stand RAM guard per object, not an on-disk limit.
pub(super) const PAGE_LIMIT: usize = 4096;

fn word(p: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(p[at..at + 8].try_into().unwrap())
}
fn count(p: &Page) -> usize {
    u32::from_le_bytes(p[28..32].try_into().unwrap()) as usize
}

struct Builder<'a> {
    header: &'a Header,
    kind: u32,
    pages: Vec<Page>,
    at: usize,
    records: u64,
}

impl<'a> Builder<'a> {
    fn new(header: &'a Header, kind: u32) -> Self {
        Self {
            header,
            kind,
            pages: Vec::new(),
            at: 4096,
            records: 0,
        }
    }
    fn push(&mut self, record: &[u8]) -> Result<()> {
        if self.at + record.len() > 4096 {
            let index = self.pages.len();
            require(index < PAGE_LIMIT, "fixed object exceeds lab budget")?;
            let mut p = [0; 4096];
            p[..8].copy_from_slice(if self.kind == MAP {
                b"E4GRMAP6"
            } else {
                b"E4GRPAR6"
            });
            p[8..24].copy_from_slice(&self.header.operation);
            p[24..28].copy_from_slice(&self.kind.to_le_bytes());
            p[32..40].copy_from_slice(&(index as u64).to_le_bytes());
            p[40..48].copy_from_slice(&self.records.to_le_bytes());
            self.pages.push(p);
            self.at = 64;
        }
        let page = self.pages.last_mut().unwrap();
        let n = count(page) as u32 + 1;
        page[28..32].copy_from_slice(&n.to_le_bytes());
        page[self.at..self.at + record.len()].copy_from_slice(record);
        self.records += 1;
        self.at += record.len();
        Ok(())
    }
}

fn root(h: &Header, kind: u32, pages: &[Page]) -> Result<Hash> {
    let mut previous = ZERO;
    for (index, page) in pages.iter().enumerate() {
        let mut hash = Sha256::new()?;
        hash.update(b"E4GR/v6/fixed\0")?;
        hash.update(&kind.to_le_bytes())?;
        hash.update(&h.operation)?;
        hash.update(&(index as u64).to_le_bytes())?;
        hash.update(&previous)?;
        hash.update(page)?;
        previous = hash.finish()?;
    }
    Ok(previous)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Run {
    pub stream: u64,
    pub logical: u64,
    pub physical: u64,
    pub len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Fixed {
    pub runs: Vec<Run>,
    pub params: Params,
}

impl Fixed {
    pub(super) fn authenticated(h: &Header, pages: &[Page]) -> Result<Self> {
        let [m, p] = [h.fixed[0][1], h.fixed[2][1]];
        require(
            m <= PAGE_LIMIT as u64 && p <= PAGE_LIMIT as u64 && pages.len() as u64 == m + p,
            "receipt object lengths",
        )?;
        let (map, passport) = pages.split_at(m as usize);
        require(
            root(h, MAP, map)? == h.map && root(h, PARAMS, passport)? == h.params,
            "receipt object digest",
        )?;
        Self::parse(h, map, passport)
    }

    fn encode_map(&self, h: &Header) -> Result<Vec<Page>> {
        let mut out = Builder::new(h, MAP);
        for run in &self.runs {
            let mut buf = [0; 32];
            for (dst, value) in
                buf.chunks_exact_mut(8)
                    .zip([run.stream, run.logical, run.physical, run.len])
            {
                dst.copy_from_slice(&value.to_le_bytes());
            }
            out.push(&buf)?;
        }
        Ok(out.pages)
    }

    fn parse(h: &Header, map: &[Page], passport: &[Page]) -> Result<Self> {
        let params = Params::parse(h, passport)?;
        let mut runs = Vec::new();
        for page in map {
            let n = count(page);
            require((1..=126).contains(&n), "map row count")?;
            for row in page[64..64 + 32 * n].chunks_exact(32) {
                runs.push(Run {
                    stream: word(row, 0),
                    logical: word(row, 8),
                    physical: word(row, 16),
                    len: word(row, 24),
                });
            }
        }
        let fixed = Self { runs, params };
        fixed.validate(h)?;
        require(fixed.encode_map(h)? == map, "noncanonical map")?;
        Ok(fixed)
    }

    pub(super) fn validate(&self, h: &Header) -> Result<()> {
        h.validate()?;
        self.params.validate(h)?;
        require(
            h.verify == self.params.verify && h.seed == self.params.seed,
            "verification recipe differs from PARAMS",
        )?;
        let volume = h.bytes / BLOCK;
        let mut occupied = self.params.excluded.clone();
        occupied.extend(h.slots.map(|x| x..x + 2));
        occupied.extend(h.fixed.map(|[x, n]| x..x + n));
        let mut rows = self.runs.iter().peekable();
        let mut eligible = Vec::new();
        for [x, n] in &h.fixed[..4] {
            eligible.push(*x..x + n);
        }
        // X once, then PAIRS/ROWS/REDO/UNDO in each of D0 and D1.
        for (id, s) in h.streams.iter().chain(&h.streams[1..]).enumerate() {
            let mut logical = 0;
            let mut previous_end = None;
            while let Some(run) = rows.next_if(|r| r.stream == id as u64) {
                let x = run.physical;
                let n = run.len;
                require(
                    run.logical == logical && n > 0 && n <= s.cap - logical,
                    "map gap or excess",
                )?;
                require(
                    x > 0
                        && x < volume
                        && n <= volume - x
                        && previous_end != Some(x)
                        && !state::grid_hits(volume, x, x + n),
                    "invalid physical extent",
                )?;
                occupied.push(x..x + n);
                if id != 0 && logical < s.high {
                    eligible.push(x..x + n.min(s.high - logical));
                }
                logical += n;
                previous_end = Some(x + n);
            }
            require(logical == s.cap, "incomplete capacity")?;
        }
        require(rows.next().is_none(), "unexpected map row")?;
        occupied.sort_unstable_by_key(|r| r.start);
        require(
            occupied.windows(2).all(|pair| pair[0].end <= pair[1].start),
            "physical overlap",
        )?;
        if !h.replacements.is_empty() {
            eligible.sort_unstable_by_key(|r| r.start);
            for &x in &h.replacements {
                let n = eligible.partition_point(|r| r.end <= x);
                require(
                    eligible.get(n).is_some_and(|r| r.contains(&x)),
                    "replacement outside granted body",
                )?;
            }
        }
        Ok(())
    }

    // Exact lengths are supplied by the allocator. Never extend a reservation.
    pub(super) fn pages(&self, h: &Header) -> Result<[Vec<Page>; 2]> {
        let objects = [self.encode_map(h)?, self.params.encode(h)?];
        for (i, pages) in objects.iter().enumerate() {
            require(
                !pages.is_empty()
                    && pages.len() as u64 == h.fixed[2 * i][1]
                    && h.fixed[2 * i][1] == h.fixed[2 * i + 1][1],
                "fixed reservation length",
            )?;
        }
        Ok(objects)
    }

    pub fn bind(&self, mut init: Header) -> Result<Header> {
        require(init.phase == Phase::Init, "binding requires INIT")?;
        init.verify = self.params.verify;
        init.seed = self.params.seed;
        let [map, passport] = self.pages(&init)?;
        init.map = root(&init, MAP, &map)?;
        init.params = root(&init, PARAMS, &passport)?;
        self.validate(&init)?;
        Ok(init)
    }

    // Validate the entire reservation before publishing even the first slot.
    pub fn begin(&self, template: Header) -> Result<(Image, Header)> {
        let init = self.bind(template)?;
        let image = Image::new(&init)?;
        image.install(&init, self)?;
        Ok((image, init))
    }
}

#[derive(Debug)]
pub(super) struct Loaded {
    pub fixed: Fixed,
    // bit i means copy i passed its entire hash chain.
    pub copies: [u8; 2],
}

impl Image {
    // Recover only intact whole objects. I/O errors propagate separately
    // from a readable copy whose digest is wrong.
    fn object(&self, h: &Header, index: usize) -> Result<(Vec<Page>, u8)> {
        let (kind, expected) = if index == 0 {
            (MAP, h.map)
        } else {
            (PARAMS, h.params)
        };
        let mut good = None;
        let mut mask = 0;
        for copy in 0..2 {
            let [start, len] = h.fixed[2 * index + copy];
            require(len <= PAGE_LIMIT as u64, "fixed object exceeds lab budget")?;
            let mut pages = Vec::new();
            for original in start..start + len {
                let block = h.physical(original);
                let mut page = [0; 4096];
                self.read_body(
                    h,
                    block,
                    std::slice::from_mut(&mut page),
                    index,
                    copy,
                    |_| {
                        Ok((
                            original - start,
                            h.physical(h.fixed[2 * index + (copy ^ 1)][0] + (original - start)),
                        ))
                    },
                )?;
                pages.push(page);
            }
            if root(h, kind, &pages)? == expected {
                mask |= 1 << copy;
                good = Some(pages);
            }
        }
        Ok((good.ok_or("no intact fixed object")?, mask))
    }

    pub(super) fn read_objects(&self, h: &Header) -> Result<Loaded> {
        let (map, m) = self.object(h, 0)?;
        let (params, p) = self.object(h, 1)?;
        Ok(Loaded {
            fixed: Fixed::parse(h, &map, &params)?,
            copies: [m, p],
        })
    }

    // INIT is repeatable after a partial write, given the original objects.
    // Validate both roots and the entire layout before issuing any writes.
    pub fn install(&self, init: &Header, fixed: &Fixed) -> Result<()> {
        let selected = self.select()?;
        require(
            selected.missing.is_none() && selected.header == *init,
            "unconfirmed INIT",
        )?;
        require(
            fixed.bind(init.clone())? == *init,
            "objects do not match INIT",
        )?;
        let objects = fixed.pages(init)?;
        self.check_mirror(init)?;
        for (i, [start, _]) in init.fixed[..4].iter().enumerate() {
            for (j, page) in objects[i / 2].iter().enumerate() {
                self.file
                    .write_all_at(page, (*start + j as u64) * BLOCK)
                    .map_err(|e| e.to_string())?;
            }
        }
        self.file.sync_data().map_err(|e| e.to_string())?;
        require(
            self.select()?.header == *init,
            "INIT changed during installation",
        )?;
        let readback = self.read_objects(init)?;
        require(
            readback.copies == [3, 3] && readback.fixed == *fixed,
            "fixed readback",
        )
    }

    pub fn start_planning(&self, init: &Header) -> Result<Header> {
        require(init.phase == Phase::Init, "expected INIT")?;
        let mut next = init.successor(Phase::Planning)?;
        next.epoch = 1;
        next.streams[0].high = next.streams[0].cap;
        self.publish(&next)?;
        Ok(next)
    }

    pub(super) fn dependencies(&self, h: &Header) -> Result<Option<Loaded>> {
        if h.epoch == 0 || matches!(h.phase, Phase::EraseFixed | Phase::Release) {
            Ok(None)
        } else {
            self.read_objects(h).map(Some)
        }
    }

    pub fn repair(&self, expected: &Header) -> Result<()> {
        let selected = self.select()?;
        require(selected.header == *expected, "stale repair")?;
        if let Some(objects) = self.dependencies(expected)?
            && expected.phase == Phase::Prepared
        {
            plan::reader::verify(self, expected, &objects.fixed, false)?;
        }
        self.repair_slots(expected)
    }

    // Derive and publish the header in one exclusive operation. No caller
    // can supply a preverified target or reuse this check on another image.
    pub(super) fn publish_projection(
        &self,
        planning: &Header,
        projection: plan::Target,
        prefix: &plan::Prefix,
    ) -> Result<Header> {
        require(
            self.audit == Audit::Ext4
                && planning.phase == Phase::Planning
                && matches!(
                    projection,
                    plan::Target::Projection(_) | plan::Target::Indexed { .. }
                ),
            "expected ext4 planning image",
        )?;
        self.confirm(planning)?;
        let objects = self.read_objects(planning)?;
        require(objects.copies == [3, 3], "need both copies")?;
        let next =
            plan::reader::projected_header(self, planning, &objects.fixed, projection, prefix)?;
        next.follows(planning)?;
        objects.fixed.validate(&next)?;
        // Reselect both slots and recheck the exact predecessor before writing.
        self.publish_slots(&next)?;
        Ok(next)
    }

    pub fn publish(&self, next: &Header) -> Result<()> {
        let selected = self.select()?;
        let current = &selected.header;
        require(selected.missing.is_none(), "repair first")?;
        next.follows(current)?;
        // Authorize a new translation only from the previous trusted map.
        // Require an intact redirected object when the translation affects it.
        if current.phase == Phase::Init && next.phase == Phase::Planning {
            require(
                self.read_objects(next)?.copies == [3, 3],
                "need both copies",
            )?;
        } else if let Some(old) = self.dependencies(current)? {
            old.fixed.validate(next)?;
            if current.phase == Phase::Planning && next.phase == Phase::Prepared {
                require(old.copies == [3, 3], "need both copies")?;
                plan::reader::verify(self, next, &old.fixed, true)?;
            } else if current.phase == Phase::Prepared {
                plan::reader::verify(self, current, &old.fixed, false)?;
                if current.replacements != next.replacements {
                    plan::reader::verify(self, next, &old.fixed, true)?;
                }
            }
        }
        if next.replacements.len() > current.replacements.len() {
            let x = *next.replacements.last().unwrap();
            for (i, [start, len]) in next.fixed[..4].iter().enumerate() {
                if (*start..start + len).contains(&x) {
                    require(
                        self.object(next, i / 2)?.1 & (1 << (i % 2)) != 0,
                        "bad spare copy",
                    )?;
                }
            }
        }
        self.publish_slots(next)
    }

    pub fn recover_fixed(&self) -> Result<(Self, Selected, Option<Loaded>)> {
        let (mut image, selected) = self.reopen()?;
        let loaded = image.dependencies(&selected.header)?;
        image.mirror = self.mirror.clone();
        if selected.missing.is_none() {
            image.check_mirror(&selected.header)?;
        }
        Ok((image, selected, loaded))
    }

    pub(super) fn recover_snapshot(
        file: &std::fs::File,
        audit: Audit,
    ) -> Result<(Self, Selected, Option<Loaded>)> {
        let (image, selected) = Self::from_snapshot(file, audit)?;
        let loaded = image.dependencies(&selected.header)?;
        Ok((image, selected, loaded))
    }
}
