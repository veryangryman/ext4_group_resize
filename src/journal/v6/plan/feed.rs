// SPDX-License-Identifier: GPL-2.0-only
//! Two planner passes on the same open descriptor. The first keeps
//! addresses and digests, the second streams pages to the journal.
use super::*;
use crate::{
    image,
    journal::v6::fixed::Params,
    sample::{Projection, feed as sink, project_fixture},
};
use pump::Outline;
use std::{fs::File, time::Instant};

pub(in crate::journal::v6) fn project(
    file: &File,
    h: &Header,
    params: &Params,
) -> Result<Projection> {
    project_with_memory(file, h, params, 0)
}

pub(in crate::journal::v6) fn project_with_memory(
    file: &File,
    h: &Header,
    params: &Params,
    memory_mib: usize,
) -> Result<Projection> {
    project_fixture(
        |mut opts| {
            crate::output::stage(file, true, || {
                let check = || require(slots::length(file)? == h.bytes, "image length changed");
                if h.phase == Phase::Planning {
                    // The caller already recovered the active journal on this fd.
                    crate::configure_memory(&mut opts)?;
                    let probes = image::Grid::Fifths.positions(h.blocks).count() as u64;
                    crate::analyze_scanned(opts, file, h.bytes, &check, Instant::now(), probes)
                        .map(|_| ())
                } else {
                    crate::run_open(opts, file, h.bytes, &check, Instant::now())
                }
            })
            .map(|_| ())
        },
        h.ipg[1] as u32,
        ["identity", "anchor", "preserve", "separate"][params.strategy as usize],
        if params.full { "full" } else { "hybrid" },
        None,
        memory_mib,
        &params
            .excluded
            .iter()
            .map(|r| r.start as usize..r.end as usize)
            .collect::<Vec<_>>(),
    )
}

pub(in crate::journal::v6) fn capacity(
    h: &mut Header,
    writes: impl ExactSizeIterator<Item = bool>,
    pairs: usize,
) {
    let w = writes.len() as u64;
    let u = writes.filter(|&v| v).count() as u64;
    let p = pairs as u64;
    let prefix = w.saturating_sub(1);
    let rows = (prefix / h.batch) * h.batch.div_ceil(42)
        + (prefix % h.batch).div_ceil(42)
        + u64::from(w != 0);
    h.streams = [2, p.div_ceil(504), rows, w, u].map(|cap| Stream {
        cap,
        ..Stream::default()
    });
}
impl Outline {
    pub(in crate::journal::v6) fn read(file: &File, h: &Header, params: &Params) -> Result<Self> {
        require(
            params.scratch == 0 && params.saved == 0,
            "unsupported scratch reservation",
        )?;
        let (rows, pairs, assignment) = sink::run(None, None, || project(file, h, params))?;
        Ok(Self {
            rows,
            pairs,
            assignment,
        })
    }

    pub(in crate::journal::v6) fn size(&self, h: &mut Header) {
        capacity(h, self.rows.iter().map(|r| r.1), self.pairs.len());
    }

    pub(in crate::journal::v6) fn source(
        &self,
        file: &File,
        h: &Header,
        fixed: &Fixed,
    ) -> Result<Hash> {
        reader::stream::source(file, h, fixed, self.rows.iter().map(|r| r.0))
    }

    pub(in crate::journal::v6) fn prepare(
        self,
        image: &Image,
        h: &Header,
        event: impl FnMut(Step, &Header) -> Result<()>,
    ) -> Result<Header> {
        self.prepare_mode(image, h, true, event)
    }

    pub(in crate::journal::v6) fn prepare_mode(
        self,
        image: &Image,
        h: &Header,
        reuse: bool,
        event: impl FnMut(Step, &Header) -> Result<()>,
    ) -> Result<Header> {
        let (_, selected, loaded) = image.recover_fixed()?;
        require(
            selected.header == *h
                && selected.missing.is_none()
                && h.phase == Phase::Planning
                && image.audit == Audit::Ext4,
            "unexpected feed state",
        )?;
        let fixed = loaded.ok_or("missing planning map")?.fixed;
        let memory = crate::Memory::automatic()?;
        self.deliver(
            image,
            h,
            reuse,
            None,
            || crate::memory::with_target(Some(memory), || project(&image.file, h, &fixed.params)),
            event,
        )
    }
}
