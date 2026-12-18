// SPDX-License-Identifier: GPL-2.0-only
//! Feed an already selected projection into the normal direct v5 staging,
//! checkpoint, copy and validation path. Only anonymous lab files.
use super::*;
use crate::sample::Projection;
use block_io::{BlockIo, FileBlocks};
use completion::direct::prepare;
use std::{
    cell::RefCell,
    fs::File,
    os::{fd::AsRawFd, unix::fs::FileExt},
    time::Instant,
};

struct Trial {
    input: Projection,
    marks: Vec<Instant>,
}

thread_local! {
    static TRIAL: RefCell<Option<Trial>> = const { RefCell::new(None) };
}

pub(super) fn feed() -> Result<bool> {
    TRIAL.with_borrow_mut(|trial| {
        let Some(t) = trial else { return Ok(false) };
        require(t.marks.is_empty(), "repeated benchmark projection")?;
        t.marks.push(Instant::now());
        for &(a, b) in &t.input.pairs {
            merge::pair(a, b)?;
        }
        for (n, undo, page) in &t.input.writes {
            merge::record(*n as u64, *undo, page)?;
        }
        merge::complete(t.input.writes.iter().map(|r| Ok((r.0 as u64, r.1))))?;
        t.marks.push(Instant::now());
        Ok(true)
    })
}

pub(super) fn mark() {
    TRIAL.with_borrow_mut(|t| {
        if let Some(t) = t {
            t.marks.push(Instant::now());
        }
    });
}

pub(in crate::journal) struct Case<'a> {
    pub disk: &'a [Block],
    pub occupied: &'a [bool],
    pub input: &'a Projection,
    pub control: usize,
    pub ipg: [u32; 2],
    pub strategy: usize,
    pub full: bool,
    pub verify: Verify,
    pub seed: [u8; 16],
    pub roots: [Hash; 2],
}

impl Case<'_> {
    fn placement(&self, slots: [usize; 2]) -> Result<live::Locations> {
        let w = self.input.writes.len();
        let u = self.input.writes.iter().filter(|r| r.1).count();
        let p = self.input.pairs.len();
        let len = crate::journal::plan_size(w as u64, u as u64, p as u64).1 as usize;
        let mut used = self.occupied.to_vec();
        for x in slots {
            require(!used[x..x + 2].contains(&true), "v5 slot occupied")?;
            used[x..x + 2].fill(true);
        }
        let mut take = |n| {
            let i = used
                .windows(n)
                .position(|r| !r.contains(&true))
                .ok_or("v5 lab space")?;
            used[i..i + n].fill(true);
            Ok::<_, String>(i)
        };
        let maps = [take(1)?, take(1)?];
        let spare = take(4)?;
        let mut rows = Vec::new();
        for (id, n) in [len, len, len + planning::STAGES].into_iter().enumerate() {
            rows.push([id, 0, take(n)?, n]);
        }
        Ok(live::Locations {
            control: self.control,
            maps,
            spare,
            capacity: 4,
            rows,
        })
    }

    // Independent, untimed readback of each complete copy against the
    // original projection. The v5 snapshot encoder does not use Spool.
    fn compare(&self, file: &FileBlocks, h: &Header, loc: &live::Locations) -> Result<()> {
        let r = h.staged()?;
        require(
            h.manifests == self.roots && h.phase == PREPARED,
            "v5 manifest mismatch",
        )?;
        let mut order: Vec<_> = self.input.writes.iter().collect();
        order.sort_unstable_by_key(|row| (row.0 == 0, row.0));
        let plan = plan::Plan {
            changes: order
                .into_iter()
                .enumerate()
                .map(|(i, (addr, undo, page))| plan::Change {
                    addr: *addr,
                    batch: r.batch(i),
                    new: page.clone(),
                    old: undo.then(|| Box::new(self.disk[*addr])),
                })
                .collect(),
            pairs: self.input.pairs.clone(),
        };
        let (index, data) = plan.encode(h);
        for &[_, _, base, len] in &loc.rows[..2] {
            require(index.len() + data.len() == len * BS, "v5 copy length")?;
            for (i, bytes) in index
                .chunks_exact(BS)
                .chain(data.chunks_exact(BS))
                .enumerate()
            {
                let mut actual = [0; BS];
                file.read_block((base + i) as u64, &mut actual)?;
                require(actual == bytes, "v5 projection mismatch")?;
            }
        }
        Ok(())
    }

    pub fn run(&self) -> Result<[u128; 6]> {
        let dir = File::open("/tmp").map_err(|e| e.to_string())?;
        let fd = crate::ffi::temporary(&dir)?;
        fd.write_all_at(self.disk.as_flattened(), 0)
            .map_err(|e| e.to_string())?;
        let mut file = FileBlocks::lab(fd)?;
        let slots = grid(self.disk.len())?;
        let loc = self.placement(slots)?;
        let target = binding::Target::manual(0);
        let mut h = loc.header(&file, target.clone(), self.ipg, slots, self.verify)?;
        // v5 uses the operation id as the manifest seed.
        h.op = self.seed;
        h.binding = Binding::initial(h.op, target);
        let mut r = Recipe::pending_inputs(self.ipg, [self.strategy, self.full as usize, 64])?
            .configure([64, 1, 128, 0], || unreachable!())?
            .bounded(0, 0, 0)?;
        r.pause_prepared = true;
        h.recipe = Some(r);
        discovery::check_grid(&h)?;
        let source = map::direct::initial_root(&h, &file, |i| loc.page(i))?;
        require(source == self.roots[0], "v5 source manifest mismatch")?;
        h.params = h.parameters(source);
        Header::decode(&h.encode(), h.blocks, slots, 1)?;
        for a in h.maps {
            file.store(a as u64, &loc.page(0))?;
        }
        require(
            file.preflight(&h, Check::Actual)?.intact_maps(&h),
            "v5 lab map",
        )?;
        for a in h.positions() {
            file.store(a as u64, &h.encode())?;
        }
        let readonly = File::open(format!("/proc/self/fd/{}", file.source().as_raw_fd()))
            .map_err(|e| e.to_string())?;
        let reader = FileBlocks::lab(readonly)?;
        let trial = Trial {
            input: Projection {
                writes: self.input.writes.clone(),
                pairs: self.input.pairs.clone(),
            },
            marks: Vec::with_capacity(4),
        };
        assert!(TRIAL.replace(Some(trial)).is_none());
        let start = Instant::now();
        let result = (|| {
            let found = file.discover()?.ok_or("v5 planning header")?;
            let proof = file.preflight(&h, Check::Recovery(None))?;
            let restart = prepare::inspect_checkpoint(&file, &h, &proof)?;
            prepare::advance(file, &found, restart, false)
        })();
        let prepared = Instant::now();
        let trial = TRIAL.take().unwrap();
        result?;
        let [feed, staged, copy, audit] = trial.marks[..] else {
            return Err("incomplete v5 timing boundaries".into());
        };
        let reopen = Instant::now();
        let found = reader.discover()?.ok_or("v5 prepared header")?;
        let proof = reader.preflight(&found.header, Check::Recovery(None))?;
        require(
            found.copies == 2 && proof.intact_plan(&found.header),
            "v5 damaged plan",
        )?;
        let end = Instant::now();
        self.compare(&reader, &found.header, &loc)?;
        Ok([
            (feed - start).as_nanos(),
            (staged - feed).as_nanos(),
            (copy - staged).as_nanos(),
            (audit - copy).as_nanos(),
            (prepared - audit).as_nanos(),
            (end - reopen).as_nanos(),
        ])
    }
}
