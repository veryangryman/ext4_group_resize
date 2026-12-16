// SPDX-License-Identifier: GPL-2.0-only
//! Seal the first plan run from disposable D pages. No header is published
//! here. A failed pass leaves the last merge checkpoint authoritative.
use super::*;
use crate::ffi::try_sha256;
use block_io::{BlockIo, FileBlocks};
use overlay::Overlay;
use planning::STAGES;
use stream::Pages;

impl Pages for FileBlocks {
    fn len(&self) -> usize {
        self.blocks() as usize
    }
    fn load(&self, addr: usize) -> Result<Block> {
        let mut b = [0; BS];
        self.read_block(addr as u64, &mut b)?;
        Ok(b)
    }
}

// Store addresses and digests, never a second copy of the payload.
// The sorted order has block zero first. Its journal batch is last.
fn directory(
    file: &FileBlocks,
    h: &Header,
    d: &stream::Directory,
    streams: &Streams,
) -> Result<Overlay> {
    let [n, u, _] = d.counts;
    let mut view = Overlay::new(n, u)?;
    let mut prev = None;
    let runs = streams.runs();
    let mut entries = d.reader(&runs[1]);
    for i in 0..n {
        let row = entries.get(file, i)?;
        let a = number(&row, 0);
        let data = streams.addr(0, number(&row, 8))?;
        require(
            a < h.blocks
                && prev.is_none_or(|p| p < a)
                && (a == 0) == (i == 0 && h.ipg[0] != h.ipg[1])
                && row[16] <= 1
                && !h.staged()?.excludes(a),
            "invalid staged target",
        )?;
        prev = Some(a);
        view.push(0, a, data, get(&row, 24));
        if row[16] != 0 {
            require(view.patches[1].len() < u, "excess undo")?;
            view.push(1, a, a, try_sha256(&file.load(a)?)?);
        }
    }
    require(view.patches[1].len() == u, "short undo")?;
    Ok(view)
}

struct Run<'a> {
    file: &'a mut FileBlocks,
    streams: &'a Streams,
    length: usize,
    cursor: usize,
    hash: Sha256,
}

impl Run<'_> {
    fn emit(&mut self, page: &Block) -> Result<()> {
        require(self.cursor < self.length, "excess staged block")?;
        let addr = self.streams.addr(2, STAGES + self.cursor)?;
        self.file.store(addr as u64, page)?;
        self.hash.update(page)?;
        self.cursor += 1;
        meter::advance(1)?;
        Ok(())
    }
    fn payload(&mut self, p: &Patch) -> Result<()> {
        let page = self.file.load(p.physical)?;
        require(try_sha256(&page)? == p.hash, "staging payload changed")?;
        self.emit(&page)
    }
}

impl Verified {
    pub fn assemble(
        &self,
        file: &mut FileBlocks,
        h: &Header,
        d: &stream::Directory,
        streams: &Streams,
    ) -> Result<Hash> {
        let recipe = h.staged()?;
        let [n, _, pairs] = d.counts;
        let (index, length) = recipe.sizes();
        let mut view = directory(file, h, d, streams)?;
        let mut future = h.next(PREPARED, 0);
        future.root_len = index;
        let base = h.maps[self.map.selected];
        let read_map = |file: &FileBlocks, i: u64, out: &mut Block| {
            file.read_block(h.physical(base + i as usize) as u64, out)
        };
        {
            let map = open_map(h, |i, out| read_map(file, i, out))?;
            for side in 0..2 {
                let (root, _, _) = actual::measure(
                    h,
                    side,
                    view.bytes,
                    None,
                    |budget| overlay::allocation::Journal::new(h, &map, budget),
                    &|a, out| {
                        view.block(h, side, a, out, &|addr, page, _| {
                            file.page(addr, page, false)
                        })
                    },
                )?;
                future.manifests[side] = root;
            }
        }
        require(
            h.parameters(future.manifests[0]) == h.params,
            "planning source mismatch",
        )?;
        meter::blocks("stage_plan", 0, length)?;
        let mut run = Run {
            file,
            streams,
            length,
            cursor: 0,
            hash: Sha256::new()?,
        };
        let mut prefix = [0; BS];
        plan::prefix(&mut prefix, &future, d.counts, recipe.batches());
        let mut sum = Sha256::new()?;
        sum.update(&prefix)?;
        run.emit(&prefix)?;
        let [writes, undo] = &view.patches;
        let ordered = |i: usize| &writes[(i + usize::from(h.ipg[0] != h.ipg[1])) % n];
        for start in (0..n).step_by(46) {
            let mut b = [0; BS];
            for i in start..n.min(start + 46) {
                let p = ordered(i);
                let row = &mut b[(i - start) * 88..][..88];
                put(row, 0, p.target);
                put(row, 8, recipe.batch(i));
                row[24..56].copy_from_slice(&p.hash);
                if let Ok(j) = undo.binary_search_by_key(&p.target, |old| old.target) {
                    put32(row, 16, 1);
                    row[56..88].copy_from_slice(&undo[j].hash);
                }
            }
            sum.update(&b)?;
            run.emit(&b)?;
        }
        for i in 0..pairs.div_ceil(512) {
            let page = run.file.load(streams.addr(0, d.pair_start() + i)?)?;
            sum.update(&page)?;
            run.emit(&page)?;
        }
        require(run.cursor == index, "invalid staged index size")?;
        future.root = sum.finish()?;
        for i in 0..n {
            run.payload(ordered(i))?;
        }
        let skip = usize::from(undo.first().is_some_and(|p| p.target == 0));
        for p in undo[skip..].iter().chain(&undo[..skip]) {
            run.payload(p)?;
        }
        require(run.cursor == length, "short staged plan")?;
        let hash = run.hash.finish()?;
        meter::phase("verify_plan")?;
        // Validate the exact index and both versions before the first
        // checkpoint can authorize reuse of D0 or D1.
        file.stable(|| {
            let fetch = |i: u64, b: &mut Block| {
                file.read_block(streams.addr(2, STAGES + i as usize)? as u64, b)
            };
            let read_map = |i, b: &mut Block| read_map(file, i, b);
            let map = open_map(h, read_map)?;
            index::rows(
                &future,
                &prefix,
                d.counts,
                read_map,
                fetch,
                view.available(),
            )?
            .report(n, self.map.selected);
            view.check(
                &future,
                &map,
                Check::Objects(None),
                &|a, b, _| file.page(a, b, false),
                pairs,
                fetch,
            )
        })?;
        println!(
            "plan_stream blocks={length} directory_pages={} pair_pages={} direct=true",
            n.div_ceil(stream::ROWS),
            pairs.div_ceil(512)
        );
        Ok(hash)
    }
}
