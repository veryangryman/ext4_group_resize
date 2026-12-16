// SPDX-License-Identifier: GPL-2.0-only
//! Inputs and sealed results for staged planning. Sizes are checked before
//! use, including when only a single slot survives after index cleanup.
use super::*;

const AT: usize = 2552;
const END: usize = AT + 56;
const RANGES: usize = END + 16;
const MAX_RANGES: usize = (4064 - RANGES) / 16;
// E4GRPAR5 adds two 8-byte merge fields before the first range.
pub(super) const LIVE_MAX_RANGES: usize = (provenance::START - (RANGES + 16)) / 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Recipe {
    strategy: usize,
    pub(super) fixed: bool,
    // E4GRPAR5 keeps the original bound even after publishing exact counts.
    pub(super) max_levels: Option<usize>,
    pub(super) full: bool,
    pub(super) pause_prepared: bool,
    pub(super) pause_verified: bool,
    pub(super) generic_geometry: bool,
    pub(super) wide_merges: bool,
    width: usize,
    // Write blocks, undo blocks and renumbered inodes, in that order.
    counts: [usize; 3],
    pub(super) memory_mib: usize,
    pub(super) pages: usize,
    pub(super) run_limit: usize,
    pub(super) levels: usize,
    pub(super) saved_pages: usize,
    pub(super) excluded: Vec<std::ops::Range<usize>>,
}

impl Recipe {
    pub(super) fn new(ipg: [u32; 2], fields: [usize; 6]) -> Result<Self> {
        Self::validated(ipg, fields, false, MAX_BLOCKS)
    }

    pub(super) fn pending_inputs(
        ipg: [u32; 2],
        [strategy, full, width]: [usize; 3],
    ) -> Result<Self> {
        Self::validated(ipg, [strategy, full, width, 0, 0, 0], true, MAX_BLOCKS)
    }

    fn validated(ipg: [u32; 2], fields: [usize; 6], deferred: bool, blocks: usize) -> Result<Self> {
        let [strategy, full, width, writes, undo, pairs] = fields;
        require(
            ipg.iter().all(|&p| crate::geometry::check_ipg(p).is_ok())
                && full <= 1
                && if ipg[0] == ipg[1] {
                    strategy == 0 && full == 1
                } else {
                    (1..=3).contains(&strategy)
                },
            "unsupported projection parameters",
        )?;
        require(
            (1..=64).contains(&width)
                && writes <= blocks
                && (writes > 0 || ((strategy == 0 || deferred) && pairs == 0))
                && undo <= writes
                // A page fits 512 pairs. Exact capacity follows from each
                // checked superblock, including after the index is erased.
                && pairs <= blocks * 512,
            "invalid projection counts",
        )?;
        Ok(Self {
            strategy,
            fixed: false,
            max_levels: None,
            full: full == 1,
            pause_prepared: false,
            pause_verified: false,
            generic_geometry: false,
            wide_merges: false,
            width,
            counts: [writes, undo, pairs],
            memory_mib: 0,
            pages: 0,
            run_limit: 0,
            levels: 0,
            saved_pages: 0,
            excluded: Vec::new(),
        })
    }

    #[cfg(test)]
    pub(super) fn configure(
        self,
        [memory, pages, limit, count]: [usize; 4],
        next: impl FnMut() -> std::ops::Range<usize>,
    ) -> Result<Self> {
        require(count <= MAX_BLOCKS, "too many exclusions")?;
        let ranges = std::iter::repeat_with(next).take(count).collect();
        self.configure_for([memory, pages, limit], MAX_BLOCKS, ranges)
    }

    // Accept the same ordering as --reserve-range at start. On recovery
    // the wire encoding must already be sorted and coalesced.
    pub(super) fn configure_for(
        self,
        [memory, pages, limit]: [usize; 3],
        blocks: usize,
        mut ranges: Vec<std::ops::Range<usize>>,
    ) -> Result<Self> {
        ranges.sort_unstable_by_key(|r| r.start);
        let mut canonical: Vec<std::ops::Range<usize>> = Vec::new();
        for r in ranges {
            require(!r.is_empty(), "invalid exclusion")?;
            if let Some(last) = canonical.last_mut()
                && last.end == r.start
            {
                last.end = r.end;
            } else {
                canonical.push(r);
            }
        }
        let fields = [memory, pages, limit, canonical.len()];
        let mut it = canonical.into_iter();
        self.with_canonical(fields, blocks, || it.next().unwrap())
    }

    fn with_canonical(
        mut self,
        [memory, pages, limit, count]: [usize; 4],
        blocks: usize,
        mut next: impl FnMut() -> std::ops::Range<usize>,
    ) -> Result<Self> {
        require(
            [memory, pages, limit] == [0; 3]
                || ((1..=crate::journal::bootstrap::MAX_MAP_MIB).contains(&memory)
                    && (1..=blocks.saturating_sub(planning::STAGES)).contains(&pages)
                    && (1..=u32::MAX as usize).contains(&limit)),
            "invalid sort parameters",
        )?;
        require(count <= MAX_RANGES, "too many exclusions")?;
        self.memory_mib = memory;
        self.pages = pages;
        self.run_limit = limit;
        let mut last = 0;
        for _ in 0..count {
            let r = next();
            require(
                !r.is_empty() && r.start > last && r.end <= blocks,
                "invalid exclusion",
            )?;
            last = r.end;
            self.excluded.push(r);
        }
        Ok(self)
    }

    // E4GRPAR4 always carries both merge fields, even without a spill.
    pub(super) fn fixed(mut self) -> Result<Self> {
        require(
            self.memory_mib > 0 && self.excluded.len() < MAX_RANGES,
            "invalid fixed reservation parameters",
        )?;
        self.fixed = true;
        Ok(self)
    }

    pub(super) fn bounded(self, max: usize, q: usize, z: usize) -> Result<Self> {
        self.bounded_for(max, q, z, MAX_BLOCKS)
    }

    pub(super) fn bounded_for(self, max: usize, q: usize, z: usize, blocks: usize) -> Result<Self> {
        let mut r = self.fixed()?;
        require(
            max <= 512
                && q <= max
                && ((max == 0) == (z == 0))
                && (!r.planning_only() || q == max)
                && z <= blocks
                && r.scratch() + z <= blocks,
            "invalid bootstrap limits",
        )?;
        r.levels = q;
        r.max_levels = Some(max);
        r.saved_pages = z;
        Ok(r)
    }

    pub(super) fn pending(&self) -> bool {
        self.max_levels.is_some() && self.planning_only()
    }

    fn resolve(&self, ipg: [u32; 2], q: usize, counts: [usize; 3], blocks: usize) -> Result<Self> {
        require(
            self.pending() && q <= self.levels && counts[0] > 0,
            "invalid planning resolution",
        )?;
        let [n, u, m] = counts;
        Self::validated(
            ipg,
            [self.strategy, usize::from(self.full), self.width, n, u, m],
            false,
            blocks,
        )?;
        Ok(Self {
            counts,
            levels: q,
            ..self.clone()
        })
    }

    fn seal_counts(&self, initial: Hash) -> Hash {
        let mut data = [0; 60];
        data[..32].copy_from_slice(&initial);
        for (i, n) in self.counts.into_iter().enumerate() {
            put(&mut data, 32 + i * 8, n);
        }
        put32(&mut data, 56, self.levels as u32);
        sha256(&data)
    }

    pub(super) fn check_capacity(&self, ipg: [u32; 2], groups: u32) -> Result<()> {
        require(
            self.counts[2] as u64 <= u64::from(groups) * u64::from(ipg[0].min(ipg[1])),
            "invalid projection counts",
        )
    }

    pub(super) fn counts(&self) -> [usize; 3] {
        self.counts
    }

    pub(super) fn fits(&self, allocated: usize, required: usize) -> bool {
        if self.fixed {
            allocated >= required
        } else {
            allocated == required
        }
    }

    pub(super) fn checkpoints(self, levels: usize, saved: usize) -> Result<Self> {
        self.checkpoints_for(levels, saved, MAX_BLOCKS)
    }

    fn checkpoints_for(mut self, levels: usize, saved: usize, blocks: usize) -> Result<Self> {
        require(
            self.pages > 0
                && (1..=512).contains(&levels)
                && (1..=blocks).contains(&saved)
                && self.scratch() + saved <= blocks
                && self.excluded.len() < MAX_RANGES,
            "invalid merge budget",
        )?;
        self.levels = levels;
        self.saved_pages = saved;
        Ok(self)
    }

    pub(super) fn scratch(&self) -> usize {
        planning::STAGES + self.sizes().1.max(self.pages) + self.saved_pages
    }

    pub(super) fn excludes(&self, block: usize) -> bool {
        let i = self.excluded.partition_point(|r| r.end <= block);
        self.excluded.get(i).is_some_and(|r| r.contains(&block))
    }

    fn ranges_offset(&self) -> usize {
        RANGES
            + 8 * usize::from(self.fixed || self.levels > 0)
            + 8 * usize::from(self.max_levels.is_some())
    }

    pub(super) fn end(&self) -> usize {
        if self.pages == 0 && self.excluded.is_empty() {
            END
        } else {
            self.ranges_offset() + self.excluded.len() * 16
        }
    }

    pub(super) fn version(&self) -> &'static str {
        if self.max_levels.is_some() {
            "E4GRPAR5"
        } else if self.fixed {
            "E4GRPAR4"
        } else if self.end() == END {
            "E4GRPAR1"
        } else if self.levels > 0 {
            "E4GRPAR3"
        } else {
            "E4GRPAR2"
        }
    }

    // Preserve the original fixed-density test profile byte for byte.
    // A changed source IPG must never be accepted under that profile ID.
    fn geometry_profile(b: &Block) -> u32 {
        match number(b, 88) {
            7936 => {
                if word(b, 160) == 512 {
                    1
                } else {
                    2
                }
            }
            _ => 3,
        }
    }

    pub(super) fn encode(&self, b: &mut Block) {
        let flags = u32::from(self.pause_prepared)
            | (u32::from(self.pause_verified) << 1)
            | (u32::from(self.full) << 2);
        put32(b, 12, flags);
        b[AT..AT + 8].copy_from_slice(self.version().as_bytes());
        if self.end() != END {
            for (i, v) in [
                self.memory_mib,
                self.pages,
                self.run_limit,
                self.excluded.len(),
            ]
            .into_iter()
            .enumerate()
            {
                put32(b, END + 4 * i, v as u32);
            }
            if self.fixed || self.levels > 0 {
                put32(b, RANGES, self.levels as u32);
                put32(b, RANGES + 4, self.saved_pages as u32);
            }
            if let Some(max) = self.max_levels {
                put32(b, RANGES + 8, max as u32);
            }
            for (i, r) in self.excluded.iter().enumerate() {
                put(b, self.ranges_offset() + 16 * i, r.start);
                put(b, self.ranges_offset() + 16 * i + 8, r.end);
            }
        }
        // Geometry profile, planner, grid and checkpoint scheme.
        let profile = if self.generic_geometry {
            3
        } else {
            Self::geometry_profile(b)
        };
        put32(b, AT + 8, profile);
        put32(b, AT + 12, 1);
        // Select the checkpoint codec before publishing PLANNING. Older
        // writers must refuse a wide run even before its first merge.
        put32(b, AT + 20, if self.wide_merges { 2 } else { 1 });
        put32(b, AT + 16, Grid::V5 as u32);
        put32(b, AT + 24, self.strategy as u32);
        put32(b, AT + 28, self.width as u32);
        for (i, n) in self.counts.into_iter().enumerate() {
            put(b, AT + 32 + i * 8, n);
        }
    }

    pub(super) fn decode(b: &Block) -> Result<Option<Self>> {
        if zero(&b[AT..END]) {
            // Only the old, precomputed target fixture has no staging run.
            return Ok(None);
        }
        let deferred = &b[AT..AT + 8] == b"E4GRPAR5";
        let wide_merges = deferred && word(b, AT + 20) == 2 && word(b, RANGES + 8) != 0;
        // Profile 3 also covers a generic 31 MiB filesystem. Preserve
        // the old fixture's stricter validation for profiles 1 and 2.
        let generic_geometry = deferred && number(b, 88) == 7936 && word(b, AT + 8) == 3;
        let fixed = deferred || &b[AT..AT + 8] == b"E4GRPAR4";
        let merges = fixed || &b[AT..AT + 8] == b"E4GRPAR3";
        let extended = merges || &b[AT..AT + 8] == b"E4GRPAR2";
        require(
            (extended || &b[AT..AT + 8] == b"E4GRPAR1")
                && word(b, AT + 16) == Grid::V5 as u32
                && (generic_geometry || word(b, AT + 8) == Self::geometry_profile(b))
                && word(b, AT + 12) == 1
                && (wide_merges || word(b, AT + 20) == 1),
            "unsupported planning version",
        )?;
        // A slot can describe a larger plan than the editable test mirror.
        // Bound arithmetic even for a standalone, malformed input page.
        let blocks = number(b, 88).clamp(MAX_BLOCKS, usize::MAX / BS);
        let mut recipe = Self::validated(
            [word(b, 160), word(b, 164)],
            [
                word(b, AT + 24) as usize,
                (word(b, 12) >> 2) as usize,
                word(b, AT + 28) as usize,
                number(b, AT + 32),
                number(b, AT + 40),
                number(b, AT + 48),
            ],
            deferred,
            blocks,
        )?;
        recipe.generic_geometry = generic_geometry;
        recipe.wide_merges = wide_merges;
        recipe.pause_prepared = word(b, 12) & 1 != 0;
        recipe.pause_verified = word(b, 12) & 2 != 0;
        if !extended {
            return Ok(Some(recipe));
        }
        let fields = std::array::from_fn(|i| word(b, END + 4 * i) as usize);
        let mut off = RANGES + 8 * usize::from(merges) + 8 * usize::from(deferred);
        require(fields[3] <= (4064 - off) / 16, "too many exclusions")?;
        let recipe = recipe.with_canonical(fields, blocks, || {
            let r = number(b, off)..number(b, off + 8);
            off += 16;
            r
        })?;
        if merges {
            let q = word(b, RANGES) as usize;
            let z = word(b, RANGES + 4) as usize;
            if deferred {
                return Ok(Some(recipe.bounded_for(
                    word(b, RANGES + 8) as usize,
                    q,
                    z,
                    blocks,
                )?));
            }
            let recipe = if fixed { recipe.fixed()? } else { recipe };
            if fixed && (q, z) == (0, 0) {
                return Ok(Some(recipe));
            }
            return Ok(Some(recipe.checkpoints_for(q, z, blocks)?));
        }
        require(recipe.end() != END, "empty planning extension")?;
        Ok(Some(recipe))
    }

    pub(super) fn strategy(&self) -> &'static str {
        ["identity", "anchor", "preserve", "separate"][self.strategy]
    }

    pub(super) fn policy(&self) -> &'static str {
        if self.full { "full" } else { "hybrid" }
    }

    pub(super) fn planning_only(&self) -> bool {
        self.counts[0] == 0
    }

    pub(super) fn sizes(&self) -> (usize, usize) {
        let [w, u, n] = self.counts;
        let (index, run) = super::super::plan_size(w as u64, u as u64, n as u64);
        (index as usize, run as usize)
    }

    pub(super) fn matches(&self, w: usize, u: usize, pairs: usize) -> bool {
        self.counts == [w, u, pairs]
    }

    pub(super) fn batches(&self) -> usize {
        if self.planning_only() {
            return 0;
        }
        let last = usize::from(self.strategy != 0);
        (self.counts[0] - last).div_ceil(self.width) + last
    }

    pub(super) fn batch_rows(&self, batch: usize) -> std::ops::Range<usize> {
        let n = self.counts[0];
        let ordinary = n - usize::from(self.strategy != 0);
        let first = (batch * self.width).min(ordinary);
        let end = if batch + 1 == self.batches() {
            n
        } else {
            (first + self.width).min(ordinary)
        };
        first..end
    }

    pub(super) fn batch(&self, i: usize) -> usize {
        if self.strategy != 0 && i + 1 == self.counts[0] {
            i.div_ceil(self.width)
        } else {
            i / self.width
        }
    }
}

impl Header {
    pub(super) fn staged(&self) -> Result<&Recipe> {
        self.recipe
            .as_ref()
            .ok_or_else(|| "missing planning parameters".into())
    }

    // This value becomes visible only with the first verified plan run.
    // A predecessor slot can validate the link without reading the source.
    pub(super) fn resolved(&self, counts: [usize; 3]) -> Result<Self> {
        let recipe = self
            .staged()?
            .resolve(self.ipg, self.progress, counts, self.blocks)?;
        Ok(Self {
            params: recipe.seal_counts(self.params),
            recipe: Some(recipe),
            ..self.clone()
        })
    }

    pub(super) fn pause_prepared(&self) -> bool {
        self.recipe.as_ref().is_some_and(|r| r.pause_prepared)
    }

    pub(super) fn pause_verified(&self) -> bool {
        self.recipe.as_ref().is_some_and(|r| r.pause_verified)
    }

    pub(super) fn commands(&self) -> &'static [&'static str] {
        match self.phase {
            PLANNING => &["resume", "cancel"],
            PREPARED => &["resume", "apply", "rollback"],
            APPLYING | ROLLBACK => &["resume", "rollback"],
            VERIFIED => &["resume", "commit", "rollback"],
            _ => &["resume"],
        }
    }

    pub(super) fn parameters(&self, source: Hash) -> Hash {
        let mut b = self.encode();
        // The Linux binding extension can first appear during rebind of
        // a legacy target. Keep the original plan and manifest unchanged.
        b[2476..2480].fill(0);
        let resolved = self
            .recipe
            .as_ref()
            .filter(|r| r.max_levels.is_some() && !r.pending());
        if let Some(r) = resolved {
            b[AT + 32..END].fill(0);
            put32(&mut b, RANGES, r.max_levels.unwrap() as u32);
        }
        let initial = sha256(
            &[
                &b[AT..self.recipe.as_ref().map_or(END, Recipe::end)],
                &b[12..16],
                &b[40..72],
                &b[80..112],
                &b[160..208],
                &b[2472..2488],
                &source,
            ]
            .concat(),
        );
        resolved.map_or(initial, |r| r.seal_counts(initial))
    }
}

#[test]
fn recipe_uses_both_inode_capacities() {
    for ipg in [[64, 512], [512, 64], [896, 512], [512, 896]] {
        let limit = 8 * ipg[0].min(ipg[1]) as usize;
        let recipe = Recipe::new(ipg, [1, 0, 8, 32, 8, limit]).unwrap();
        recipe.check_capacity(ipg, 8).unwrap();
        let mut slot = [0; BS];
        put(&mut slot, 88, 7936);
        put32(&mut slot, 160, ipg[0]);
        put32(&mut slot, 164, ipg[1]);
        recipe.encode(&mut slot);
        assert_eq!(Recipe::decode(&slot).unwrap(), Some(recipe));
        put(&mut slot, 88, 72 * 1024);
        assert!(Recipe::decode(&slot).is_err());
        put32(&mut slot, AT + 8, 3);
        assert!(Recipe::decode(&slot).is_ok());
        put(&mut slot, 88, 7936);
        assert!(Recipe::decode(&slot).is_err());
        put32(&mut slot, AT + 8, if ipg[0] == 512 { 2 } else { 1 });
        assert!(Recipe::decode(&slot).is_err());
        let more = Recipe::new(ipg, [1, 0, 8, 32, 8, limit + 1]).unwrap();
        assert!(more.check_capacity(ipg, 8).is_err());
        more.check_capacity(ipg, 9).unwrap();
    }
    for source in [0, 63, 32784] {
        assert!(Recipe::pending_inputs([source, 512], [1, 0, 8]).is_err());
    }
}

#[test]
fn batch_boundaries_survive_index_cleanup() {
    for width in [1, 5, 8, 64] {
        for writes in 1..=130 {
            for (ipg, strategy) in [(512, 0), (80, 2)] {
                let r = Recipe::new([512, ipg], [strategy, 1, width, writes, 1, 0]).unwrap();
                let ordinary = writes - usize::from(ipg != 512);
                let mut batches = Vec::new();
                for chunk in (0..ordinary).collect::<Vec<_>>().chunks(width) {
                    batches.push(chunk.to_vec());
                }
                if ipg != 512 {
                    batches.push(vec![writes - 1]);
                }
                assert_eq!(r.batches(), batches.len());
                for (batch, indexes) in batches.iter().enumerate() {
                    assert!(indexes.iter().all(|&i| r.batch(i) == batch));
                    assert!(r.batch_rows(batch).eq(indexes.iter().copied()));
                }
            }
        }
    }
}

#[test]
fn planning_digest_tracks_inputs_across_transitions() {
    let mut h = test_header();
    h.recipe = Some(Recipe::new(h.ipg, [3, 0, 8, 52, 20, 3]).unwrap());
    let source = [3; 32];
    h.params = h.parameters(source);
    let mut next = h.next(PLANNING, 1);
    next.root_len = 1;
    next.root = [7; 32];
    assert!(next.follows(&h));
    assert_eq!(next.parameters(source), h.params);
    assert_ne!(next.parameters([4; 32]), h.params);
    for field in [12, 40, 56, 164, 176, 2474, 2576, 2580, 2584, 2592, 2600] {
        let mut b = next.encode();
        match field {
            12 => b[field] = 4,
            40 => {
                b[field] ^= 1;
                b[2424] = b[field];
            }
            164 => b[field] = 80,
            2474 => b[field] = 3,
            _ => b[field] ^= 1,
        }
        let sum = sha256(&b[..4064]);
        b[4064..].copy_from_slice(&sum);
        let changed = Header::decode(&b, h.blocks, h.slots, 0).unwrap();
        assert!(!changed.follows(&h), "field {field}");
        assert_ne!(changed.parameters(source), h.params, "field {field}");
    }
}

#[test]
fn canonical_exclusions_and_slot_boundary() {
    let mut h = test_header();
    let recipe = || Recipe::new(h.ipg, [3, 0, 8, 52, 20, 3]).unwrap();
    let mut input = [410..420, 303..312, 300..303].into_iter();
    let r = recipe()
        .configure([0, 0, 0, 3], || input.next().unwrap())
        .unwrap();
    assert_eq!(r.excluded, [300..312, 410..420]);
    assert!(r.excludes(311) && !r.excludes(312) && !r.excludes(409));
    let mut overlapping = [300..306, 305..307].into_iter();
    assert!(
        recipe()
            .configure([0, 0, 0, 2], || overlapping.next().unwrap())
            .is_err()
    );
    for count in [90, 91] {
        let mut i = 300;
        let result = recipe().configure([1, 32, 64, count], || {
            i += 2;
            i..i + 1
        });
        if count == 91 {
            assert!(result.is_err());
            continue;
        }
        let r = result.unwrap();
        assert_eq!(r.end(), 4064);
        h.recipe = Some(r);
        let slot = h.encode();
        assert_eq!(Recipe::decode(&slot).unwrap(), h.recipe);
        let mut malformed = slot;
        put32(&mut malformed, 2620, u32::MAX);
        assert!(Recipe::decode(&malformed).is_err());
    }
}

#[test]
fn merge_profile_bounds_do_not_overlap_slot_hash() {
    let recipe = |n| {
        let mut x = 300;
        Recipe::new([512, 64], [3, 0, 8, 52, 20, 3])
            .unwrap()
            .configure([1, 64, 16, n], || {
                x += 2;
                x..x + 1
            })
            .unwrap()
    };
    assert!(recipe(90).checkpoints(28, 21).is_err());
    assert!(recipe(90).fixed().is_err());
    let r = recipe(89).checkpoints(28, 21).unwrap();
    assert_eq!(r.end(), 4056);
    let mut b = [0; BS];
    put32(&mut b, 160, 512);
    put32(&mut b, 164, 64);
    r.encode(&mut b);
    assert_eq!(Recipe::decode(&b).unwrap(), Some(r));
    for (offset, value) in [
        (2620, 90),
        (2624, 0),
        (2624, 513),
        (2628, 0),
        (2628, u32::MAX),
    ] {
        let mut bad = b;
        put32(&mut bad, offset, value);
        assert!(Recipe::decode(&bad).is_err());
    }
}

#[test]
fn bounded_results_are_published_once_with_the_run() {
    let mut h = test_header();
    let base = Recipe::pending_inputs(h.ipg, [3, 0, 8])
        .unwrap()
        .configure([1, 212, 16, 0], || unreachable!())
        .unwrap();
    assert!(base.clone().bounded(513, 513, 1).is_err());
    assert!(base.clone().bounded(1, 0, 1).is_err());
    assert!(base.clone().bounded(0, 0, 1).is_err());
    assert!(base.clone().bounded(1, 1, 0).is_err());
    for (limit, actual) in [(0, 0), (5, 0), (5, 2), (5, 5)] {
        h.recipe = Some(base.clone().bounded(limit, limit, limit).unwrap());
        h.progress = actual;
        h.seq = actual + 1;
        h.root_len = usize::from(actual != 0);
        h.root_start = actual.saturating_sub(1) % 2;
        h.root = if actual == 0 { [0; 32] } else { [5; 32] };
        h.params = h.parameters([6; 32]);
        let decode = |x: &Header| Header::decode(&x.encode(), x.blocks, x.slots, x.seq % 2);
        assert_eq!(decode(&h).unwrap(), h);
        assert!(h.resolved([0, 0, 0]).is_err());
        assert!(h.resolved([2, 3, 1]).is_err());
        let sealed = h.resolved([52, 20, 3]).unwrap();
        assert!(decode(&sealed).is_err());
        assert_eq!(sealed.parameters([6; 32]), sealed.params);
        let next = Header {
            root_start: actual % 2,
            root_len: 1,
            root: [9; 32],
            ..sealed.next(PLANNING, actual + 1)
        };
        assert_eq!(decode(&next).unwrap(), next);
        assert!(next.follows(&h));
        assert!(next.resolved([52, 20, 3]).is_err());
        assert!(
            !Header {
                params: h.params,
                ..next.clone()
            }
            .follows(&h)
        );
        let mut changed = next.clone();
        changed.recipe.as_mut().unwrap().counts[0] += 1;
        assert!(!changed.follows(&h));
        let mut bad = next.encode();
        put32(&mut bad, RANGES, (limit + 1) as u32);
        assert!(Recipe::decode(&bad).is_err());
    }
}
