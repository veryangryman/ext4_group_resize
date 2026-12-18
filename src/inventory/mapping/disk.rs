// SPDX-License-Identifier: GPL-2.0-only
//! Bounded-memory numbering. Each source row points into two immutable,
//! sorted streams. Even a single inode's sample need not fit in memory.
mod keys;
use super::{
    Checked, Entry, Evaluation, Header, Kind, Layout, Metrics, Move, Planner, Reference, Result,
    disk_walk::Scan,
    locality::{Cost, distance},
    radix::Slots,
};
use crate::journal::Fit;
use crate::{
    geometry::Candidate,
    inventory::external::{Paged, Record, Sortable, Workspace},
};
use keys::Keys;
use std::io::{self, Write};

pub(crate) const BODY_RECORD: usize = Body::SIZE;

#[derive(Clone, Copy)]
struct Body {
    owner: u32,
    len: u32,
    start: u64,
}
impl Sortable for Body {
    type Key = (u32, u64);
    fn key(&self) -> Self::Key {
        (self.owner, self.start)
    }
}
impl Record for Body {
    const TAG: [u8; 4] = *b"BODY";
    const SIZE: usize = 16;
    fn encode(self, b: &mut [u8]) {
        b[..4].copy_from_slice(&self.owner.to_le_bytes());
        b[4..8].copy_from_slice(&self.len.to_le_bytes());
        b[8..].copy_from_slice(&self.start.to_le_bytes());
    }
    fn decode(b: &[u8]) -> Result<Self> {
        Ok(Self {
            owner: u32::from_le_bytes(b[..4].try_into().unwrap()),
            len: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            start: u64::from_le_bytes(b[8..].try_into().unwrap()),
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Object {
    ino: u32,
    first_ref: usize,
    end_ref: usize,
    names: u64,
    first_data: usize,
    end_data: usize,
    blocks: u64,
}
impl Record for Object {
    const TAG: [u8; 4] = *b"OBJT";
    const SIZE: usize = 52;
    fn encode(self, b: &mut [u8]) {
        b[..4].copy_from_slice(&self.ino.to_le_bytes());
        for (out, value) in b[4..].chunks_exact_mut(8).zip([
            self.first_ref as u64,
            self.end_ref as u64,
            self.names,
            self.first_data as u64,
            self.end_data as u64,
            self.blocks,
        ]) {
            out.copy_from_slice(&value.to_le_bytes());
        }
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let word = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        Ok(Self {
            ino: u32::from_le_bytes(b[..4].try_into().unwrap()),
            first_ref: word(4) as usize,
            end_ref: word(12) as usize,
            names: word(20),
            first_data: word(28) as usize,
            end_data: word(36) as usize,
            blocks: word(44),
        })
    }
}
impl Record for u32 {
    const TAG: [u8; 4] = *b"U032";
    const SIZE: usize = 4;
    fn encode(self, b: &mut [u8]) {
        b.copy_from_slice(&self.to_le_bytes());
    }
    fn decode(b: &[u8]) -> Result<Self> {
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    }
}

pub(super) struct Plan<'a> {
    pub(super) w: &'a Workspace,
    refs: &'a Paged<Reference>,
    data: Paged<Body>,
    objects: Paged<Object>,
    first_keys: Keys,
    original_scan: Option<Scan>,
}

impl<'a> Plan<'a> {
    pub fn new(
        w: &'a Workspace,
        map: &'a Checked,
        h: &Header,
        used: u64,
        original: &mut [u64],
    ) -> Result<Self> {
        let refs = map
            .map
            .disk_refs
            .as_ref()
            .ok_or("missing external references")?;
        let mut buf = Vec::new();
        let mut sort = w.sort(&mut buf)?;
        for row in map.map.rows().iter() {
            let s = row?;
            match s.kind {
                Kind::Table => original[s.owner as usize] = s.start,
                Kind::File | Kind::Directory | Kind::Symlink => sort.push(
                    &mut buf,
                    Body {
                        owner: s.owner,
                        len: s.len,
                        start: s.start,
                    },
                )?,
                _ => (),
            }
        }
        let data = sort.complete(&mut buf)?;
        let mut objects = w.pages(8)?;
        let mut first_keys = Keys::new(w)?;
        let (mut link, mut extent, mut last) = (0, 0, 0);
        let mut register = |ino| -> Result<()> {
            if ino <= last {
                return Err("unordered assignment source".into());
            }
            last = ino;
            let mut o = Object {
                ino,
                first_ref: link,
                first_data: extent,
                ..Default::default()
            };
            while link < refs.len() {
                let r = refs.get(link)?;
                if r.target != ino {
                    break;
                }
                o.names += u64::from(r.kind == Entry::Name);
                link += 1;
            }
            while extent < data.len() {
                let s = data.get(extent)?;
                if s.owner != ino {
                    break;
                }
                o.blocks += u64::from(s.len);
                extent += 1;
            }
            o.end_ref = link;
            o.end_data = extent;
            if !h.stable && ino > 10 && ino != h.orphan && ino != h.lpf && o.names == 0 {
                return Err(format!("inode {ino} has no visible name for placement"));
            }
            if objects.len().is_multiple_of(Object::PER_PAGE) {
                first_keys.push(ino)?;
            }
            objects.push(o)
        };
        for ino in 1..=10 {
            register(ino)?;
        }
        let mut orphan = h.orphan;
        map.map.links.visit_numbers(|ino| {
            if ino <= 10 {
                return Ok(());
            }
            if orphan != 0 && orphan < ino {
                register(orphan)?;
                orphan = 0;
            }
            register(ino)
        })?;
        if orphan != 0 {
            register(orphan)?;
        }
        if objects.len() as u64 != used || link != refs.len() || extent != data.len() {
            return Err("assignment source inventory mismatch".into());
        }
        objects.seal()?;
        first_keys.seal()?;
        let mut plan = Self {
            w,
            refs,
            data,
            objects,
            first_keys,
            original_scan: None,
        };
        plan.original_scan = Some(plan.scan(
            Layout {
                p: h.ipg,
                tables: original,
            },
            None,
            None,
        )?);
        Ok(plan)
    }
    #[cfg(any(test, feature = "converter"))]
    pub(super) fn capture_moves(
        &self,
        dest: &Paged<u32>,
        blocks: &mut crate::sample::Blocks,
    ) -> Result<()> {
        for i in 0..dest.len() {
            let old = self.objects.get(i)?.ino;
            let new = dest.get(i)?;
            if old != new {
                blocks.pair(old, new)?;
            }
        }
        Ok(())
    }

    pub(super) fn target(&self, dest: &Paged<u32>, ino: u32) -> Result<u32> {
        let mut lo = self.first_keys.page(ino)? * Object::PER_PAGE;
        let mut hi = self.objects.len().min(lo + Object::PER_PAGE);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.objects.get(mid)?.ino.cmp(&ino) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return dest.get(mid),
            }
        }
        Err(format!("missing assignment for inode {ino}"))
    }

    // Join the target-ordered reference stream to the forward assignment
    // stream. Only changed directory owners need a separate lookup.
    pub(super) fn visit_references(
        &self,
        dest: Option<&Paged<u32>>,
        mut visit: impl FnMut(Reference, u32) -> Result<()>,
    ) -> Result<()> {
        for i in 0..self.objects.len() {
            let o = self.objects.get(i)?;
            let new = match dest {
                Some(d) => d.get(i)?,
                None => o.ino,
            };
            for j in o.first_ref..o.end_ref {
                let r = self.refs.get(j)?;
                if r.target != o.ino {
                    return Err("assignment reference order mismatch".into());
                }
                visit(r, new)?;
            }
        }
        Ok(())
    }

    fn cost(&self, o: Object, x: u64) -> Result<Cost> {
        Ok(self.costs(o, [x])?[0])
    }

    // A prospective exchange needs the partner's cost at both positions.
    // Read even a multi-page sample only once for the two distances.
    fn costs<const N: usize>(&self, o: Object, positions: [u64; N]) -> Result<[Cost; N]> {
        let mut sums = [(0u128, 0u128); N];
        for i in o.first_ref..o.end_ref {
            let r = self.refs.get(i)?;
            if r.kind == Entry::Name {
                for ((c, _), x) in sums.iter_mut().zip(positions) {
                    *c += u128::from(x.abs_diff(r.block));
                }
            }
        }
        for i in o.first_data..o.end_data {
            let s = self.data.get(i)?;
            for ((_, f), x) in sums.iter_mut().zip(positions) {
                *f += distance(x, s.start, s.start + u64::from(s.len));
            }
        }
        Ok(sums.map(|(c, f)| Cost::from_sums(c, f, o.names, o.blocks)))
    }

    // Merge the two ordered streams. Names have weight blocks and each
    // data block weight names. Find the first point reaching half the sum.
    fn median(&self, o: Object) -> Result<u64> {
        let mut need = if o.blocks == 0 {
            u128::from(o.names.div_ceil(2))
        } else {
            u128::from(o.names) * u128::from(o.blocks)
        };
        let mut at = o.first_data;
        let mut start = 0;
        let mut end = 0;
        for i in o.first_ref..=o.end_ref {
            let address = if i == o.end_ref {
                u64::MAX
            } else {
                let r = self.refs.get(i)?;
                if r.kind != Entry::Name {
                    continue;
                }
                r.block
            };
            loop {
                if start == end && at < o.end_data {
                    let s = self.data.get(at)?;
                    start = s.start;
                    end = start + u64::from(s.len);
                    at += 1;
                }
                if start == end || start >= address {
                    break;
                }
                let next = address.min(end);
                let weight = u128::from(next - start) * u128::from(o.names);
                if need <= weight {
                    return Ok(start + ((need - 1) / u128::from(o.names)) as u64);
                }
                need -= weight;
                start = next;
            }
            if i == o.end_ref {
                break;
            }
            let weight = u128::from(o.blocks.max(1));
            if need <= weight {
                return Ok(address);
            }
            need -= weight;
        }
        Err("incomplete external locality sample".into())
    }

    pub fn baseline(&self, p: &Planner<'_>) -> Result<()> {
        let mut metrics = Metrics::default();
        for index in 0..self.objects.len() {
            let o = self.objects.get(index)?;
            if !p.pinned(o.ino) {
                let cost = self.cost(o, p.original().slot(o.ino) / 16)?;
                metrics.add(cost, cost);
            }
        }
        metrics.report("policy=original")?;
        self.original_scan
            .as_ref()
            .unwrap()
            .report("policy=original")?;
        Ok(())
    }

    pub fn report(
        &self,
        p: &Planner<'_>,
        c: &Candidate,
        layout: Layout<'_>,
        key: &str,
    ) -> Result<[Option<Evaluation>; 2]> {
        crate::output::plan_phase("plan_assign")?;
        let mut slots = Slots::new(self.w, layout)?;
        let mut dest = self.w.pages(6)?;
        for index in 0..self.objects.len() {
            let old = self.objects.get(index)?.ino;
            dest.push(old)?;
            if u64::from(old) <= c.limit {
                slots.set(old, Some(index), !p.pinned(old), false)?;
            }
        }
        for index in (0..self.objects.len()).rev() {
            let o = self.objects.get(index)?;
            if u64::from(o.ino) <= c.limit {
                break;
            }
            if p.pinned(o.ino) {
                return Err("pinned inode outside target".into());
            }
            let mut best = None;
            for (ino, touched) in slots.candidates(self.median(o)?)? {
                let option = (self.cost(o, layout.slot(ino) / 16)?.score(), !touched, ino);
                if best.is_none_or(|b| option < b) {
                    best = Some(option);
                }
            }
            let (_, _, ino) = best.ok_or("no available destination for mandatory replacement")?;
            slots.set(ino, Some(index), true, true)?;
            dest.put(index, ino)?;
        }
        dest.seal()?;
        slots.seal()?;
        let hybrid = self.evaluate(
            p,
            c,
            layout,
            (&dest, &slots),
            &format!("{key} policy=hybrid"),
            None,
        )?;
        let mut full = None;
        if p.full {
            crate::output::plan_phase("plan_improve")?;
            // Share the same 114 pages across all three immutable streams.
            // Two neighboring full blocks can hold 32 unrelated partners.
            // The cache size never limits the number of partners examined.
            const PAGES: usize = 38;
            self.objects.with_read_cache(PAGES, || {
                self.refs.with_read_cache(PAGES, || {
                    self.data
                        .with_read_cache(PAGES, || self.improve(p, layout, &mut dest, &mut slots))
                })
            })?;
            dest.seal()?;
            slots.seal()?;
            full = Some(self.evaluate(
                p,
                c,
                layout,
                (&dest, &slots),
                &format!("{key} policy=full"),
                Some(hybrid.locality.score),
            )?);
        }
        Ok([Some(hybrid), full])
    }

    fn improve(
        &self,
        p: &Planner<'_>,
        layout: Layout<'_>,
        dest: &mut Paged<u32>,
        slots: &mut Slots<'_>,
    ) -> Result<()> {
        for index in 0..self.objects.len() {
            let o = self.objects.get(index)?;
            if p.pinned(o.ino) {
                continue;
            }
            let current = dest.get(index)?;
            let block = layout.slot(current) / 16;
            let median = self.median(o)?;
            let cost = self.cost(o, block)?.score();
            let mut best = None;
            for (new, _) in slots.candidates(median)? {
                Move::consider(
                    &mut best,
                    o.ino,
                    current,
                    cost.saturating_sub(self.cost(o, layout.slot(new) / 16)?.score()),
                    new,
                    None,
                );
            }
            // Partners arrive grouped by table block. All positions within
            // one block have the same score for the current object.
            let mut last_target = None;
            for (partner, new) in slots.partners(median)? {
                let target = layout.slot(new) / 16;
                if target == block {
                    continue;
                }
                let target_cost = match last_target {
                    Some((previous, value)) if previous == target => value,
                    _ => {
                        let value = self.cost(o, target)?.score();
                        last_target = Some((target, value));
                        value
                    }
                };
                let other = self.objects.get(partner)?;
                let [here, there] = self.costs(other, [target, block])?;
                let before = cost + here.score();
                let after = target_cost + there.score();
                Move::consider(
                    &mut best,
                    o.ino,
                    current,
                    before.saturating_sub(after),
                    new,
                    Some((partner, other.ino)),
                );
            }
            if let Some(Move { new, partner, .. }) = best {
                if let Some(other) = partner {
                    dest.put(other, current)?;
                }
                slots.set(current, partner, true, false)?;
                slots.set(new, Some(index), true, false)?;
                dest.put(index, new)?;
            }
        }
        Ok(())
    }

    fn evaluate(
        &self,
        p: &Planner<'_>,
        c: &Candidate,
        layout: Layout<'_>,
        state: (&Paged<u32>, &Slots<'_>),
        key: &str,
        baseline: Option<u128>,
    ) -> Result<Evaluation> {
        crate::output::plan_phase("plan_evaluate")?;
        let (dest, slots) = state;
        if dest.len() != self.objects.len() {
            return Err("incomplete inode mapping".into());
        }
        let mut all = Metrics::default();
        let mut moved = Metrics::default();
        let (mut mandatory, mut extra, mut stationary, mut changed_coords) =
            (0u64, 0u64, 0u64, 0u64);
        for index in 0..dest.len() {
            let o = self.objects.get(index)?;
            let old = o.ino;
            let new = dest.get(index)?;
            // A single-valued inverse agreeing with every source proves injection.
            if new == 0 || u64::from(new) > c.limit || slots.owner(new)? != Some(index) {
                return Err(format!("invalid or duplicate assignment {old} -> {new}"));
            }
            if old != new {
                if p.pinned(old) {
                    return Err(format!("changed pinned inode {old}"));
                }
                if u64::from(old) > c.limit {
                    mandatory += 1;
                } else {
                    extra += 1;
                }
            } else if c.p != p.h.ipg && old > c.p.min(p.h.ipg) {
                changed_coords += 1;
            }
            let from = p.original().slot(old);
            let to = layout.slot(new);
            stationary += u64::from(from == to);
            if !p.pinned(old) {
                let before = self.cost(o, from / 16)?;
                let after = self.cost(o, to / 16)?;
                all.add(before, after);
                if old != new {
                    moved.add(before, after);
                }
            }
        }
        if mandatory != c.above || (baseline.is_none() && extra != 0) {
            return Err("assignment violates inode policy".into());
        }
        if baseline.is_some_and(|s| all.score > s) {
            return Err("full score worse than hybrid".into());
        }
        #[cfg(any(test, e4gr_v6))]
        if crate::sample::feed::selected(key) == Some(true) {
            let rows = (0..dest.len()).map(|i| Ok((self.objects.get(i)?.ino, dest.get(i)?)));
            crate::sample::feed::checked(p.assignment(layout, rows, key, baseline, all.score)?)?;
        }
        let (mut dir_blocks, mut dirs, mut extent_nodes) = (0u64, 0u64, 0u64);
        for row in p.map.map.rows().iter() {
            let s = row?;
            if !matches!(s.kind, Kind::Directory | Kind::ExtentNode)
                || self.target(dest, s.owner)? == s.owner
            {
                continue;
            }
            if s.kind == Kind::Directory {
                dir_blocks += u64::from(s.len);
                dirs += u64::from(s.logical == 0);
            } else {
                extent_nodes += u64::from(s.len);
            }
        }
        let scan = self.scan(layout, Some(dest), self.original_scan.as_ref())?;
        let [names, dots, parents] = scan.changes;
        if dots != dirs || scan.also_owner > dir_blocks {
            return Err("directory assignment and dot count disagree".into());
        }
        let checksums_only = dir_blocks - scan.also_owner;
        let total = mandatory + extra;
        let fit = if let Some(source) = &p.projection {
            crate::output::plan_phase("plan_order")?;
            let order = if total == 0 {
                super::projection::Order::preserved(dest)
            } else {
                let pairs = (0..dest.len()).map(|i| {
                    Ok(super::projection::Pair {
                        new: dest.get(i)?,
                        old: self.objects.get(i)?.ino,
                    })
                });
                super::projection::Order::external(self.w, pairs, total)?
            };
            let expected = super::projection::Expected {
                entries: names + dots + parents,
                entry_blocks: scan.edited,
                directories: checksums_only + scan.edited,
                extents: extent_nodes,
            };
            source.build_external(p, layout, key, order, state, expected)?
        } else {
            Fit::Other
        };
        crate::output::plan_phase("plan_report")?;
        reportln!(
            "mapping=verified {key} used={} mandatory_moves={mandatory} additional_moves={extra} total_moves={total} retained={} retained_changed_coords={changed_coords} stationary_records={stationary}",
            dest.len(),
            dest.len() as u64 - total
        )?;
        reportln!(
            "references {key} changed_names={names} changed_dot={dots} changed_dotdot={parents} entry_blocks={} checksum_only_dir_blocks={checksums_only} affected_dir_blocks={} extent_nodes={extent_nodes}",
            scan.edited,
            checksums_only + scan.edited
        )?;
        all.report(&format!("{key} sample=all"))?;
        moved.report(&format!("{key} sample=renumbered"))?;
        scan.report(key)?;
        if p.verbose {
            let mut out = io::BufWriter::new(crate::output::stdout()?);
            for index in 0..dest.len() {
                let old = self.objects.get(index)?.ino;
                let new = dest.get(index)?;
                if old != new {
                    writeln!(
                        out,
                        "assignment {key} old={old} new={new} mandatory={}",
                        u64::from(old) > c.limit
                    )
                    .map_err(crate::output::error)?;
                }
            }
            // References are printed in target order, so adjacent links
            // can belong to unrelated directories. No sort buffer is live.
            // A prime slot count avoids aliasing at power-of-two group strides.
            // Keep this cache local to one immutable assignment.
            const SLOTS: usize = 8191;
            let mut owners = vec![(0u32, 0u32); SLOTS];
            for index in 0..dest.len() {
                let o = self.objects.get(index)?;
                let new = dest.get(index)?;
                if new == o.ino {
                    continue;
                }
                for j in o.first_ref..o.end_ref {
                    let r = self.refs.get(j)?;
                    let slot = &mut owners[r.dir as usize % SLOTS];
                    if slot.0 != r.dir || slot.1 == 0 {
                        *slot = (r.dir, self.target(dest, r.dir)?);
                    }
                    let owner = slot.1;
                    let kind = match r.kind {
                        Entry::Name => "name",
                        Entry::Dot => "dot",
                        Entry::Parent => "dotdot",
                    };
                    writeln!(out,"reference {key} dir={} new_dir={owner} block={} offset={} kind={kind} old={} new={new}",r.dir,r.block,r.offset,r.target).map_err(crate::output::error)?;
                }
            }
            out.flush().map_err(crate::output::error)?;
        }
        Ok(Evaluation { fit, locality: all })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exchange_reads_long_samples_once_and_rejects_short_data() {
        let w = Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        let mut refs = w.pages(1).unwrap();
        let mut data = w.pages(1).unwrap();
        let count = 2 * Body::PER_PAGE.max(Reference::PER_PAGE) + 1;
        for i in 0..count as u64 {
            refs.push(Reference {
                block: 3 * i + 1,
                dir: 2,
                offset: 24,
                target: 12,
                kind: Entry::Name,
                file_type: 1,
            })
            .unwrap();
            data.push(Body {
                owner: 12,
                start: 3 * i + 2,
                len: 2,
            })
            .unwrap();
        }
        refs.seal().unwrap();
        data.seal().unwrap();
        let object = Object {
            ino: 12,
            end_ref: count,
            names: count as u64,
            end_data: count,
            blocks: 2 * count as u64,
            ..Default::default()
        };
        let mut plan = Plan {
            w: &w,
            refs: &refs,
            data,
            objects: w.pages(1).unwrap(),
            first_keys: Keys::new(&w).unwrap(),
            original_scan: None,
        };
        let positions = [15, 3 * count as u64 + 1];
        let costs = plan.costs(object, positions).unwrap();
        assert_eq!(refs.traffic().read, refs.bytes());
        assert_eq!(plan.data.traffic().read, plan.data.bytes());
        for (cost, pos) in costs.into_iter().zip(positions) {
            let single = plan.cost(object, pos).unwrap();
            assert_eq!((cost.c, cost.f), (single.c, single.f));
        }
        plan.data.truncate_for_test(plan.data.bytes() - 1);
        assert!(plan.costs(object, positions).is_err());
    }

    #[test]
    fn weighted_median_matches_every_discrete_minimum() {
        let w = Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        for names in [
            vec![2],
            vec![3, 3, 7, 18],
            vec![8, 9, 10],
            vec![20, 21, 21, 24, 28],
        ] {
            let mut refs = w.pages(1).unwrap();
            for &block in &names {
                refs.push(Reference {
                    block,
                    kind: Entry::Name,
                    file_type: 1,
                    target: 12,
                    dir: 2,
                    offset: 8,
                })
                .unwrap();
            }
            refs.seal().unwrap();
            for mask in 0..16 {
                let mut data = w.pages(1).unwrap();
                let mut blocks = Vec::new();
                for (i, (start, len)) in [(1, 3), (7, 6), (15, 1), (24, 5)].into_iter().enumerate()
                {
                    if mask & (1 << i) != 0 {
                        data.push(Body {
                            owner: 12,
                            len,
                            start,
                        })
                        .unwrap();
                        blocks.extend(start..start + u64::from(len));
                    }
                }
                data.seal().unwrap();
                let plan = Plan {
                    w: &w,
                    refs: &refs,
                    objects: w.pages(1).unwrap(),
                    first_keys: Keys::new(&w).unwrap(),
                    data,
                    original_scan: None,
                };
                let o = Object {
                    ino: 12,
                    names: names.len() as u64,
                    blocks: blocks.len() as u64,
                    end_ref: refs.len(),
                    end_data: plan.data.len(),
                    ..Default::default()
                };
                let distance = |x: u64| {
                    names.iter().map(|&b| b.abs_diff(x)).sum::<u64>() * blocks.len().max(1) as u64
                        + blocks.iter().map(|&b| b.abs_diff(x)).sum::<u64>() * names.len() as u64
                };
                let best = (0..=32).min_by_key(|&x| distance(x)).unwrap();
                assert_eq!(plan.median(o).unwrap(), best);
                for x in 0..=32 {
                    let costs = plan.costs(o, [x, 32 - x]).unwrap();
                    for (actual, pos) in costs.into_iter().zip([x, 32 - x]) {
                        let expected = Cost::from_sums(
                            names.iter().map(|&b| u128::from(b.abs_diff(pos))).sum(),
                            blocks.iter().map(|&b| u128::from(b.abs_diff(pos))).sum(),
                            o.names,
                            o.blocks,
                        );
                        assert_eq!((actual.c, actual.f), (expected.c, expected.f));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod exchange_test {
    use super::*;
    use crate::inventory::{Inventory, Span, Totals};

    #[test]
    fn full_exchange_and_corrupt_inverse() {
        let header = Header {
            blocks: 256,
            bpg: 128,
            ipg: 16,
            groups: 2,
            free_inodes: 0,
            free_blocks: 0,
            flags: [0; 3],
            first_meta: 0,
            flex: 2,
            orphan: 12,
            lpf: 11,
            uuid: [0; 16],
            creator_os: 0,
            csum_seed: 0,
            stable: false,
        };
        let w = Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        let mut map = Inventory::new(256, None);
        let mut refs = w.pages(1).unwrap();
        for (i, b) in [100, 200].into_iter().enumerate() {
            map.add(Span::new(b, 1, Kind::Table, i as u32)).unwrap();
        }
        for ino in [11].into_iter().chain(13..=32) {
            map.links.register(ino, 0x8000, 1, &mut map.budget).unwrap();
            refs.push(Reference {
                dir: 2,
                target: ino,
                block: if (ino <= 16) ^ matches!(ino, 13 | 17) {
                    99
                } else {
                    201
                },
                offset: (ino * 12) as u16,
                kind: Entry::Name,
                file_type: 1,
            })
            .unwrap();
        }
        refs.seal().unwrap();
        map.disk_refs = Some(refs);
        map.workspace = Some(w);
        let checked = Checked {
            map,
            totals: Totals::default(),
            references: Vec::new(),
        };
        let planner = Planner::new(&checked, &header, 32, true, false).unwrap();
        let disk = planner.disk.as_ref().unwrap();
        let layout = planner.original();
        let mut slots = Slots::new(disk.w, layout).unwrap();
        let mut dest = disk.w.pages(1).unwrap();
        for i in 1..=32 {
            slots
                .set(i, Some(i as usize - 1), !planner.pinned(i), false)
                .unwrap();
            dest.push(i).unwrap();
        }
        assert!(slots.candidates(100).unwrap().is_empty());
        disk.improve(&planner, layout, &mut dest, &mut slots)
            .unwrap();
        dest.seal().unwrap();
        slots.seal().unwrap();
        for i in 1..=32 {
            assert_eq!(
                dest.get(i as usize - 1).unwrap(),
                match i {
                    13 => 17,
                    17 => 13,
                    _ => i,
                }
            );
        }
        let c = Candidate::new(16, 2, 2);
        let validate = |slots: &Slots<'_>| {
            disk.evaluate(
                &planner,
                &c,
                layout,
                (&dest, slots),
                "exchange",
                Some(u128::MAX),
            )
        };
        validate(&slots).unwrap();
        slots.set(17, Some(16), true, false).unwrap();
        slots.seal().unwrap();
        assert!(
            validate(&slots)
                .unwrap_err()
                .contains("invalid or duplicate")
        );
    }
}
