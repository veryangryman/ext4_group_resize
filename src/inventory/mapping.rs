// SPDX-License-Identifier: GPL-2.0-only
//! Read-only inode assignments over the validated ownership and link indexes.
mod disk;
mod disk_walk;
mod locality;
pub mod projection;
mod radix;
#[cfg(any(test, e4gr_v6))]
mod replay;
mod slots;
mod walk;

use super::{Checked, Entry, Header, Kind, Reference, Result, Span};
use crate::geometry::Candidate;
use crate::journal::Fit;
pub(crate) use disk::BODY_RECORD;
pub(crate) use disk_walk::WALK_RECORD;
pub(crate) use locality::Metrics;
use locality::Sample;
use slots::Free;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

#[derive(Clone, Copy)]
struct Layout<'a> {
    p: u32,
    tables: &'a [u64],
}
impl Layout<'_> {
    fn slot(self, i: u32) -> u64 {
        16 * self.tables[((i - 1) / self.p) as usize] + u64::from((i - 1) % self.p)
    }
}

// Both storage backends must break ties identically. After score gain,
// prefer fewer renumberings, then a free move, then the lower target.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Move {
    gain: std::cmp::Reverse<u128>,
    delta: i32,
    exchange: bool,
    new: u32,
    partner: Option<usize>,
}
impl Move {
    fn consider(
        best: &mut Option<Self>,
        old: u32,
        current: u32,
        gain: u128,
        new: u32,
        partner: Option<(usize, u32)>,
    ) {
        if gain == 0 {
            return;
        }
        let delta = i32::from(new != old) - i32::from(current != old)
            + partner.map_or(0, |(_, second)| {
                i32::from(current != second) - i32::from(new != second)
            });
        let candidate = Self {
            gain: std::cmp::Reverse(gain),
            delta,
            exchange: partner.is_some(),
            new,
            partner: partner.map(|p| p.0),
        };
        if best.as_ref().is_none_or(|b| candidate < *b) {
            *best = Some(candidate);
        }
    }
}

#[derive(Debug)]
pub(crate) struct Evaluation {
    pub fit: Fit,
    pub locality: Metrics,
}

pub struct Planner<'a> {
    h: &'a Header,
    map: &'a Checked,
    disk: Option<disk::Plan<'a>>,
    numbers: Vec<u32>,
    content: Vec<&'a Span>,
    original: Vec<u64>,
    walk: walk::Walk,
    full: bool,
    verbose: bool,
    pub projection: Option<projection::Source<'a>>,
}

impl<'a> Planner<'a> {
    pub fn new(
        map: &'a Checked,
        h: &'a Header,
        used: u64,
        full: bool,
        verbose: bool,
    ) -> Result<Self> {
        if let Some(w) = &map.map.workspace {
            let mut original = vec![0; h.groups as usize];
            let disk = disk::Plan::new(w, map, h, used, &mut original)?;
            return Ok(Self {
                h,
                map,
                disk: Some(disk),
                original,
                full,
                verbose,
                projection: None,
                numbers: Vec::new(),
                content: Vec::new(),
                walk: walk::Walk::default(),
            });
        }
        let mut numbers = Vec::new();
        numbers
            .try_reserve_exact(used as usize)
            .map_err(|_| "cannot reserve source inode numbers")?;
        numbers.extend(1..=10);
        numbers.extend(map.map.links.numbers()?.filter(|&i| i > 10));
        if h.orphan != 0 {
            let at = numbers.partition_point(|&i| i < h.orphan);
            numbers.insert(at, h.orphan);
        }
        if numbers.len() as u64 != used || numbers.windows(2).any(|p| p[0] >= p[1]) {
            return Err("assignment source inventory mismatch".into());
        }
        let mut original = vec![0; h.groups as usize];
        let mut content = Vec::new();
        for s in &map.map.spans {
            match s.kind {
                Kind::Table => original[s.owner as usize] = s.start,
                Kind::File | Kind::Directory | Kind::Symlink => content.push(s),
                _ => (),
            }
        }
        content.sort_unstable_by_key(|s| (s.owner, s.start));
        let walk = walk::Walk::new(
            &map.references,
            map.map.links.names() as usize,
            &numbers,
            Layout {
                p: h.ipg,
                tables: &original,
            },
        );
        let plan = Self {
            h,
            map,
            numbers,
            disk: None,
            content,
            original,
            walk,
            full,
            verbose,
            projection: None,
        };
        for &i in &plan.numbers {
            if !plan.pinned(i) && plan.sample(i).names == 0 {
                return Err(format!("inode {i} has no visible name for placement"));
            }
        }
        Ok(plan)
    }

    pub(crate) fn ram_bytes(&self) -> usize {
        self.numbers.capacity() * size_of::<u32>()
            + self.original.capacity() * size_of::<u64>()
            + self.content.capacity() * size_of::<&Span>()
            + self.walk.ram_bytes()
    }

    fn pinned(&self, i: u32) -> bool {
        self.h.stable || i <= 10 || i == self.h.orphan || i == self.h.lpf
    }

    fn sample(&self, i: u32) -> Sample<'_> {
        let refs = &self.map.references;
        let links =
            &refs[refs.partition_point(|r| r.target < i)..refs.partition_point(|r| r.target <= i)];
        let data = &self.content[self.content.partition_point(|s| s.owner < i)
            ..self.content.partition_point(|s| s.owner <= i)];
        Sample {
            links,
            data,
            names: links.iter().filter(|r| r.kind == Entry::Name).count() as u64,
            blocks: data.iter().map(|s| u64::from(s.len)).sum(),
        }
    }

    fn original(&self) -> Layout<'_> {
        Layout {
            p: self.h.ipg,
            tables: &self.original,
        }
    }

    pub fn baseline(&self) -> Result<()> {
        if let Some(disk) = &self.disk {
            return disk.baseline(self);
        }
        let mut metrics = Metrics::default();
        for &i in &self.numbers {
            if !self.pinned(i) {
                let cost = self.sample(i).cost(self.original().slot(i) / 16);
                metrics.add(cost, cost);
            }
        }
        metrics.report("policy=original")?;
        self.walk
            .report("policy=original", &self.numbers, self.original())?;
        Ok(())
    }

    pub fn report(
        &self,
        c: &Candidate,
        tables: &[u64],
        key: &str,
    ) -> Result<[Option<Evaluation>; 2]> {
        let layout = Layout { p: c.p, tables };
        if let Some(disk) = &self.disk {
            return disk.report(self, c, layout, key);
        }
        #[cfg(any(test, e4gr_v6))]
        {
            let policy = if self.full { "full" } else { "hybrid" };
            let selected = format!("{key} policy={policy}");
            if let Some(wanted) = crate::sample::feed::selected(&selected) {
                if !wanted {
                    return Ok([None, None]);
                }
                if let Some(replay) = crate::sample::feed::take_replay() {
                    return self.replay(c, layout, &selected, replay);
                }
            }
        }
        let mut dest = self.numbers.clone();
        let mut free = if c.above != 0 || self.full {
            Free::new(layout, &self.numbers)
        } else {
            Free::default()
        };
        let mut touched = BTreeSet::new();
        for (index, &old) in self
            .numbers
            .iter()
            .enumerate()
            .rev()
            .take_while(|&(_, &i)| u64::from(i) > c.limit)
        {
            if self.pinned(old) {
                return Err(format!("pinned inode {old} outside target"));
            }
            let sample = self.sample(old);
            let new = free
                .candidates(sample.median())
                .min_by_key(|&i| {
                    let block = layout.slot(i) / 16;
                    (sample.cost(block).score(), !touched.contains(&block), i)
                })
                .ok_or("no available destination for mandatory replacement")?;
            free.take(layout.slot(new), new)?;
            dest[index] = new;
            touched.insert(layout.slot(new) / 16);
        }
        let hybrid = self.evaluate(c, layout, &dest, &format!("{key} policy=hybrid"), None)?;
        let mut full = None;
        if self.full {
            self.improve(layout, &mut dest, &mut free)?;
            full = Some(self.evaluate(
                c,
                layout,
                &dest,
                &format!("{key} policy=full"),
                Some(hybrid.locality.score),
            )?);
        }
        Ok([Some(hybrid), full])
    }

    // One deterministic pass. A free move or pair exchange must strictly
    // improve the sum of participant scores. Released slots may be reused.
    fn improve(&self, layout: Layout<'_>, dest: &mut [u32], free: &mut Free) -> Result<()> {
        let mut occupied: BTreeMap<_, _> = dest
            .iter()
            .enumerate()
            .filter(|(k, _)| !self.pinned(self.numbers[*k]))
            .map(|(k, &i)| (layout.slot(i), k))
            .collect();
        for (index, &old) in self.numbers.iter().enumerate() {
            if self.pinned(old) {
                continue;
            }
            let current = dest[index];
            let slot = layout.slot(current);
            let sample = self.sample(old);
            let median = sample.median();
            let cost = sample.cost(slot / 16).score();
            let mut best = None;
            for new in free.candidates(median) {
                let after = sample.cost(layout.slot(new) / 16).score();
                Move::consider(
                    &mut best,
                    old,
                    current,
                    cost.saturating_sub(after),
                    new,
                    None,
                );
            }
            for partner in slots::partners(&occupied, median) {
                let new = dest[partner];
                let block = layout.slot(new) / 16;
                if block == slot / 16 {
                    continue;
                }
                let second = self.sample(self.numbers[partner]);
                let before = cost + second.cost(block).score();
                let after = sample.cost(block).score() + second.cost(slot / 16).score();
                Move::consider(
                    &mut best,
                    old,
                    current,
                    before.saturating_sub(after),
                    new,
                    Some((partner, self.numbers[partner])),
                );
            }
            if let Some(Move {
                new,
                partner: other,
                ..
            }) = best
            {
                if let Some(partner) = other {
                    dest[partner] = current;
                    occupied.insert(slot, partner);
                } else {
                    free.take(layout.slot(new), new)?;
                    free.insert(slot, current);
                    occupied.remove(&slot);
                }
                dest[index] = new;
                occupied.insert(layout.slot(new), index);
            }
        }
        Ok(())
    }
}

impl Planner<'_> {
    fn validate(&self, c: &Candidate, dest: &[u32], full: bool) -> Result<u64> {
        if dest.len() != self.numbers.len() {
            return Err("incomplete inode mapping".into());
        }
        let mut sorted = dest.to_vec();
        sorted.sort_unstable();
        if sorted.windows(2).any(|p| p[0] == p[1]) {
            return Err("duplicate target inode".into());
        }
        let mut mandatory = 0;
        let mut extra = 0;
        for (&old, &new) in self.numbers.iter().zip(dest) {
            if new == 0 || u64::from(new) > c.limit {
                return Err(format!("invalid target {new} for inode {old}"));
            }
            if old != new {
                if self.pinned(old) {
                    return Err(format!("changed pinned inode {old}"));
                }
                if u64::from(old) > c.limit {
                    mandatory += 1;
                } else {
                    extra += 1;
                }
            }
        }
        if mandatory != c.above || (!full && extra != 0) {
            return Err("assignment violates inode policy".into());
        }
        Ok(extra)
    }

    fn evaluate(
        &self,
        c: &Candidate,
        layout: Layout<'_>,
        dest: &[u32],
        key: &str,
        baseline: Option<u128>,
    ) -> Result<Evaluation> {
        let extra = self.validate(c, dest, baseline.is_some())?;
        let mut all = Metrics::default();
        let mut moved = Metrics::default();
        let mut changed_coords = 0u64;
        let mut stationary = 0u64;
        let mut changed = BTreeMap::new();
        for (&old, &new) in self.numbers.iter().zip(dest) {
            let from = self.original().slot(old);
            let to = layout.slot(new);
            stationary += u64::from(from == to);
            if old != new {
                changed.insert(old, new);
            } else if c.p != self.h.ipg && old > c.p.min(self.h.ipg) {
                changed_coords += 1;
            }
            if !self.pinned(old) {
                let sample = self.sample(old);
                let before = sample.cost(from / 16);
                let after = sample.cost(to / 16);
                all.add(before, after);
                if old != new {
                    moved.add(before, after);
                }
            }
        }
        if baseline.is_some_and(|s| all.score > s) {
            return Err("full score worse than hybrid".into());
        }
        #[cfg(any(test, e4gr_v6))]
        if crate::sample::feed::selected(key) == Some(true) {
            let rows = self
                .numbers
                .iter()
                .copied()
                .zip(dest.iter().copied())
                .map(Ok);
            crate::sample::feed::checked(self.assignment(layout, rows, key, baseline, all.score)?)?;
        }
        let mut dir_blocks = 0u64;
        let mut extent_nodes = 0u64;
        let mut dir_count = 0u64;
        let mut names = 0u64;
        let mut dots = 0u64;
        let mut parents = 0u64;
        let mut edited = BTreeSet::new();
        let mut also_owner = BTreeSet::new();
        // Renumbered directories need new checksums even in index blocks
        // with no live entries. Extent metadata has the same owner dependency.
        for s in &self.map.map.spans {
            if changed.contains_key(&s.owner) {
                match s.kind {
                    Kind::Directory => {
                        dir_blocks += u64::from(s.len);
                        dir_count += u64::from(s.logical == 0);
                    }
                    Kind::ExtentNode => extent_nodes += u64::from(s.len),
                    _ => (),
                }
            }
        }
        for r in &self.map.references {
            if changed.contains_key(&r.target) {
                match r.kind {
                    Entry::Name => names += 1,
                    Entry::Dot => dots += 1,
                    Entry::Parent => parents += 1,
                }
                edited.insert(r.block);
                if changed.contains_key(&r.dir) {
                    also_owner.insert(r.block);
                }
            }
        }
        if dots != dir_count {
            return Err("directory assignment and dot count disagree".into());
        }
        let checksums_only = dir_blocks - also_owner.len() as u64;
        let fit = if let Some(source) = &self.projection {
            let changes = projection::Memory {
                refs: &self.map.references,
                assignments: &changed,
                edited: &edited,
            };
            let expected = projection::Expected {
                entry_blocks: edited.len() as u64,
                entries: names + dots + parents,
                directories: checksums_only + edited.len() as u64,
                extents: extent_nodes,
            };
            source.build(self, layout, dest, key, changes, expected)?
        } else {
            Fit::Other
        };
        let total = changed.len() as u64;
        reportln!(
            "mapping=verified {key} used={} mandatory_moves={} additional_moves={extra} total_moves={total} retained={} retained_changed_coords={changed_coords} stationary_records={stationary}",
            dest.len(),
            c.above,
            dest.len() as u64 - total
        )?;
        reportln!(
            "references {key} changed_names={names} changed_dot={dots} changed_dotdot={parents} entry_blocks={} checksum_only_dir_blocks={checksums_only} affected_dir_blocks={} extent_nodes={extent_nodes}",
            edited.len(),
            checksums_only + edited.len() as u64
        )?;
        all.report(&format!("{key} sample=all"))?;
        moved.report(&format!("{key} sample=renumbered"))?;
        self.walk.report(key, dest, layout)?;
        if self.verbose {
            let mut out = io::BufWriter::new(crate::output::stdout()?);
            for (&old, &new) in &changed {
                writeln!(
                    out,
                    "assignment {key} old={old} new={new} mandatory={}",
                    u64::from(old) > c.limit
                )
                .map_err(crate::output::error)?;
            }
            for r in &self.map.references {
                if let Some(new) = changed.get(&r.target) {
                    let owner = changed.get(&r.dir).unwrap_or(&r.dir);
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
    use crate::inventory::{Inventory, Totals};

    #[test]
    fn full_bitmap_exchange_and_policy_checks() {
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
        let map = Checked {
            map: Inventory::new(256, None),
            totals: Totals::default(),
            references: (13..=32)
                .map(|target| Reference {
                    dir: 2,
                    target,
                    block: if (target <= 16) ^ matches!(target, 13 | 17) {
                        99
                    } else {
                        201
                    },
                    offset: (target * 12) as u16,
                    kind: Entry::Name,
                    file_type: 1,
                })
                .collect(),
        };
        let planner = Planner {
            h: &header,
            map: &map,
            numbers: (1..=32).collect(),
            disk: None,
            content: Vec::new(),
            original: vec![100, 200],
            walk: walk::Walk::default(),
            full: true,
            verbose: false,
            projection: None,
        };
        let c = Candidate::new(16, 2, 2);
        let mut dest = planner.numbers.clone();
        let mut free = Free::new(planner.original(), &dest);
        assert!(free.candidates(100).next().is_none());
        planner
            .improve(planner.original(), &mut dest, &mut free)
            .unwrap();
        let mut expected = planner.numbers.clone();
        expected.swap(12, 16);
        assert_eq!(dest, expected);
        assert_eq!(planner.validate(&c, &dest, true).unwrap(), 2);
        assert!(planner.validate(&c, &dest, false).is_err());
        planner
            .improve(planner.original(), &mut dest, &mut free)
            .unwrap();
        assert_eq!(dest, expected);
        for pinned in [2, 11, 12] {
            let mut bad = expected.clone();
            bad.swap(pinned - 1, 12);
            assert!(
                planner
                    .validate(&c, &bad, true)
                    .unwrap_err()
                    .contains("pinned")
            );
        }
        for invalid in [0, 33, 1] {
            let mut bad = expected.clone();
            bad[12] = invalid;
            assert!(planner.validate(&c, &bad, true).is_err());
        }
    }
}
