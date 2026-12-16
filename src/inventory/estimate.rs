// SPDX-License-Identifier: GPL-2.0-only
//! Count records in insertion order without allocating the predicted vectors.
use super::{Budget, Fs, Header, Inventory, MAX_GROWTH, Reference, Result, Span, links};
use crate::{geometry::Candidate, scan::Summary};
use links::{Directory, Target};
mod planner;

pub(super) fn owner_budget(limit: usize) -> usize {
    limit / 2
}

#[derive(Default)]
struct Column {
    len: usize,
    capacity: usize,
}

impl Column {
    fn push<T>(&mut self, budget: &mut Budget) -> Result<()> {
        if self.len == self.capacity {
            let extra = budget.growth(self.len, size_of::<T>());
            budget.used += extra * size_of::<T>();
            self.capacity += extra;
        }
        // After the first refusal len exceeds capacity. Keep counting for
        // the recommendation, even when a real inventory would have stopped.
        self.len = self.len.checked_add(1).ok_or("index count overflow")?;
        Ok(())
    }

    fn fits(&self) -> bool {
        self.len <= self.capacity
    }
}

// With ample memory Vec doubles from 16 until growth becomes linear.
fn rounded<T>(len: usize) -> Result<usize> {
    let capacity = match len {
        0 => 0,
        1..=MAX_GROWTH => len.max(16).next_power_of_two(),
        _ => len
            .checked_next_multiple_of(MAX_GROWTH)
            .ok_or("index capacity overflow")?,
    };
    capacity
        .checked_mul(size_of::<T>())
        .ok_or_else(|| "index size overflow".into())
}

pub(crate) struct Estimate {
    budget: Budget,
    spans: Column,
    targets: Column,
    dirs: Column,
    extra_names: usize,
    planning: planner::Inputs,
}

impl Estimate {
    fn new(limit: usize, choices: &[Candidate]) -> Self {
        Self {
            budget: Budget { limit, used: 0 },
            spans: Column::default(),
            targets: Column::default(),
            dirs: Column::default(),
            extra_names: 0,
            planning: planner::Inputs::new(choices),
        }
    }

    pub(super) fn allocated(&mut self, ino: u32) {
        self.planning.allocated(ino);
    }

    pub(super) fn span(&mut self, span: Span) -> Result<()> {
        self.planning.span(span)?;
        self.spans.push::<Span>(&mut self.budget)
    }

    pub(super) fn object(&mut self, mode: u32, links: u32) -> Result<()> {
        // Match Links::register, including the order of allocations. A
        // directory's i_links_count can be the dir_nlink overflow marker.
        if mode & 0xf000 == 0x4000 {
            self.dirs.push::<Directory>(&mut self.budget)?;
        } else {
            self.extra_names = self
                .extra_names
                .checked_add((links - 1) as usize)
                .ok_or("hard link count overflow")?;
        }
        self.targets.push::<Target>(&mut self.budget)
    }

    fn names(&self) -> Result<usize> {
        // One name per visible object except root, plus non-directory aliases.
        self.targets
            .len
            .checked_sub(1)
            .and_then(|n| n.checked_add(self.extra_names))
            .ok_or_else(|| "invalid visible object count".into())
    }

    pub(crate) fn scan(
        fs: &mut Fs,
        h: &Header,
        limit: usize,
        verify: Option<Inventory>,
        choices: &mut [Candidate],
    ) -> Result<(Self, crate::scan::Summary)> {
        let mut map = verify.unwrap_or_else(|| Inventory::guarded(h.blocks, Vec::new()));
        map.estimate = Some(Self::new(limit, choices));
        if map.guard.is_some() {
            let summary = map.guarded_scan(fs, h, choices)?;
            return Ok((map.estimate.unwrap(), summary));
        }
        // Always establish physical ownership before parsing directories.
        // Stream directory entries through the normal checks, never save references.
        let summary = crate::scan::scan(fs, h, choices, Some(&mut map))?;
        let mut checked = map.finish(fs, h, false)?;
        let mut estimate = checked.map.estimate.take().unwrap();
        if estimate.names()? as u64 != checked.map.links.names() {
            return Err("directory name count disagrees with inode census".into());
        }
        estimate.planning.free_ranges = Some(checked.free_ranges());
        Ok((estimate, summary))
    }

    pub(crate) fn report(
        &self,
        h: &Header,
        summary: &Summary,
        choices: &[Candidate],
        target: usize,
        stats: bool,
    ) -> Result<()> {
        let checked = self.planning.free_ranges.is_some();
        let (spans, targets, dirs) = (self.spans.len, self.targets.len, self.dirs.len);
        let refs = self
            .names()?
            .checked_add(dirs)
            .and_then(|n| n.checked_add(dirs))
            .ok_or("reference count overflow")?;
        let limit = self.budget.limit;
        let directories = rounded::<Directory>(dirs)?;
        let normal = rounded::<Span>(spans)?
            .checked_add(rounded::<Target>(targets)?)
            .and_then(|v| v.checked_add(directories))
            .ok_or("index size overflow")?;
        let with_refs = normal
            .checked_add(rounded::<Reference>(refs)?)
            .ok_or("index size overflow")?;
        let fits = self.spans.fits() && self.targets.fits() && self.dirs.fits();
        let refs_fit = fits && refs <= (limit - self.budget.used) / size_of::<Reference>();
        let width = spans.min(owner_budget(limit) / size_of::<Span>());
        if width == 0 {
            return Err("owner window too small".into());
        }
        let owners = width * size_of::<Span>();
        let layout = links::Layout::new(targets, dirs, limit - owners)?;
        let passes = targets.div_ceil(layout.width);
        let rescans = (spans - 1) / width;
        let packed = spans * size_of::<Span>()
            + targets * size_of::<Target>()
            + dirs * size_of::<Directory>();
        let needed = packed.max(
            (spans * size_of::<Span>())
                .checked_mul(2)
                .ok_or("owner size overflow")?,
        );
        reportln!(
            "stage=memory-estimate read_only=yes inventory={} index_limit_bytes={limit}",
            if checked { "verified" } else { "unchecked" }
        )?;
        reportln!(
            "records={spans} visible_objects={targets} directories={dirs} extra_hard_links={} references={refs} reference_source={}",
            self.extra_names,
            if checked {
                "directories"
            } else {
                "inode_counts"
            }
        )?;
        // References grow last, so clipping their final allocation cannot
        // starve any of the preceding vectors.
        let remaining = limit - self.budget.used;
        let allocated = self.budget.used
            + (with_refs - normal).min(remaining / size_of::<Reference>() * size_of::<Reference>());
        for (scope, ok, bytes, ample) in [
            ("inventory", fits, self.budget.used, normal),
            ("with_references", refs_fit, allocated, with_refs),
        ] {
            let used = if ok {
                bytes.to_string()
            } else {
                "unavailable".into()
            };
            reportln!(
                "ram_indexes={scope} fits={ok} map_bytes={used} uncapped_bytes={ample} sufficient_map_mib={} sufficient_memory_gib={}",
                ample.div_ceil(1 << 20),
                ample.div_ceil(crate::memory::Memory::INDEX_BYTES_PER_GIB)
            )?;
        }
        reportln!(
            "recovery_indexes=post_s single_pass={} required_bytes={needed} owner_window_bytes={owners} link_window_bytes={} directory_slots={} physical_rescans={rescans} link_passes={passes}",
            passes == 1 && rescans == 0,
            layout.bytes,
            layout.dirs
        )?;
        let indexes = planner::Indexes {
            inventory: fits.then_some(self.budget.used),
            with_refs: refs_fit.then_some(allocated),
            uncapped: normal,
            uncapped_refs: with_refs,
        };
        self.planners(h, summary, choices, target, indexes, stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipped_growth_matches_interleaved_vectors() {
        // One vector can take the last partial chunk needed by the other.
        for limit in (0..4096).step_by(7) {
            let mut model = Budget { limit, used: 0 };
            let mut real = Budget { limit, used: 0 };
            let (mut a, mut b) = (Column::default(), Column::default());
            let (mut va, mut vb) = (Vec::new(), Vec::new());
            for i in 0..130 {
                let result = if i % 3 == 0 {
                    a.push::<u64>(&mut model).unwrap();
                    real.push(&mut va, 0u64)
                } else {
                    b.push::<[u64; 3]>(&mut model).unwrap();
                    real.push(&mut vb, [0u64; 3])
                };
                assert_eq!(result.is_ok(), a.fits() && b.fits());
                assert_eq!(model.used, real.used);
                if result.is_err() {
                    break;
                }
            }
        }
    }

    #[test]
    fn uncapped_growth_and_overflow() {
        let mut n = 0;
        let budget = Budget {
            limit: usize::MAX,
            used: 0,
        };
        for _ in 0..20 {
            let next = n + budget.growth(n, size_of::<Span>());
            for len in [n + 1, next] {
                assert_eq!(rounded::<Span>(len).unwrap(), next * size_of::<Span>());
            }
            n = next;
        }
        assert!(rounded::<Span>(usize::MAX).is_err());
        assert!(rounded::<Span>(usize::MAX / 2).is_err());
    }
}
