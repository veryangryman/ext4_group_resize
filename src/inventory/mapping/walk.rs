// SPDX-License-Identifier: GPL-2.0-only
//! Reporting only. Group by original directory so that renames and exchanges
//! of the directories themselves cannot change the comparison sample.
use super::{Entry, Layout, Reference};

#[derive(Default)]
pub(super) struct Walk {
    children: Vec<(u32, u32)>,
    baseline: Vec<u32>,
}

struct Counts {
    per_dir: Vec<u32>,
    runs: u64,
    lower: u64,
    union: usize,
}

impl Walk {
    pub(super) fn ram_bytes(&self) -> usize {
        self.children.capacity() * size_of::<(u32, u32)>()
            + self.baseline.capacity() * size_of::<u32>()
    }

    pub fn new(refs: &[Reference], names: usize, numbers: &[u32], layout: Layout<'_>) -> Self {
        let mut children = Vec::with_capacity(names);
        children.extend(refs.iter().filter(|r| r.kind == Entry::Name).map(|r| {
            (
                r.dir,
                numbers.binary_search(&r.target).expect("validated target") as u32,
            )
        }));
        children.sort_unstable();
        children.dedup();
        let mut walk = Self {
            children,
            baseline: Vec::new(),
        };
        walk.baseline = walk.count(numbers, layout).per_dir;
        walk
    }

    fn count(&self, dest: &[u32], layout: Layout<'_>) -> Counts {
        let mut blocks = Vec::with_capacity(self.children.len());
        let mut per_dir = Vec::new();
        let mut runs = 0;
        let mut lower = 0;
        for group in self.children.chunk_by(|a, b| a.0 == b.0) {
            lower += (group.len() as u64).div_ceil(16);
            let start = blocks.len();
            blocks.extend(
                group
                    .iter()
                    .map(|&(_, i)| layout.slot(dest[i as usize]) / 16),
            );
            let part = &mut blocks[start..];
            part.sort_unstable();
            let mut k = 1;
            runs += 1;
            for pair in part.windows(2) {
                k += u32::from(pair[0] != pair[1]);
                runs += u64::from(pair[1] > pair[0] + 1);
            }
            per_dir.push(k);
        }
        blocks.sort_unstable();
        blocks.dedup();
        Counts {
            per_dir,
            runs,
            lower,
            union: blocks.len(),
        }
    }

    pub fn report(&self, key: &str, dest: &[u32], layout: Layout<'_>) -> crate::Result<()> {
        let mut c = self.count(dest, layout);
        let mut better = 0u64;
        let mut worse = 0u64;
        for (&old, &new) in self.baseline.iter().zip(&c.per_dir) {
            better += u64::from(new < old);
            worse += u64::from(new > old);
        }
        c.per_dir.sort_unstable();
        let n = c.per_dir.len();
        let percentile = |p: usize| {
            if n == 0 {
                0
            } else {
                c.per_dir[(n * p).div_ceil(100) - 1]
            }
        };
        let sum: u64 = c.per_dir.iter().copied().map(u64::from).sum();
        reportln!(
            "stat_scan {key} nonempty_dirs={n} distinct_children={} sum_k={sum} sum_kmin={} union_blocks={} runs={} median_k={} p95_k={} max_k={} dirs_better={better} dirs_worse={worse}",
            self.children.len(),
            c.lower,
            c.union,
            c.runs,
            percentile(50),
            percentile(95),
            percentile(100)
        )
    }
}
