// SPDX-License-Identifier: GPL-2.0-only
//! External aggregation for stat and directory changes. No real directory
//! can have number 0 or 1. Use these keys for edits and the global union.
use super::{Entry, Layout, Result, disk::Plan};
use crate::inventory::external::{Paged, Record, Sortable};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Hit {
    dir: u32,
    block: u64,
    child: u32,
}
// Up to three walk records per directory entry. The bootstrap survey
// needs the larger of their encoded and in-memory lengths.
pub(crate) const WALK_RECORD: usize = {
    assert!(size_of::<Hit>() <= Hit::SIZE);
    Hit::SIZE
};
impl Sortable for Hit {
    type Key = (u32, u64, u32);
    fn key(&self) -> Self::Key {
        (self.dir, self.block, self.child)
    }
}
impl Record for Hit {
    const TAG: [u8; 4] = *b"WALK";
    const SIZE: usize = 16;
    fn encode(self, b: &mut [u8]) {
        b[..4].copy_from_slice(&self.dir.to_le_bytes());
        b[4..12].copy_from_slice(&self.block.to_le_bytes());
        b[12..].copy_from_slice(&self.child.to_le_bytes());
    }
    fn decode(b: &[u8]) -> Result<Self> {
        Ok(Self {
            dir: u32::from_le_bytes(b[..4].try_into().unwrap()),
            block: u64::from_le_bytes(b[4..12].try_into().unwrap()),
            child: u32::from_le_bytes(b[12..].try_into().unwrap()),
        })
    }
}

pub(super) struct Scan {
    pub changes: [u64; 3],
    pub edited: u64,
    pub also_owner: u64,
    per_dir: Paged<u32>,
    runs: u64,
    lower: u64,
    union: u64,
    children: u64,
    sum: u64,
    better: u64,
    worse: u64,
    median: u32,
    p95: u32,
    max: u32,
}

// Exact nearest-rank selection, four bounded histogram passes at most.
fn percentile(rows: &Paged<u32>, p: usize, max: u32) -> Result<u32> {
    if rows.len() == 0 {
        return Ok(0);
    }
    let mut rank = (rows.len() * p).div_ceil(100);
    let mut prefix = 0u32;
    let mut mask = 0u32;
    for shift in [24, 16, 8, 0] {
        if max >> shift == 0 {
            continue;
        }
        let mut hist = [0usize; 256];
        for i in 0..rows.len() {
            let v = rows.get(i)?;
            if v & mask == prefix {
                hist[((v >> shift) & 255) as usize] += 1;
            }
        }
        for (i, n) in hist.into_iter().enumerate() {
            if rank <= n {
                prefix |= (i as u32) << shift;
                break;
            }
            rank -= n;
        }
        mask |= 255 << shift;
    }
    Ok(prefix)
}

impl Scan {
    fn directory(&mut self, children: u64, k: u32, base: Option<&Self>) -> Result<()> {
        self.lower += children.div_ceil(16);
        self.children += children;
        self.sum += u64::from(k);
        self.max = self.max.max(k);
        if let Some(b) = base {
            let old = b.per_dir.get(self.per_dir.len())?;
            self.better += u64::from(k < old);
            self.worse += u64::from(k > old);
        }
        self.per_dir.push(k)
    }
    pub fn report(&self, key: &str) -> crate::Result<()> {
        reportln!(
            "stat_scan {key} nonempty_dirs={} distinct_children={} sum_k={} sum_kmin={} union_blocks={} runs={} median_k={} p95_k={} max_k={} dirs_better={} dirs_worse={}",
            self.per_dir.len(),
            self.children,
            self.sum,
            self.lower,
            self.union,
            self.runs,
            self.median,
            self.p95,
            self.max,
            self.better,
            self.worse
        )
    }
}

impl Plan<'_> {
    pub(super) fn scan(
        &self,
        layout: Layout<'_>,
        dest: Option<&Paged<u32>>,
        base: Option<&Scan>,
    ) -> Result<Scan> {
        let mut buf = Vec::new();
        let mut sort = self.w.sort(&mut buf)?;
        let mut scan = Scan {
            per_dir: self.w.pages(2)?,
            changes: [0; 3],
            edited: 0,
            also_owner: 0,
            runs: 0,
            lower: 0,
            union: 0,
            children: 0,
            sum: 0,
            better: 0,
            worse: 0,
            median: 0,
            p95: 0,
            max: 0,
        };
        // The two synthetic keys represent sets of blocks. Consecutive
        // duplicates within each set need no sort record or owner lookup.
        // Keep the counts of changed references and real children separate.
        let mut last_edit = None;
        let mut last_named_block = None;
        self.visit_references(dest, |r, new| {
            if new != r.target {
                scan.changes[r.kind as usize] += 1;
                if last_edit != Some((r.dir, r.block)) {
                    sort.push(
                        &mut buf,
                        Hit {
                            dir: 0,
                            block: r.block,
                            child: r.dir,
                        },
                    )?;
                    last_edit = Some((r.dir, r.block));
                }
            }
            if r.kind == Entry::Name {
                let block = layout.slot(new) / 16;
                if last_named_block != Some(block) {
                    sort.push(
                        &mut buf,
                        Hit {
                            dir: 1,
                            block,
                            child: 0,
                        },
                    )?;
                    last_named_block = Some(block);
                }
                sort.push(
                    &mut buf,
                    Hit {
                        dir: r.dir,
                        block,
                        child: r.target,
                    },
                )?;
            }
            Ok(())
        })?;
        let rows = sort.complete(&mut buf)?;
        let (mut dir, mut children, mut k) = (0, 0, 0);
        let mut last: Option<Hit> = None;
        for i in 0..rows.len() {
            let hit = rows.get(i)?;
            if last == Some(hit) {
                continue;
            }
            if hit.dir == 0 {
                scan.edited += 1;
                // Sorting grouped all edits to this block. Resolve its
                // original owner once, even for interleaved hard links.
                if last.is_some_and(|v| v.dir == 0 && v.block == hit.block) {
                    return Err("conflicting directory block owners".into());
                }
                let owner = self.target(dest.ok_or("missing destinations")?, hit.child)?;
                scan.also_owner += u64::from(owner != hit.child);
            } else if hit.dir == 1 {
                scan.union += 1;
            } else {
                if dir != hit.dir {
                    if dir != 0 {
                        scan.directory(children, k, base)?;
                    }
                    dir = hit.dir;
                    children = 0;
                    k = 0;
                }
                children += 1;
                if last.is_none_or(|v| v.dir != dir || v.block != hit.block) {
                    k += 1;
                }
                if last.is_none_or(|v| v.dir != dir || v.block + 1 < hit.block) {
                    scan.runs += 1;
                }
            }
            last = Some(hit);
        }
        if dir != 0 {
            scan.directory(children, k, base)?;
        }
        if base
            .is_some_and(|b| b.per_dir.len() != scan.per_dir.len() || b.children != scan.children)
        {
            return Err("assignment changed stat sample".into());
        }
        scan.per_dir.seal()?;
        scan.median = percentile(&scan.per_dir, 50, scan.max)?;
        scan.p95 = percentile(&scan.per_dir, 95, scan.max)?;
        Ok(scan)
    }
}
