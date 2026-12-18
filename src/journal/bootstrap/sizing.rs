// SPDX-License-Identifier: GPL-2.0-only
//! Bounds for one external write-set run with all J ranges excluded.
//! No second journal search, compact retries, manifest or output staging.
use super::*;
use crate::{
    geometry::{Candidate, MAX},
    inventory::{
        Census,
        external::{
            FAN_IN, MAX_SORT_RECORD, PAGE_DATA, REFERENCE_RECORD, SORT_RESERVE, SPAN_RECORD,
        },
        mapping::{
            BODY_RECORD, WALK_RECORD,
            projection::{EDIT_RECORD, PAIR_RECORD, RANGE_RECORD},
        },
    },
    scan::Summary,
};

pub(super) struct Bound {
    pub copy: u64,
    pub scratch: u64,
    ipg: u32,
    full: bool,
    directory_blocks: u64,
    references: u64,
    work: Work,
    merge: Merges,
    temporary: u64,
    refined: Option<(u64, tables::Survey)>,
}

// A live entry has at least 8 header bytes and a nonempty name, rounded
// to 4. A walk can emit a child, a global block and an edited block.
const REFS_PER_BLOCK: u64 = BLOCK / 12;
const LEGACY_ROW_MAX: u64 = u32::MAX as u64;

fn reference_bound(counts: &Census) -> Result<u64> {
    let physical = counts.directory_blocks * REFS_PER_BLOCK;
    if counts.references > physical {
        return Err("directory links exceed physical capacity".into());
    }
    // The external inventory debits the link census before pushing each
    // reference and rejects any remainder at the end of the walk.
    Ok(counts.references)
}

// Sorts run sequentially. The first-fit checkpoint allocator needs at
// most two equal-length extents per stream: all other live extents stay
// fixed until that stream finishes. Charge both, even for a short merge.
#[derive(Default)]
struct Merges {
    wide: bool,
    streams: usize,
    points: u64,
    saved: u64,
}
impl Merges {
    fn charge(&mut self, count: u64, mut width: u64, bytes: usize, copies: usize) -> Result<()> {
        if count <= width || copies == 0 {
            return Ok(());
        }
        if width == 0 || count.div_ceil(BLOCK / bytes as u64) > MAX {
            return Err("bootstrap sort exceeds checkpoint page limit".into());
        }
        self.wide |= count > LEGACY_ROW_MAX;
        let mut levels = 1;
        while width < count {
            width *= FAN_IN as u64;
            levels += 1;
        }
        self.streams += copies;
        self.points += levels * copies as u64;
        self.saved += 2 * copies as u64 * count.div_ceil(BLOCK / bytes as u64);
        if self.streams > budget::MAX || self.points > 512 || self.saved > MAX {
            return Err("bootstrap merge bound exceeds checkpoint limits".into());
        }
        Ok(())
    }
}

fn pages(rows: u64, bytes: u64) -> u64 {
    rows.div_ceil(PAGE_DATA as u64 / bytes)
}

// A fully populated 16-way inverse tree bounds even a pass that moves
// the same inode repeatedly and never frees any of its old paths.
fn nodes(mut capacity: u64) -> u64 {
    let mut n = 0;
    loop {
        capacity = capacity.div_ceil(16);
        n += capacity;
        if capacity == 1 {
            return n;
        }
    }
}

impl Bound {
    pub(super) fn new(
        h: &Header,
        c: &Candidate,
        full: bool,
        counts: &Census,
        scan: &Summary,
        cuts: usize,
        (memory, run_limit): (usize, usize),
    ) -> Result<Self> {
        if !c.fits(scan.used, 0) || scan.pin > c.limit {
            return Err("bootstrap target cannot hold allocated or pinned inodes".into());
        }
        let groups = u64::from(h.groups);
        let old = groups * u64::from(h.ipg / 16);
        let target = c.limit / 16;
        let moves = if full { scan.used - 10 } else { c.above };
        // The only fresh blocks are table blocks. An old table block can
        // occur in undo only where a new table overlaps it.
        let mutable = counts.fixed
            + if moves > 0 {
                counts.directory_blocks + counts.extent_nodes
            } else {
                0
            };
        let work = Work {
            writes: target + mutable,
            undo: old.min(target) + mutable,
            moves,
        };
        let (_, copy) = work.size();

        let refs = reference_bound(counts)?;
        let hits = 3 * refs;
        let used = scan.used;
        let layouts = if c.p == h.ipg { 1 } else { 3 };
        let plans = layouts * (1 + usize::from(full));
        let moving = layouts * (usize::from(c.above > 0) + usize::from(full));
        let mut merge = Merges::default();
        // The workspace rounds its memory down by less than one owner
        // record. Walks can emit three rows per reference; account for
        // their smaller records before assuming a merge will be needed.
        let buffer = memory - SORT_RESERVE - MAX_SORT_RECORD;
        let width = (buffer / MAX_SORT_RECORD).min(run_limit) as u64;
        let walk_width = (buffer / WALK_RECORD).min(run_limit) as u64;
        merge.charge(2 * refs, walk_width, WALK_RECORD, 1)?;
        merge.charge(hits, walk_width, WALK_RECORD, plans)?;
        // Run width bounds native rows in RAM. On disk both the working
        // files and saved levels pack whole encoded rows, with different
        // page payloads. Only the saved levels persist across alternatives.
        let sorts = [
            (counts.claims, SPAN_RECORD, 1),
            (refs, REFERENCE_RECORD, 1),
            (counts.bodies, BODY_RECORD, 1),
            (used, PAIR_RECORD, moving),
            (refs, EDIT_RECORD, moving),
            (work.writes, RANGE_RECORD, plans),
        ];

        // One live set of planning files. Add both sides of each sort
        // even when those files never coexist. Alternatives share this
        // space, but keep separate checkpoints above.
        let gaps = counts.claims + 1 + cuts as u64;
        let parts = gaps + groups;
        let objects = pages(used, 52);
        let keys = pages(objects, 4);
        let addresses = pages(groups, 8);
        let mut temporary = pages(used, 8) + pages(counts.directory_blocks, 16) // links
            + pages(groups, 11) + pages(parts, 17) + pages(parts, 16) // placement
            + addresses + pages(addresses, 8) + pages(groups.div_ceil(64), 8)
            + objects + keys + pages(keys, 4)
            + pages(used, 4) + pages(nodes(c.limit), 69) // destinations, inverse
            + 2 * pages(counts.directory_blocks, 4); // stat baseline and alternative
        temporary += 2 * pages(hits, WALK_RECORD as u64);
        for (count, bytes, copies) in sorts {
            if copies > 0 {
                merge.charge(count, width, bytes, copies)?;
                temporary += 2 * pages(count, bytes as u64);
            }
        }
        if temporary > MAX {
            return Err("bootstrap working page bound exceeds format".into());
        }
        Ok(Self {
            copy,
            scratch: 2 + copy.max(temporary) + merge.saved,
            ipg: c.p,
            full,
            directory_blocks: counts.directory_blocks,
            references: refs,
            work,
            merge,
            temporary,
            refined: None,
        })
    }

    pub(super) fn refine(
        &mut self,
        file: &File,
        fs: &mut Fs,
        h: &Header,
        c: &Candidate,
        used: u64,
        available: u64,
    ) -> Result<bool> {
        let overlap = u64::from(h.groups) * u64::from(h.ipg.min(c.p) / 16);
        // Best possible outcome of this survey: densely packed live
        // records and no stale pages. The pool already excludes the slots.
        let minimum = used.div_ceil(16)
            + if self.full {
                used
            } else {
                (used - c.above).div_ceil(16) + c.above
            };
        if minimum >= overlap {
            return Ok(false);
        }
        let best = self.copy - (overlap - minimum);
        if 2 * best + 2 + best.max(self.temporary) + self.merge.saved + 3 > available {
            return Ok(false);
        }
        let Some(survey) = tables::Survey::scan(file, fs, h, c, self.full, used, overlap)? else {
            return Ok(false);
        };
        // Fresh blocks still require initialization, so neither the redo
        // bound nor the sort and merge limits change.
        let saved = overlap - survey.undo(c, self.full, used);
        self.refined = Some((self.copy, survey));
        self.work.undo -= saved;
        self.copy = self.work.size().1;
        self.scratch = 2 + self.copy.max(self.temporary) + self.merge.saved;
        Ok(true)
    }

    #[cfg(any(test, feature = "converter"))]
    pub(super) fn sort_limits(&self) -> (usize, usize, usize, bool) {
        (
            self.temporary as usize,
            self.merge.points as usize,
            self.merge.saved as usize,
            self.merge.wide,
        )
    }

    pub(super) fn report(&self, out: &mut impl Write) -> Result<()> {
        let row_limit = if self.merge.wide {
            u64::MAX
        } else {
            LEGACY_ROW_MAX
        };
        write!(out, "bootstrap_bound=write_set ipg={} policy={} write_blocks={} undo_blocks={} pairs={} sort_pages={} merge_points={} saved_pages={} copy_blocks={} scratch_blocks={} directory_blocks={} walk_rows_bound={} row_limit={row_limit} expected_refs={} refs_bound={} merge_count_bits={} page_limit={MAX}",
            self.ipg, if self.full {"full"} else {"hybrid"}, self.work.writes, self.work.undo,
            self.work.moves, self.temporary, self.merge.points, self.merge.saved, self.copy, self.scratch,
            self.directory_blocks, 3 * self.references, self.references, self.references,
            if self.merge.wide {64} else {32})
            .map_err(crate::output::error)?;
        if let Some((initial, survey)) = &self.refined {
            write!(out, " initial_copy_blocks={initial} table_live_blocks={} table_retained_blocks={} table_read_blocks={} table_stale_blocks={}",
                survey.live, survey.retained, survey.read, survey.stale)
                .map_err(crate::output::error)?;
        }
        writeln!(out).map_err(crate::output::error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_walk_uses_checked_census_on_both_sides_of_old_limit() {
        let mut c = Census {
            directory_blocks: 4_198_404,
            references: 167_651_696,
            ..Default::default()
        };
        assert_eq!(reference_bound(&c).unwrap(), c.references);
        c.directory_blocks += 1;
        assert_eq!(reference_bound(&c).unwrap(), c.references);
        c.references = c.directory_blocks * REFS_PER_BLOCK;
        assert_eq!(3 * reference_bound(&c).unwrap(), 4_294_968_315);
        c.references += 1;
        assert!(reference_bound(&c).is_err());
    }

    #[test]
    fn archive_sizing_handles_sparse_and_dense_large_directories() {
        let h = Header {
            blocks: 64_455_865_210,
            groups: 1_967_037,
            ipg: 2048,
            bpg: 32768,
            free_inodes: 3_860_840_080,
            free_blocks: 12_486_973_779,
            flags: [0x2c, 0x2d2, 0x46b],
            first_meta: 15368,
            flex: 16,
            orphan: 0,
            lpf: 0,
            uuid: [0; 16],
            creator_os: 0,
            csum_seed: 0,
            stable: false,
        };
        let scan = Summary {
            used: 167_651_696,
            high: 0,
            pin: 10,
            reason: "test",
            uninit: 0,
            histogram: vec![],
            range_bytes: 0,
        };
        for ipg in [512, 896] {
            let mut c = Candidate::new(ipg, h.groups, h.groups.into());
            c.above = 1;
            for full in [false, true] {
                for references in [180_000_000, 1_500_000_000] {
                    let counts = Census {
                        claims: 180_000_000,
                        fixed: 4_000_000,
                        directory_blocks: 5_000_000,
                        references,
                        extent_nodes: 50_000,
                        bodies: 167_000_000,
                    };
                    let b = Bound::new(&h, &c, full, &counts, &scan, 100, (64 << 20, usize::MAX))
                        .unwrap();
                    assert_eq!(b.references, references);
                    assert_eq!(b.merge.wide, references * 3 > MAX);
                    assert!(b.copy * 2 + b.scratch < h.free_blocks);
                }
            }
        }
    }

    #[test]
    fn mounted_archive_reservation_scenarios() {
        // Geometry and occupancy from the December 16 mounted sample.
        // Free blocks are unknown and not an input to Bound::new.
        let h = Header {
            blocks: 68_719_443_968,
            groups: 2_097_151,
            ipg: 2048,
            bpg: 32768,
            free_inodes: 4_123_853_597,
            free_blocks: 0,
            flags: [0x2c, 0x2d2, 0x46b],
            first_meta: 15368,
            flex: 16,
            orphan: 0,
            lpf: 0,
            uuid: [0; 16],
            creator_os: 0,
            csum_seed: 0,
            stable: false,
        };
        let scan = Summary {
            used: 171_120_237,
            high: 0,
            pin: 10,
            reason: "test",
            uninit: 0,
            histogram: vec![],
            range_bytes: 0,
        };
        let mut c = Candidate::new(896, h.groups, h.groups.into());
        c.above = 55_667_276;
        let memory = 64 << 20;
        let cuts = super::super::interval_limit(memory) + 7;
        // Ignore directory blocks, external tree nodes and all other
        // sort inputs except the known inode count and target writes.
        // This deliberately incomplete census gives a floor, not a layout.
        let fixed = 2 * u64::from(h.groups) + 31 + 29 * 15368 + 3 * (32768 - 15368) - 1;
        // Directory blocks, D, T and Z. Crossing the old physical row
        // limit by one block must no longer change the sort inventory.
        for (directory_blocks, copy, pages, saved) in [
            (0, 247_029_105, 6_602_276, 5_233_500),
            (2_000_000, 251_173_671, 19_933_660, 32_515_632),
            (4_198_404, 255_618_270, 19_966_049, 32_573_736),
            (4_198_405, 255_618_272, 19_966_049, 32_573_736),
            (5_000_000, 257_238_888, 19_977_856, 32_594_928),
            (20_000_000, 287_564_975, 20_198_834, 32_991_402),
        ] {
            let counts = if directory_blocks == 0 {
                Census {
                    fixed,
                    ..Default::default()
                }
            } else {
                // Hypothetical inventory. Only the directory length varies.
                Census {
                    fixed,
                    directory_blocks,
                    claims: 190_000_000,
                    references: 180_000_000,
                    extent_nodes: 50_000,
                    bodies: 180_000_000,
                }
            };
            let b = Bound::new(
                &h,
                &c,
                false,
                &counts,
                &scan,
                cuts,
                (memory, u32::MAX as usize),
            )
            .unwrap();
            assert_eq!((b.copy, b.temporary, b.merge.saved), (copy, pages, saved));
            assert_eq!(b.scratch, 2 + copy.max(pages) + saved);
            let mut report = Vec::new();
            b.report(&mut report).unwrap();
            print!("{}", String::from_utf8(report).unwrap());
        }
    }

    #[test]
    fn sparse_tree_bound_includes_root_and_partial_tail() {
        assert_eq!(nodes(16), 1);
        assert_eq!(nodes(32), 3);
        assert_eq!(nodes(256), 17);
        assert_eq!(nodes(272), 20);
        assert_eq!(nodes(MAX), 0x11111111);
    }

    #[test]
    fn merge_limits_and_skipped_sorts() {
        let mut m = Merges::default();
        m.charge(16, 16, 32, 12).unwrap();
        assert_eq!((m.points, m.saved), (0, 0));
        let mut wide = Merges::default();
        wide.charge(MAX + 1, 16, 32, 1).unwrap();
        assert!(wide.wide);
        assert_eq!(wide.saved, 2 * (1 << 25));
        assert!(wide.charge(MAX * 128 + 1, 16, 32, 1).is_err());
        m.charge(17, 16, 32, budget::MAX).unwrap();
        assert_eq!(m.saved, 2 * budget::MAX as u64);
        assert!(m.charge(17, 16, 32, 1).is_err());
    }

    #[test]
    fn encoded_records_use_distinct_working_and_saved_page_payloads() {
        for (bytes, working, saved) in [
            (SPAN_RECORD, 170, 170),
            (REFERENCE_RECORD, 204, 204),
            (BODY_RECORD, 255, 256),
            (PAIR_RECORD, 510, 512),
            (EDIT_RECORD, 170, 170),
            (RANGE_RECORD, 226, 227),
            (WALK_RECORD, 255, 256),
        ] {
            assert_eq!(pages(working, bytes as u64), 1);
            assert_eq!(pages(working + 1, bytes as u64), 2);
            for (count, total) in [(saved, 6), (saved + 1, 12)] {
                let mut m = Merges::default();
                m.charge(count, 16, bytes, 3).unwrap();
                assert_eq!(m.saved, total);
            }
        }
    }

    #[test]
    fn two_extents_cover_first_fit_with_fragmentation() {
        // Mixed stream lengths and pass counts. Vary the actual width
        // and omit streams in the realized sort schedule.
        for pattern in 0..4096u64 {
            let mut m = Merges::default();
            let mut actual = budget::Budget::default();
            for i in 0..4 {
                let k = (pattern >> (i * 3)) & 7;
                let n = (k + 1) * 257;
                let bytes = [SPAN_RECORD, WALK_RECORD, RANGE_RECORD, PAIR_RECORD][i];
                m.charge(n, 10, bytes, 1).unwrap();
                if k != 0 {
                    actual.include((n - k) as usize, 10 + i, bytes).unwrap();
                }
                assert!(actual.points as u64 <= m.points && actual.saved as u64 <= m.saved);
            }
        }
    }
}
