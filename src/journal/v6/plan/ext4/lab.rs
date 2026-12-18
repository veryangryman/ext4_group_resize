// SPDX-License-Identifier: GPL-2.0-only
//! Small-image planner adapter. No v5 wire objects or user-supplied paths.
use super::super::feed::{capacity, project, project_with_memory};
use super::*;
use crate::{
    inventory::manifest::Verify,
    journal::v6::{
        fixed::{Params, Run},
        tests::init,
    },
    sample::Projection,
};
use std::{os::fd::AsRawFd, process::Command, time::Instant};
mod backup;
mod compare;
mod execution;
mod feed;
mod large;
mod populated;
mod sorting;

struct Job {
    h: Header,
    fixed: Fixed,
    evidence: Evidence,
    projection: Projection,
    disk: Vec<Page>,
}

// This lab uses one contiguous range per stream and one page per fixed
// object. Fragmented maps are exercised separately by the codec tests.
fn place(h: &mut Header, params: Params, evidence: &Evidence) -> Result<Fixed> {
    let mut used = evidence.occupied.clone();
    let mut grid = image::Grid::Fifths.positions(h.blocks);
    for x in &mut h.slots {
        *x = grid
            .find(|&p| !used[p as usize..p as usize + 2].contains(&true))
            .ok_or("no free pair on discovery grid")?;
        used[*x as usize..*x as usize + 2].fill(true);
    }
    layout(h, params, |n: u64| {
        let start = used
            .windows(n as usize)
            .position(|s| !s.contains(&true))
            .ok_or("no free lab extent")?;
        used[start..start + n as usize].fill(true);
        Ok::<_, String>(start as u64)
    })
}

fn layout(
    h: &mut Header,
    params: Params,
    mut take: impl FnMut(u64) -> Result<u64>,
) -> Result<Fixed> {
    for (r, n) in h.fixed.iter_mut().zip([1, 1, 1, 1, 4]) {
        *r = [take(n)?, n];
    }
    let mut runs = Vec::new();
    for (id, s) in h.streams.iter().chain(&h.streams[1..]).enumerate() {
        if s.cap > 0 {
            runs.push(Run {
                stream: id as u64,
                physical: take(s.cap)?,
                logical: 0,
                len: s.cap,
            });
        }
    }
    Ok(Fixed { runs, params })
}

fn projected<'a>(disk: &'a [Page], projection: &'a Projection) -> Views<'a> {
    Views {
        disk,
        writes: projection
            .writes
            .iter()
            .map(|(n, _, p)| (*n, p.as_ref()))
            .collect(),
        undo: projection
            .writes
            .iter()
            .filter(|r| r.1)
            .map(|r| r.0)
            .collect(),
        pairs: projection.pairs.iter().copied().collect(),
    }
}

fn plan_file(
    file: &File,
    ipg: u32,
    strategy: u64,
    full: bool,
) -> Result<(Header, Params, Projection)> {
    let (mut h, params) = template(file, ipg, strategy, full)?;
    let projection = project(file, &h, &params)?;
    capacity(
        &mut h,
        projection.writes.iter().map(|r| r.1),
        projection.pairs.len(),
    );
    Ok((h, params, projection))
}

fn template(file: &File, ipg: u32, strategy: u64, full: bool) -> Result<(Header, Params)> {
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    let geo = image::Header::read(file, len)?;
    require(geo.blocks * BLOCK == len, "expected exact ext4 image")?;
    let params = Params {
        bpg: u64::from(geo.bpg),
        strategy,
        full,
        stable: geo.stable,
        pauses: 3,
        verify: Verify::new(3, 0)?,
        seed: [17; 16],
        sort_mib: 64,
        run_limit: 128,
        scratch: 0,
        saved: 0,
        excluded: Vec::new(),
    };
    let mut h = init();
    h.uuid = geo.uuid;
    h.bytes = len;
    h.offset = 0;
    h.blocks = geo.blocks;
    h.ipg = [u64::from(geo.ipg), u64::from(ipg)];
    Ok((h, params))
}

impl Job {
    fn new(ipg: u32, strategy: u64, full: bool) -> Result<Self> {
        let file = File::open("/tmp/source.img").map_err(|e| e.to_string())?;
        let (mut h, params, projection) = plan_file(&file, ipg, strategy, full)?;
        let disk = snapshot(&file, h.blocks, Vec::new())?;
        let views = projected(&disk, &projection);
        let evidence = views.inspect(&h, &params)?;
        h.source = evidence.roots[0];
        let fixed = place(&mut h, params, &evidence)?;
        Ok(Self {
            h,
            fixed,
            evidence,
            projection,
            disk,
        })
    }

    fn start(&self) -> Result<(Image, Header)> {
        let init = self.fixed.bind(self.h.clone())?;
        self.evidence.check_space(&init, &self.fixed)?;
        let image = Image::seeded(&init, &self.disk)?;
        image.install(&init, &self.fixed)?;
        let planning = image.start_planning(&init)?;
        Ok((image, planning))
    }

    fn prepare(&self, image: &Image, planning: &Header) -> Result<Header> {
        let changes = self.projection.writes.iter().map(|(n, protected, page)| {
            Ok(Change {
                block: *n as u64,
                protected: *protected,
                page: page.clone(),
            })
        });
        prepare(
            image,
            planning,
            self.evidence.roots[1],
            self.projection.pairs.iter().copied().map(Ok),
            changes,
            |_, _| Ok(()),
        )
    }
}

fn tool(file: &File, name: &str, args: &[&str]) -> String {
    let output = Command::new(name)
        .args(args)
        .arg(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            file.as_raw_fd()
        ))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn check_files(file: &File) -> u32 {
    let report = tool(file, "e2fsck", &["-fn"]);
    assert!(
        (1..=5).all(|i| report.contains(&format!("Pass {i}:"))),
        "{report}"
    );
    let debug = |cmd: &str| tool(file, "debugfs", &["-R", cmd]);
    assert_eq!(debug("cat /parent/child/data"), "v6 ext4 payload\n");
    let inode = |path| {
        let s = debug(&format!("stat {path}"));
        assert!(s.contains("Links: 2"), "{s}");
        s.strip_prefix("Inode: ")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u32>()
            .unwrap()
    };
    let n = inode("/parent/child/data");
    assert_eq!(n, inode("/alias"));
    n
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn round_trip() -> Result<()> {
    for (ipg, strategy, full) in [(64, 1, false), (896, 3, false), (512, 0, true)] {
        let job = Job::new(ipg, strategy, full)?;
        let (image, planning) = job.start()?;
        let h = job.prepare(&image, &planning)?;
        replay(&job, &image, h)?;
    }
    Ok(())
}

fn replay(job: &Job, image: &Image, h: Header) -> Result<()> {
    let ipg = h.ipg[1];
    let full = job.fixed.params.full;
    let old = check_files(&image.file);
    assert_eq!(old, 515);
    let expected = &job.projection.pairs;
    let new = expected.iter().find(|r| r.0 == old).map_or(old, |r| r.1);
    println!(
        "ext4 {:?} full={full} phase={:?} W={} U={} moves={} packets={}",
        h.ipg, h.phase, h.writes, h.undo, h.moves, h.packets
    );
    assert_eq!(h.phase, Phase::Prepared);
    assert_eq!([h.source, h.target], job.evidence.roots);
    if ipg == 64 {
        assert!(new <= 512 && h.moves >= 3);
    }
    if ipg == 896 {
        assert!(h.writes > h.undo);
    }
    let readonly = File::open(format!("/proc/self/fd/{}", image.file.as_raw_fd())).unwrap();
    let reference = reader::Prepared::open(&readonly, Audit::Snapshot)?;
    let plan = reader::Prepared::open(&readonly, Audit::Ext4)?;
    assert_eq!(reference.health, plan.health);
    assert!(reference.pairs().eq(plan.pairs()));
    assert_eq!(
        reader::stream::projected(&readonly, &h, &job.fixed, &job.projection)?,
        job.evidence.roots
    );
    assert!(plan.pairs().eq(expected.iter().copied()));
    let mut writes: BTreeMap<_, _> = job
        .projection
        .writes
        .iter()
        .map(|(n, protected, page)| (*n as u64, (*protected, page.as_ref())))
        .collect();
    let mut free = HashSet::new();
    // Materialize only on a fresh, disposable copy, never on the input
    // image or the image holding PREPARED.
    let target = crate::ffi::temporary(&File::open("/tmp").unwrap())?;
    std::io::copy(&mut &readonly, &mut &target).unwrap();
    for i in 0..h.packets {
        let packet = plan.packet(i)?;
        for (block, page) in packet.targets.into_iter().zip(packet.redo) {
            let (protected, planned) = writes.remove(&block).ok_or("unexpected target")?;
            require(*planned == page, "REDO differs from planner")?;
            require(
                protected == packet.undo_targets.contains(&block),
                "UNDO differs from planner",
            )?;
            if !protected {
                free.insert(block);
            }
            target.write_all_at(&page, block * BLOCK).unwrap();
        }
    }
    assert!(writes.is_empty());
    assert_eq!(check_files(&target), new);
    // After UNDO the bytes of originally free targets are immaterial.
    // All other bytes (including the two journal copies) must match.
    for i in (0..h.packets).rev() {
        let packet = plan.packet(i)?;
        for (block, page) in packet.undo_targets.into_iter().zip(packet.undo) {
            require(
                page == job.disk[block as usize],
                "UNDO differs from original",
            )?;
            target.write_all_at(&page, block * BLOCK).unwrap();
        }
    }
    assert_eq!(check_files(&target), old);
    let before = snapshot(&image.file, h.blocks, Vec::new())?;
    let restored = snapshot(&target, h.blocks, Vec::new())?;
    let journal = reserved(&h, &job.fixed);
    for (n, (a, b)) in before.iter().zip(&restored).enumerate() {
        if !journal.iter().any(|r| r.contains(&(n as u64))) {
            assert!(job.disk[n] == *a, "unexpected preparation write at {n}");
        }
        assert!(free.contains(&(n as u64)) || a == b, "undo mismatch at {n}");
    }
    assert_eq!(check_files(&image.file), old);
    Ok(())
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn occupied_reservation_before_init() -> Result<()> {
    let mut job = Job::new(896, 3, false)?;
    let file = File::open("/tmp/source.img").unwrap();
    let outline = feed::Outline::read(&file, &job.h, &job.fixed.params)?;
    assert_eq!(outline.source(&file, &job.h, &job.fixed)?, job.h.source);
    let growth = job.projection.writes.iter().find(|w| !w.1).unwrap().0 as u64;
    for block in [1, growth] {
        job.h.fixed[2][0] = block;
        assert!(matches!(job.start(), Err(e) if e == "occupied journal or exclusion"));
        assert!(outline.source(&file, &job.h, &job.fixed).is_err());
        assert!(reader::stream::projected(&file, &job.h, &job.fixed, &job.projection).is_err());
    }
    // Even when the list of destinations is empty, an occupied source
    // block cannot be reused for the journal.
    job.h.fixed[2][0] = 1;
    assert!(reader::stream::source(&file, &job.h, &job.fixed, std::iter::empty()).is_err());
    Ok(())
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn semantic_faults_block_publication() -> Result<()> {
    // Alter the producer *after* computing the correct allocation and
    // manifests. The writer calculates valid hashes for all altered rows.
    for reason in [
        "wrong ext4 undo coverage or free target",
        "ext4 object or reference mismatch",
        "ext4 inode set mismatch",
        "ext4 manifest mismatch",
    ] {
        let mut job = Job::new(64, 1, false)?;
        let p = &mut job.projection;
        match reason {
            "wrong ext4 undo coverage or free target" => {
                p.writes.iter_mut().find(|r| r.0 != 0 && r.1).unwrap().1 = false;
            }
            "ext4 object or reference mismatch" => {
                let (left, right) = p.pairs.split_at_mut(1);
                std::mem::swap(&mut left[0].1, &mut right[0].1);
            }
            "ext4 inode set mismatch" => p.pairs[0].1 = 12,
            _ => job.evidence.roots[1][0] ^= 1,
        }
        for mode in [Audit::Snapshot, Audit::Ext4] {
            let (mut image, planning) = job.start()?;
            image.audit = mode;
            let err = job.prepare(&image, &planning).unwrap_err();
            assert!(
                err == reason
                    || err.starts_with("object or reference mismatch:")
                        && reason == "ext4 object or reference mismatch",
                "{err}"
            );
            assert_eq!(image.select()?.header.phase, Phase::Planning);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn streamed_primary_uses_verified_copy() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (image, planning) = job.start()?;
    let ready = job.prepare(&image, &planning)?;
    // Corrupt the ext4 magic of the last REDO, the primary superblock.
    // No cached packet can supply this read to the streaming verifier.
    for id in [3, 7] {
        let r = job.fixed.runs.iter().find(|r| r.stream == id).unwrap();
        let offset = (r.physical + ready.writes - 1) * BLOCK + 1024 + 56;
        image.file.write_all_at(&[0, 0], offset).unwrap();
        for mode in [Audit::Ext4, Audit::Snapshot] {
            let result = reader::Prepared::open(&image.file, mode);
            if id == 3 {
                let plan = result?;
                assert_eq!(plan.health.damaged, [[1, 0], [0, 0]]);
                let last = plan.packet(ready.packets - 1)?;
                assert_eq!(last.targets, [0]);
                assert_eq!(last.redo[0], *job.projection.writes[0].2);
            } else {
                assert!(result.is_err());
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires the disposable ext4 fixture in tests/journal-v6.sh"]
fn changed_user_bytes_after_prepared() -> Result<()> {
    let job = Job::new(64, 1, false)?;
    let (image, planning) = job.start()?;
    let block: u64 = tool(&image.file, "debugfs", &["-R", "bmap /alias 0"])
        .trim()
        .parse()
        .unwrap();
    assert!(block > 0 && job.projection.writes.iter().all(|r| r.0 as u64 != block));
    let h = job.prepare(&image, &planning)?;
    image.file.write_all_at(b"!", block * BLOCK).unwrap();
    // All journal hashes and all UNDO comparisons still succeed.
    reader::Prepared::open(&image.file, Audit::Synthetic)?;
    for mode in [Audit::Snapshot, Audit::Ext4] {
        assert!(
            matches!(reader::Prepared::open(&image.file, mode), Err(e) if e == "ext4 manifest mismatch")
        );
    }
    assert_eq!(
        image.publish(&h.successor(Phase::Applying)?).unwrap_err(),
        "ext4 manifest mismatch"
    );
    assert_eq!(image.select()?.header, h);
    Ok(())
}
