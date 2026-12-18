// SPDX-License-Identifier: GPL-2.0-only
//! Direct offline conversion of isolated images and selected devices. Snapshot runners,
//! fault injection and disposable QEMU disks are test-only.
// Progress reporting also occurs in non-fallible observers. Remember a
// failed stream and stop before any further write to the image.
#[cfg(all(feature = "converter", not(test)))]
macro_rules! println {
    ($($arg:tt)*) => { $crate::output::progress(format_args!($($arg)*)) };
}
mod binding;
mod block_io;
#[cfg(feature = "converter")]
mod boundary;
#[cfg(feature = "converter")]
#[cfg_attr(all(e4gr_qemu, not(test)), path = "v5/guest_cli.rs")]
pub(super) mod cli;
#[cfg(test)]
pub(super) mod compare;
mod completion;
mod discovery;
mod executor;
mod manifest;
mod map;
use map::{Map, Reserved, Runs};
mod live;
pub(crate) mod merge;
#[cfg(feature = "converter")]
mod mirror;
mod parameters;
mod plan;
mod planning;
mod provenance;
#[cfg(e4gr_v6)]
pub(super) use binding::hex;
#[cfg(e4gr_v6)]
pub(super) use provenance::writer;
mod reader;
mod repair;
#[cfg(test)]
mod simulation;
mod state;
mod stream;
use crate::inventory::manifest::Verify;
use crate::output::meter;
use binding::Binding;
use parameters::Recipe;
use repair::Io;

use crate::{Result, ffi::sha256, image::Grid};
use std::collections::BTreeMap;

const BS: usize = 4096;
// Limit the test runner's full-image mirror to 512 MiB.
const MAX_BLOCKS: usize = 131072;
const PROFILE: &[u8] = b"test-v5:number-tree:64:separate:hybrid:8";
const PLANNING: u32 = 1;
const PREPARED: u32 = 2;
const APPLYING: u32 = 3;
const VERIFIED: u32 = 4;
const ROLLBACK: u32 = 5;
const COMMITTED: u32 = 6;
const ROLLED_BACK: u32 = 7;
const CANCELLED: u32 = 8;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Check {
    Map,
    Index,
    Plan,
    // Forward progress at the transition to rollback, if still visible.
    State(Option<usize>),
    Overlay(Option<usize>),
    Views(Option<usize>),
    Objects(Option<usize>),
    // Read the actual filesystem without requiring an intact plan.
    Actual,
    // Check the active plan, then the actual filesystem when complete.
    Recovery(Option<usize>),
    // Same authentication as Recovery(None), retaining redo for execution.
    Forward,
    // Retain the sparse undo stream and the known forward boundary.
    Undo(Option<usize>),
}

impl Check {
    fn payloads(self) -> bool {
        !matches!(self, Self::Map | Self::Index | Self::Actual)
    }
    fn projection(self) -> bool {
        matches!(
            self,
            Self::Overlay(_)
                | Self::Views(_)
                | Self::Objects(_)
                | Self::Recovery(_)
                | Self::Forward
                | Self::Undo(_)
        )
    }
}

type Block = [u8; BS];
type Hash = [u8; 32];

fn require(ok: bool, message: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}
fn get<const N: usize>(data: &[u8], pos: usize) -> [u8; N] {
    data[pos..pos + N].try_into().unwrap()
}
fn word(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(get(data, pos))
}
fn number(data: &[u8], pos: usize) -> usize {
    // All lengths, addresses and sequence numbers in this profile are bounded.
    usize::try_from(u64::from_le_bytes(get(data, pos))).unwrap_or(usize::MAX)
}
fn put(data: &mut [u8], pos: usize, n: usize) {
    data[pos..pos + 8].copy_from_slice(&(n as u64).to_le_bytes())
}
fn put32(data: &mut [u8], pos: usize, n: u32) {
    data[pos..pos + 4].copy_from_slice(&n.to_le_bytes())
}
fn zero(data: &[u8]) -> bool {
    data.iter().all(|&b| b == 0)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Header {
    seq: usize,
    phase: u32,
    cleanup: u32,
    progress: usize,
    op: [u8; 16],
    binding: Binding,
    verify: Verify,
    uuid: [u8; 16],
    // Discovery and binding cover the volume. Every journal allocation
    // and filesystem target must fit in the smaller ext4 address space.
    volume_blocks: usize,
    blocks: usize,
    slots: [usize; 2],
    maps: [usize; 2],
    rows: usize,
    root_start: usize,
    root_len: usize,
    ipg: [u32; 2],
    map_hash: Hash,
    root: Hash,
    control: usize,
    control_hash: Hash,
    params: Hash,
    recipe: Option<Recipe>,
    provenance: Option<Box<provenance::Provenance>>,
    spare: usize,
    capacity: u32,
    original: Vec<usize>,
    manifests: [Hash; 2],
}

impl Header {
    fn physical(&self, original: usize) -> usize {
        self.original
            .iter()
            .rposition(|&addr| addr == original)
            .map_or(original, |i| self.spare + i)
    }

    fn replacement_rows(&self) -> impl Iterator<Item = String> + '_ {
        self.original.iter().enumerate().map(|(i, &b)| {
            let spare = self.spare + i;
            let active = self.physical(b) == spare;
            format!("replacement index={i} original={b} spare={spare} active={active}")
        })
    }

    fn map_page(&self, addr: usize) -> bool {
        self.maps
            .iter()
            .any(|&a| addr >= a && addr - a < self.map_len())
    }

    fn map_len(&self) -> usize {
        self.rows.div_ceil(128)
    }

    fn encode(&self) -> Block {
        let mut b = [0; BS];
        b[..8].copy_from_slice(b"E4GRJNL5");
        put32(&mut b, 8, 5 | ((BS as u32) << 16));
        put32(&mut b, 16, self.phase);
        put32(&mut b, 20, self.cleanup);
        for (off, n) in [
            (24, self.seq),
            (32, self.progress),
            (80, self.volume_blocks * BS),
            (88, self.blocks),
            (96, self.slots[0]),
            (104, self.slots[1]),
            (112, self.maps[0]),
            (120, self.maps[1]),
            (128, self.map_len()),
            (136, self.rows),
            (144, self.root_start),
            (152, self.root_len),
            (272, self.control),
            (344, self.spare),
        ] {
            put(&mut b, off, n);
        }
        b[40..56].copy_from_slice(&self.op);
        b[56..72].copy_from_slice(&self.uuid);
        for (off, n) in [
            (160, self.ipg[0]),
            (164, self.ipg[1]),
            (168, 1),
            (172, 256),
            (352, self.capacity),
            (2472, 1),
        ] {
            put32(&mut b, off, n);
        }
        for (off, hash) in [
            (176, self.map_hash),
            (208, self.root),
            (280, self.control_hash),
            (312, self.params),
            (2488, self.manifests[0]),
            (2520, self.manifests[1]),
        ] {
            b[off..off + 32].copy_from_slice(&hash);
        }
        if let Some(recipe) = &self.recipe {
            recipe.encode(&mut b);
        }
        if let Some(p) = &self.provenance {
            p.encode(&mut b);
        }
        self.binding.encode(&mut b);
        self.verify.encode(&mut b);
        put32(&mut b, 356, self.original.len() as u32);
        for (i, &addr) in self.original.iter().enumerate() {
            put(&mut b, 360 + i * 8, addr);
        }
        let sum = sha256(&b[..4064]);
        b[4064..].copy_from_slice(&sum);
        b
    }

    // The slot hash has already been checked. Re-encoding constrains every
    // reserved byte and rejects unsupported flags, bindings and cleanup steps.
    fn decode(b: &Block, blocks: usize, slots: [usize; 2], parity: usize) -> Result<Self> {
        let volume_blocks = blocks;
        let blocks = number(b, 88);
        require(
            (16..=usize::MAX / BS).contains(&volume_blocks)
                && (16..=volume_blocks).contains(&blocks)
                && number(b, 80) == volume_blocks * BS,
            "header volume mismatch",
        )?;
        let used = word(b, 356) as usize;
        require(
            used <= 256 && used <= word(b, 352) as usize,
            "replacement count",
        )?;
        let recipe = Recipe::decode(b)?;
        let h = Self {
            seq: number(b, 24),
            phase: word(b, 16),
            cleanup: word(b, 20),
            progress: number(b, 32),
            op: get(b, 40),
            binding: Binding::decode(b)?,
            verify: Verify::decode(b)?,
            uuid: get(b, 56),
            volume_blocks,
            blocks,
            slots,
            maps: [number(b, 112), number(b, 120)],
            rows: number(b, 136),
            root_start: number(b, 144),
            root_len: number(b, 152),
            ipg: [word(b, 160), word(b, 164)],
            map_hash: get(b, 176),
            root: get(b, 208),
            control: number(b, 272),
            control_hash: get(b, 280),
            params: get(b, 312),
            provenance: provenance::Provenance::decode(b, recipe.as_ref())?,
            recipe,
            spare: number(b, 344),
            capacity: word(b, 352),
            original: (0..used).map(|i| number(b, 360 + 8 * i)).collect(),
            manifests: [get(b, 2488), get(b, 2520)],
        };
        if let Some(r) = &h.recipe {
            require(
                r.counts()[0] <= blocks && r.counts()[2] <= blocks * 512,
                "invalid projection counts",
            )?;
            require(r.scratch() <= blocks, "planning capacity")?;
            if h.blocks == 7936 && !r.generic_geometry {
                r.check_capacity(h.ipg, 8)?;
            }
        }
        let batches = h.batches();
        let verified_seq = 4 + batches;
        require(
            (2..=blocks).contains(&h.rows)
                && h.root_len <= blocks
                && (1..=256).contains(&h.capacity)
                && h.control < blocks
                && h.ipg
                    .iter()
                    .all(|p| (16..=32768).contains(p) && p % 16 == 0)
                && !zero(&h.op)
                && !zero(&h.params)
                && h.seq % 2 == parity
                && h.seq <= 2 * blocks + 4
                && h.progress <= batches.max(h.stages()),
            "header bounds",
        )?;
        let early = matches!(h.phase, PLANNING | CANCELLED);
        let checkpoint = h.phase == PLANNING && h.progress > 0;
        let stages = h.stages();
        if let Some(r) = &h.recipe
            && r.max_levels.is_some()
        {
            require(
                if r.pending() {
                    early
                } else {
                    h.phase != PLANNING || h.progress > r.levels
                },
                "invalid bootstrap result phase",
            )?;
        }
        let step = h.cleanup as usize;
        require(
            if h.terminal() {
                (1..=2).contains(&step)
            } else {
                step == 0
            },
            "invalid cleanup step",
        )?;
        Map::check_header(&h)?;
        // The last binding records its sequence, not the total number of
        // switches. Intersect possible unbound sequence numbers with the
        // phase interval. Surviving neighbours still have to match exactly.
        let valid = (usize::from(used > 0)..=used).any(|repairs| {
            let Some(seq) = h.seq.checked_sub(repairs) else {
                return false;
            };
            let min = seq.saturating_sub(h.binding.seq - 1);
            let max = seq.saturating_sub(usize::from(h.binding.seq > 1));
            let possible = |lo, hi| lo <= max && hi >= min;
            if early {
                if !h.original.iter().all(|&b| h.map_page(b)) {
                    return false;
                }
                return if h.phase == CANCELLED {
                    h.recipe.is_some() && h.progress == 0 && possible(1 + step, 1 + step + stages)
                } else {
                    h.progress <= stages && possible(1 + h.progress, 1 + h.progress)
                };
            }
            if h.planning_only() {
                return false;
            }
            let at = |n| possible(stages + n, stages + n);
            match h.phase {
                PREPARED => at(2) && h.progress == 0,
                APPLYING => h.progress <= batches && at(3 + h.progress),
                VERIFIED => at(verified_seq) && h.progress == 0,
                ROLLBACK => {
                    h.progress <= batches
                        && possible(
                            stages + 3 + h.progress,
                            stages + verified_seq + 1 + h.progress,
                        )
                }
                COMMITTED => h.progress == 0 && at(verified_seq + step),
                ROLLED_BACK => {
                    h.progress == 0
                        && possible(
                            stages + 3 + batches + step,
                            stages + verified_seq + 1 + batches + step,
                        )
                }
                _ => false,
            }
        });
        require(
            valid
                && h.root_start == if checkpoint { (h.progress - 1) % 2 } else { 0 }
                && (!checkpoint || h.root_len == 1)
                && (h.root_len == 0) == (early && !checkpoint)
                && zero(&h.root) == (early && !checkpoint)
                && h.manifests.iter().all(|m| zero(m) == early)
                && *b == h.encode(),
            "unsupported header",
        )?;
        Ok(h)
    }

    fn planning_only(&self) -> bool {
        self.recipe.as_ref().is_some_and(Recipe::planning_only)
    }

    fn stages(&self) -> usize {
        if let Some(r) = &self.recipe {
            r.levels
                + if r.planning_only() {
                    0
                } else {
                    planning::STAGES
                }
        } else {
            0
        }
    }

    fn batches(&self) -> usize {
        // The direct target fixture predates staged planning.
        self.recipe.as_ref().map_or(8, Recipe::batches)
    }

    fn terminal(&self) -> bool {
        matches!(self.phase, COMMITTED | ROLLED_BACK | CANCELLED)
    }

    fn next(&self, phase: u32, progress: usize) -> Self {
        Self {
            seq: self.seq + 1,
            phase,
            cleanup: if matches!(phase, COMMITTED | ROLLED_BACK | CANCELLED) {
                self.cleanup + 1
            } else {
                0
            },
            progress,
            ..self.clone()
        }
    }

    fn follows(&self, prev: &Self) -> bool {
        if !self.same_origin(prev) {
            return false;
        }
        // Only transition checking may ignore the new writer and clock.
        // Exact pair, parent hash and mirror comparisons use the full bytes.
        if self.provenance != prev.provenance {
            let mut logical = self.clone();
            logical.provenance.clone_from(&prev.provenance);
            return logical.follows_state(prev);
        }
        self.follows_state(prev)
    }

    fn follows_state(&self, prev: &Self) -> bool {
        if self.binding != prev.binding {
            return self.binding.transition(prev)
                && *self
                    == Self {
                        seq: prev.seq + 1,
                        binding: self.binding.clone(),
                        ..prev.clone()
                    };
        }
        if self.original != prev.original {
            if prev.cleanup == 2
                || !self.original.starts_with(&prev.original)
                || ((prev.terminal() || prev.phase == PLANNING)
                    && !self.original[prev.original.len()..]
                        .iter()
                        .all(|&b| prev.map_page(b)))
            {
                return false;
            }
            return *self
                == Self {
                    seq: prev.seq + 1,
                    original: self.original.clone(),
                    ..prev.clone()
                };
        }
        let expected = match (prev.phase, self.phase) {
            (PLANNING, PLANNING) => {
                let mut h = match (&prev.recipe, &self.recipe) {
                    (Some(before), Some(after)) if before.pending() && !after.planning_only() => {
                        let Ok(resolved) = prev.resolved(after.counts()) else {
                            return false;
                        };
                        resolved.next(PLANNING, prev.progress + 1)
                    }
                    _ if prev.progress < prev.stages() => prev.next(PLANNING, prev.progress + 1),
                    _ => return false,
                };
                h.root_start = prev.progress % 2;
                h.root_len = 1;
                h.root = self.root;
                h
            }
            (PLANNING, CANCELLED) if prev.recipe.is_some() => prev.cancel(),
            (PLANNING, PREPARED) if !prev.planning_only() && prev.progress == prev.stages() => {
                let mut h = prev.next(PREPARED, 0);
                h.root_start = 0;
                h.manifests = self.manifests;
                h.root = self.root;
                h.root_len = self.root_len;
                h
            }
            (PREPARED, APPLYING | ROLLBACK)
            | (APPLYING | VERIFIED, ROLLBACK)
            | (VERIFIED, COMMITTED) => prev.next(self.phase, 0),
            (APPLYING, VERIFIED) | (ROLLBACK, ROLLED_BACK) if prev.progress == prev.batches() => {
                prev.next(self.phase, 0)
            }
            (COMMITTED, COMMITTED) | (ROLLED_BACK, ROLLED_BACK) | (CANCELLED, CANCELLED)
                if prev.cleanup == 1 =>
            {
                prev.next(self.phase, 0)
            }
            (APPLYING, APPLYING) | (ROLLBACK, ROLLBACK) => prev.next(self.phase, prev.progress + 1),
            _ => return false,
        };
        expected == *self
    }

    fn positions(&self) -> [usize; 2] {
        self.slots.map(|x| x + self.seq % 2)
    }

    fn publish(&self, disk: &mut [Block], io: &mut Io) -> Result<()> {
        let mut unlimited = usize::MAX;
        self.publish_until(disk, &mut unlimited, io).map(|_| ())
    }

    fn publish_until(&self, disk: &mut [Block], left: &mut usize, io: &mut Io) -> Result<bool> {
        let b = self.encode();
        for x in self.positions() {
            if disk[x] != b {
                if *left == 0 {
                    return Ok(false);
                }
                *left -= 1;
                io.store(disk, x, &b)?;
            }
        }
        Ok(true)
    }
}

fn grid(blocks: usize) -> Result<[usize; 2]> {
    require(
        (16..=MAX_BLOCKS).contains(&blocks),
        "unsupported image size",
    )?;
    let addresses: Vec<_> = Grid::V5
        .positions(blocks as u64)
        .map(|p| p as usize)
        .collect();
    addresses
        .try_into()
        .map_err(|_| "expected two grid positions".into())
}

fn history(disk: &[Block]) -> Result<Vec<Header>> {
    let slots = grid(disk.len())?;
    decode_history(
        disk.len(),
        slots,
        slots.into_iter().map(|x| &disk[x..x + 2]),
    )
}

fn decode_history<'a>(
    blocks: usize,
    slots: [usize; 2],
    pairs: impl Iterator<Item = &'a [Block]>,
) -> Result<Vec<Header>> {
    let mut generations = BTreeMap::new();
    for pair in pairs {
        for (i, b) in pair.iter().enumerate() {
            if sha256(&b[..4064]) != b[4064..] {
                continue;
            }
            let h = Header::decode(b, blocks, slots, i)?;
            if let Some(other) = generations.insert(h.seq, h.clone()) {
                require(h == other, "conflicting slots")?;
            }
        }
    }
    require(generations.len() <= 3, "too many generations")?;
    let records: Vec<_> = generations.into_values().collect();
    require(!records.is_empty(), "no verified header")?;
    for pair in records.windows(2) {
        require(pair[1].follows(&pair[0]), "invalid transition")?;
    }
    Ok(records)
}

fn check_parameters(h: &Header) -> Result<()> {
    if h.recipe.is_some() {
        if !matches!(h.phase, PLANNING | CANCELLED) {
            require(
                h.params == h.parameters(h.manifests[0]),
                "planning parameter mismatch",
            )?;
        }
    } else {
        require(
            h.ipg == [512, 64] && h.params == sha256(&h.verify.profile()),
            "unknown test profile",
        )?;
    }
    Ok(())
}

fn scan(disk: &[Block]) -> Result<Header> {
    let h = history(disk)?.pop().unwrap();
    check_parameters(&h)?;
    require(
        sha256(&disk[h.control]) == h.control_hash,
        "control block mismatch",
    )?;
    Ok(h)
}

fn test_header() -> Header {
    Header {
        seq: 1,
        provenance: None,
        phase: PLANNING,
        cleanup: 0,
        progress: 0,
        op: [1; 16],
        binding: Binding::initial([1; 16], binding::Target::manual(0)),
        verify: Verify::default(),
        uuid: [2; 16],
        volume_blocks: 7936,
        blocks: 7936,
        slots: [1587, 6348],
        maps: [100, 102],
        rows: 129,
        root_start: 0,
        root_len: 0,
        ipg: [512, 64],
        map_hash: [3; 32],
        root: [0; 32],
        control: 2048,
        control_hash: [4; 32],
        params: sha256(PROFILE),
        recipe: None,
        spare: 200,
        capacity: 8,
        original: Vec::new(),
        manifests: [[0; 32]; 2],
    }
}

#[test]
fn terminal_transitions_and_cleanup_steps() {
    let done = Header {
        seq: 11,
        phase: APPLYING,
        progress: 8,
        root_len: 4,
        root: [6; 32],
        manifests: [[7; 32], [8; 32]],
        ..test_header()
    };
    let verified = done.next(VERIFIED, 0);
    let commit = verified.next(COMMITTED, 0);
    let last = commit.next(COMMITTED, 0);
    let rollback = verified.next(ROLLBACK, 0);
    let rolled = Header {
        phase: ROLLBACK,
        seq: 21,
        progress: 8,
        ..done.clone()
    };
    let first = rolled.next(ROLLED_BACK, 0);
    let final_step = first.next(ROLLED_BACK, 0);
    for (prev, h) in [
        (&done, &verified),
        (&verified, &commit),
        (&commit, &last),
        (&verified, &rollback),
        (&rolled, &first),
        (&first, &final_step),
    ] {
        assert!(h.follows(prev));
        assert_eq!(
            &Header::decode(&h.encode(), h.blocks, h.slots, h.seq % 2).unwrap(),
            h
        );
        let mut changed = h.clone();
        changed.manifests[1][0] ^= 1;
        assert!(!changed.follows(prev));
        for cleanup in 0..=3 {
            if cleanup == h.cleanup {
                continue;
            }
            let bad = Header {
                cleanup,
                ..h.clone()
            };
            assert!(!bad.follows(prev));
            if !bad.terminal() || !(1..=2).contains(&cleanup) {
                assert!(Header::decode(&bad.encode(), bad.blocks, bad.slots, bad.seq % 2).is_err());
            }
        }
    }
    assert!(!verified.follows(&Header {
        progress: 7,
        ..done
    }));
    assert!(!first.follows(&Header {
        progress: 7,
        ..rolled
    }));
    assert!(!commit.next(ROLLBACK, 0).follows(&commit));
    assert!(!commit.next(ROLLED_BACK, 0).follows(&commit));
    assert!(!first.next(COMMITTED, 0).follows(&first));
}

#[test]
fn fragmented_two_page_map() {
    let mut h = test_header();
    let mut raw = vec![0; 2 * BS];
    for i in 0..129 {
        let row = &mut raw[i * 32..i * 32 + 32];
        put32(row, 0, (i / 64) as u32);
        put(row, 8, i % 64);
        put(row, 16, 500 + 2 * i);
        put(row, 24, 1);
    }
    h.map_hash = sha256(&raw);
    let map = Map::decode(&h, |i| raw.as_chunks::<BS>().0[i]).unwrap();
    assert_eq!(map.streams[0].at(63), 626);
    assert_eq!(map.streams[1].at(0), 628);
    assert_eq!(map.streams[2].iter().collect::<Vec<_>>(), [756]);
    for (off, n) in [
        (0, 3),
        (4, 1),
        (8, 1),
        (16, 100),
        (16, 1588),
        (16, 2048),
        (16, 502),
        (16, 207),
        (24, usize::MAX),
        (BS + 16, 7936),
        (BS + 32, 1),
    ] {
        let mut bad = raw.clone();
        put(&mut bad, off, n);
        h.map_hash = sha256(&bad);
        assert!(
            Map::decode(&h, |i| bad.as_chunks::<BS>().0[i]).is_err(),
            "{off} {n}"
        );
    }
    let mut left = raw.clone();
    let mut right = raw.clone();
    left[7] ^= 1;
    right[BS + 7] ^= 1;
    let mut disk = vec![[0; BS]; 4];
    disk[..2].as_flattened_mut().copy_from_slice(&left);
    disk[2..].as_flattened_mut().copy_from_slice(&right);
    assert!(
        Io::default()
            .choose(&disk, &h, "map", 0, [0..2, 2..4], sha256(&raw))
            .is_err()
    );
}

#[test]
fn hash_alone_is_insufficient() {
    let mut slot = [0; BS];
    slot[..8].copy_from_slice(b"E4GRJNL5");
    // A valid hash alone cannot authorize an unknown or truncated format.
    let hash = sha256(&slot[..4064]);
    slot[4064..].copy_from_slice(&hash);
    assert!(Header::decode(&slot, 7936, [1587, 6348], 0).is_err());
}
