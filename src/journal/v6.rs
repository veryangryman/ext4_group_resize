// SPDX-License-Identifier: GPL-2.0-only
//! Journal experiment. Anonymous test images or explicitly claimed devices.
mod body;
mod boundary;
mod codec;
#[cfg(e4gr_v6)]
pub(super) mod device;
mod fixed;
mod mirror;
mod plan;
#[cfg(test)]
pub(crate) use plan::indexes;
mod slots;
mod state;
#[cfg(test)]
mod tests;

use crate::{Result, geometry::BLOCK};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Audit {
    Synthetic,
    Snapshot,
    Ext4,
}

type Page = [u8; BLOCK as usize];
type Hash = [u8; 32];
const ZERO: Hash = [0; 32];
const MAGIC: &[u8; 8] = b"E4GRJNL6";
const END: usize = 4064;
const CHUNK: u64 = 65536;

fn require(ok: bool, why: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(why.into()) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Phase {
    Init = 1,
    Planning,
    Prepared,
    Applying,
    Verified,
    Rollback,
    Committed,
    RolledBack,
    Cancelled,
    EraseBody,
    EraseFixed,
    Release,
}

impl Phase {
    fn outcome(self) -> u32 {
        match self {
            Self::Committed => 1,
            Self::RolledBack => 2,
            Self::Cancelled => 3,
            _ => 0,
        }
    }
    fn stage(self) -> u64 {
        match self {
            Self::EraseBody => 1,
            Self::EraseFixed => 2,
            Self::Release => 3,
            _ => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Stream {
    cap: u64,
    high: u64,
    sealed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Header {
    seq: u64,
    phase: Phase,
    outcome: u32,
    operation: [u8; 16],
    command: [u8; 16],
    uuid: [u8; 16],
    offset: u64,
    bytes: u64,
    blocks: u64,
    slots: [u64; 2],
    ipg: [u64; 2],
    batch: u64,
    fixed: [[u64; 2]; 5],
    binding: Hash,
    map: Hash,
    params: Hash,
    source: Hash,
    target: Hash,
    plan: Hash,
    previous: Hash,
    checkpoint: Hash,
    streams: [Stream; 5],
    writes: u64,
    undo: u64,
    moves: u64,
    packets: u64,
    applied: u64,
    restored: u64,
    frontier: u64,
    erased: u64,
    epoch: u64,
    built: u64,
    started: u64,
    published: u64,
    creator: [u64; 3],
    writer: [u64; 3],
    creator_hash: Hash,
    writer_hash: Hash,
    replacements: Vec<u64>,
    binding_seq: u64,
    binding_kind: u64,
    parent: Hash,
    verify: crate::inventory::manifest::Verify,
    seed: [u8; 16],
}
