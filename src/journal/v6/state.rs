// SPDX-License-Identifier: GPL-2.0-only
use super::Phase::*;
use super::*;
use crate::{
    geometry::check_ipg,
    image::{GRID_STEP, Grid},
};

// At most two windows are needed. Every complete window has a pair.
// Never iterate over a volume length supplied by an untrusted page.
fn nearby(volume: u64, first: u64) -> impl Iterator<Item = u64> {
    let left = volume - first;
    let end = volume - ((left - 1) / GRID_STEP) * GRID_STEP;
    let start = end.saturating_sub(GRID_STEP);
    let span = (end + GRID_STEP).min(volume) - start;
    Grid::Fifths.positions(span).map(move |x| start + x)
}

pub(super) fn grid_hits(volume: u64, first: u64, limit: u64) -> bool {
    nearby(volume, first).any(|x| x < limit && first < x + 2)
}

impl Header {
    // Always look up the original address. A failed spare is retired by
    // appending the same original again, never by chaining spare addresses.
    pub(super) fn physical(&self, original: u64) -> u64 {
        self.replacements
            .iter()
            .rposition(|&x| x == original)
            .map_or(original, |i| self.fixed[4][0] + i as u64)
    }

    fn layout(&self) -> Result<()> {
        let volume = self.bytes / BLOCK;
        let [a, b] = self.slots;
        require(
            self.offset.checked_add(self.bytes).is_some()
                && self.offset.is_multiple_of(BLOCK)
                && self.blocks > 0
                && self.blocks <= volume
                && a < b
                && a + 1 < b
                && b < volume
                && nearby(volume, a).any(|x| x == a)
                && nearby(volume, b).any(|x| x == b),
            "invalid control geometry",
        )?;
        for ipg in self.ipg {
            check_ipg(ipg.try_into().map_err(|_| "ipg overflow")?)?;
        }
        require((1..=16384).contains(&self.batch), "batch limit")?;
        let mut ranges = vec![(a, a + 2), (b, b + 2)];
        let mut n = 4;
        for [start, len] in self.fixed {
            require(
                start > 0
                    && start < volume
                    && len > 0
                    && len <= volume - start
                    && !grid_hits(volume, start, start + len),
                "fixed range",
            )?;
            ranges.push((start, start + len));
            n += len;
        }
        ranges.sort_unstable();
        require(
            ranges.windows(2).all(|w| w[0].1 <= w[1].0)
                && self.fixed[0][1] == self.fixed[1][1]
                && self.fixed[2][1] == self.fixed[3][1],
            "fixed collision or size",
        )?;
        let [spare, count] = self.fixed[4];
        require(
            count <= 256 && self.replacements.len() as u64 <= count,
            "spare capacity",
        )?;
        for &x in &self.replacements {
            require(
                x > 0
                    && x < volume
                    && !(spare..spare + count).contains(&x)
                    && !grid_hits(volume, x, x + 1),
                "replacement address",
            )?;
        }
        for (i, s) in self.streams.iter().enumerate() {
            require(
                s.sealed <= s.high && s.high <= s.cap && s.cap <= volume,
                "stream bounds",
            )?;
            let q = if i < 3 { 4096 } else { CHUNK };
            require(
                s.high == s.cap || s.high.is_multiple_of(q),
                "unaligned grant",
            )?;
            n += if i == 0 { s.cap } else { 2 * s.cap };
        }
        require(
            n <= volume && self.streams[0].cap >= 2,
            "reserve exceeds volume",
        )
    }

    pub(super) fn authorized(&self) -> u64 {
        self.streams[0].high + 2 * self.streams[1..].iter().map(|s| s.high).sum::<u64>()
    }

    fn plan_shape(&self) -> Result<()> {
        let [x, pairs, rows, redo, undo] = self.streams;
        require(
            x.sealed == 0
                && self.writes == redo.sealed
                && self.undo == undo.sealed
                && self.undo <= self.writes
                && self.writes <= self.blocks
                && self.moves <= u32::MAX as u64
                && self.moves.div_ceil(504) == pairs.sealed,
            "stream counts",
        )?;
        let b = self.batch;
        let w = self.writes;
        // While building, the last single-target packet may not exist yet.
        let final_packet = w > 0 && self.packets == 1 + (w - 1).div_ceil(b);
        require(
            final_packet || (self.plan == ZERO && self.packets == w.div_ceil(b)),
            "packet count",
        )?;
        let last = u64::from(final_packet);
        let prefix = w - last;
        let pages = (prefix / b) * b.div_ceil(42) + (prefix % b).div_ceil(42) + last;
        require(
            rows.sealed == pages && self.built == pairs.sealed.div_ceil(4096) + self.packets,
            "index or build count",
        )?;
        require(
            (self.plan == ZERO) == (self.target == ZERO),
            "incomplete plan roots",
        )?;
        if self.epoch == 0 {
            require(
                self.checkpoint == ZERO
                    && self.authorized() == 0
                    && self.built == 0
                    && self.replacements.is_empty(),
                "unexpected work before planning",
            )?;
        } else {
            require(
                x.high == x.cap && (self.built == 0 || self.checkpoint != ZERO),
                "missing planning checkpoint",
            )?;
        }
        let cancelled = self.outcome == Cancelled.outcome();
        require(
            match self.phase {
                Init => self.epoch == 0 && self.plan == ZERO,
                Planning => self.epoch > 0 && self.plan == ZERO,
                _ if cancelled => true,
                _ => self.plan != ZERO,
            },
            "plan not valid for phase",
        )
    }

    pub(super) fn validate(&self) -> Result<()> {
        self.layout()?;
        crate::inventory::manifest::Verify::new(self.verify.mode, self.verify.argument)?;
        require(
            match self.binding_kind {
                0 => self.binding_seq == 1 && self.parent == ZERO && self.command == self.operation,
                1 | 2 => {
                    (2..=self.seq).contains(&self.binding_seq)
                        && self.parent != ZERO
                        && self.command != self.operation
                        && (self.binding_seq != self.seq || self.parent == self.previous)
                }
                _ => false,
            },
            "binding history",
        )?;
        require(
            self.seq > 0
                && (self.seq == 1) == (self.previous == ZERO)
                && (self.seq == 1) == (self.phase == Init),
            "sequence",
        )?;
        require(
            self.operation != [0; 16]
                && self.command != [0; 16]
                && self.uuid != [0; 16]
                && ![
                    self.binding,
                    self.map,
                    self.params,
                    self.source,
                    self.creator_hash,
                    self.writer_hash,
                ]
                .contains(&ZERO),
            "missing identity or digest",
        )?;
        require(
            self.started != 0
                && self.published != 0
                && (self.seq != 1
                    || (self.started == self.published
                        && self.creator == self.writer
                        && self.creator_hash == self.writer_hash)),
            "creation metadata",
        )?;
        if self.phase.stage() == 0 {
            require(
                self.outcome == self.phase.outcome() && self.erased == 0,
                "early outcome or erase",
            )?;
        } else {
            let limit = self.authorized();
            require(
                (1..=3).contains(&self.outcome)
                    && self.erased <= limit
                    && (self.erased == limit
                        || (self.phase == EraseBody && self.erased.is_multiple_of(CHUNK)))
                    && (self.phase != EraseBody || limit > 0),
                "invalid cleanup",
            )?;
        }
        self.plan_shape()?;
        let a = self.applied;
        let f = self.frontier;
        let r = self.restored;
        let g = self.packets;
        require(a <= g, "apply past end")?;
        if self.phase == Rollback || self.outcome == RolledBack.outcome() {
            require(
                f == (a + 1).min(g) && r <= f && (self.phase == Rollback || r == f),
                "rollback window",
            )
        } else {
            let progress = match self.phase {
                Applying => true,
                Verified => a == g,
                _ if self.outcome == Committed.outcome() => a == g,
                _ => a == 0,
            };
            require(progress && r == 0 && f == 0, "unexpected progress")
        }
    }

    pub(super) fn successor(&self, phase: Phase) -> Result<Self> {
        let next = self.transition_template(phase)?;
        #[cfg(all(e4gr_v6, not(test)))]
        let next = device::stamp(next)?;
        Ok(next)
    }

    fn transition_template(&self, phase: Phase) -> Result<Self> {
        let mut next = self.clone();
        next.previous = codec::digest(&self.encode()?)?;
        next.seq = self.seq.checked_add(1).ok_or("sequence exhausted")?;
        next.phase = phase;
        if phase.stage() == 0 {
            next.outcome = phase.outcome();
        }
        Ok(next)
    }

    // Accept only fields owned by a single transition. Anything omitted
    // here, including future fields, stays byte-for-byte immutable.
    pub(super) fn follows(&self, old: &Self) -> Result<()> {
        self.validate()?;
        let mut expected = old.transition_template(self.phase)?;
        expected.published = self.published;
        expected.writer = self.writer;
        expected.writer_hash = self.writer_hash;
        let same = self.phase == old.phase;
        if same && self.command != old.command && !matches!(self.phase, Init | Release) {
            expected.binding_seq = self.seq;
            expected.binding_kind = self.binding_kind;
            expected.parent = expected.previous;
            expected.command = self.command;
            expected.binding = self.binding;
            if self.binding_kind == 2 {
                expected.offset = self.offset;
            }
        } else if same
            && self.replacements.len() == old.replacements.len() + 1
            && matches!(
                self.phase,
                Planning | Prepared | Applying | Verified | Rollback | EraseBody
            )
        {
            expected
                .replacements
                .push(*self.replacements.last().unwrap());
        } else {
            match (old.phase, self.phase) {
                (Init, Planning) => {
                    expected.epoch = 1;
                    expected.streams[0].high = old.streams[0].cap;
                }
                (Planning, Planning) => self.advance_build(old, &mut expected)?,
                (Planning, Prepared) => {
                    expected.target = self.target;
                    expected.plan = self.plan;
                }
                (Init | Planning | Prepared, Cancelled)
                | (Prepared, Applying)
                | (Applying, Verified)
                | (Verified, Committed)
                | (Rollback, RolledBack)
                | (Committed | RolledBack | Cancelled, EraseBody)
                | (EraseBody, EraseFixed)
                | (EraseFixed, Release) => {}
                (Cancelled, EraseFixed) if old.authorized() == 0 => {}
                (Applying, Applying) => expected.applied += 1,
                (Applying | Verified, Rollback) => {
                    expected.frontier = (old.applied + 1).min(old.packets)
                }
                (Rollback, Rollback) => expected.restored += 1,
                (EraseBody, EraseBody) if old.erased < old.authorized() => {
                    expected.erased = (old.erased + CHUNK).min(old.authorized());
                }
                _ => return Err("illegal phase transition".into()),
            }
        }
        require(*self == expected, "unexpected control field change")
    }

    fn advance_build(&self, old: &Self, next: &mut Self) -> Result<()> {
        if self.epoch != old.epoch {
            next.epoch = old.epoch.checked_add(1).ok_or("epoch exhausted")?;
            next.built = 0;
            next.writes = 0;
            next.undo = 0;
            next.moves = 0;
            next.packets = 0;
            for s in &mut next.streams {
                s.sealed = 0;
            }
            next.checkpoint = ZERO;
            return Ok(());
        } else if self.checkpoint == old.checkpoint {
            let mut grew = false;
            for (before, after) in next.streams.iter_mut().zip(self.streams) {
                require(before.high <= after.high, "grant regression")?;
                grew |= before.high < after.high;
                before.high = after.high;
            }
            return require(grew, "empty grant");
        } else if self.built != old.built {
            next.built += 1;
            if self.moves != old.moves {
                require(
                    old.writes == 0
                        && old.moves.is_multiple_of(4096 * 504)
                        && self.moves > old.moves
                        && self.moves - old.moves <= 4096 * 504,
                    "invalid pairs increment",
                )?;
                next.moves = self.moves;
                next.streams[1].sealed = self.moves.div_ceil(504);
            } else {
                require(
                    old.packets == old.writes.div_ceil(old.batch)
                        && self.writes > old.writes
                        && self.writes - old.writes <= old.batch
                        && (old.writes.is_multiple_of(old.batch) || self.writes - old.writes == 1)
                        && self.undo >= old.undo
                        && self.undo - old.undo <= self.writes - old.writes,
                    "invalid payload increment",
                )?;
                next.packets += 1;
                next.writes = self.writes;
                next.undo = self.undo;
                next.streams[2].sealed += (self.writes - old.writes).div_ceil(42);
                next.streams[3].sealed = self.writes;
                next.streams[4].sealed = self.undo;
            }
        }
        require(
            self.checkpoint != ZERO && self.checkpoint != old.checkpoint,
            "stale checkpoint",
        )?;
        next.checkpoint = self.checkpoint;
        Ok(())
    }
}
