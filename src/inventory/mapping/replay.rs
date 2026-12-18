// SPDX-License-Identifier: GPL-2.0-only
//! Test-only v6 feed. A previous assignment replaces the search, never
//! validation, reference editing, or construction of any target page.
use super::*;
use crate::{
    ffi::Sha256,
    sample::feed::{Assignment, Replay},
};

impl Planner<'_> {
    // Local to the two passes. Include retained inodes as well as moves:
    // equal totals and an identical sparse map need not imply equal inputs.
    pub(super) fn assignment(
        &self,
        layout: Layout<'_>,
        rows: impl Iterator<Item = Result<(u32, u32)>>,
        key: &str,
        hybrid_score: Option<u128>,
        score: u128,
    ) -> Result<Assignment> {
        let mut hash = Sha256::new()?;
        hash.update(b"E4GR/lab/assignment\0")?;
        hash.update(key.as_bytes())?;
        hash.update(&[0, self.h.stable as u8, hybrid_score.is_some() as u8])?;
        hash.update(&self.h.uuid)?;
        hash.update(&self.h.blocks.to_le_bytes())?;
        for n in [
            self.h.bpg,
            self.h.groups,
            self.h.ipg,
            layout.p,
            self.h.orphan,
            self.h.lpf,
        ] {
            hash.update(&n.to_le_bytes())?;
        }
        hash.update(&hybrid_score.unwrap_or_default().to_le_bytes())?;
        hash.update(&score.to_le_bytes())?;
        for (&old, &new) in self.original.iter().zip(layout.tables) {
            hash.update(&old.to_le_bytes())?;
            hash.update(&new.to_le_bytes())?;
        }
        for row in rows {
            let (old, new) = row?;
            hash.update(&old.to_le_bytes())?;
            hash.update(&new.to_le_bytes())?;
        }
        Ok(Assignment {
            hybrid_score,
            digest: hash.finish()?,
        })
    }

    pub(super) fn replay(
        &self,
        c: &Candidate,
        layout: Layout<'_>,
        key: &str,
        replay: Replay,
    ) -> Result<[Option<Evaluation>; 2]> {
        let baseline = replay.assignment.hybrid_score;
        if self.full != baseline.is_some() {
            return Err("replay policy mismatch".into());
        }
        let mut dest = self.numbers.clone();
        let mut pending = replay.pairs.iter().copied().peekable();
        for slot in &mut dest {
            let Some(&(old, new)) = pending.peek() else {
                break;
            };
            if old < *slot || old == new {
                return Err("invalid replay source".into());
            }
            if old == *slot {
                *slot = new;
                pending.next();
            }
        }
        if pending.next().is_some() {
            return Err("unmatched replay source".into());
        }
        let mut plans = [None, None];
        plans[usize::from(self.full)] = Some(self.evaluate(c, layout, &dest, key, baseline)?);
        Ok(plans)
    }
}
