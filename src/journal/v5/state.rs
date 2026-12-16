// SPDX-License-Identifier: GPL-2.0-only
//! Rules shared by the streaming preflight and byte-for-byte replay checks.
use super::*;

// A progress update, a relocation or a rebind can outlive the preceding
// forward phase. Only a verified transition establishes its exact boundary.
pub(super) fn rollback_start(records: &[Header]) -> Option<usize> {
    records.windows(2).find_map(|pair| {
        if pair[1].phase != ROLLBACK {
            return None;
        }
        match pair[0].phase {
            PREPARED => Some(0),
            APPLYING => Some(pair[0].progress),
            VERIFIED => Some(pair[0].batches()),
            _ => None,
        }
    })
}

pub(super) struct Progress {
    pub confirmed: usize,
    pub current: usize,
    pub remaining: usize,
    pub bounds: (usize, usize),
}

impl Progress {
    pub fn new(h: &Header, start: Option<usize>) -> Self {
        Self {
            confirmed: 0,
            current: 0,
            remaining: 0,
            bounds: start.map_or((0, h.batches()), |k| (k, k)),
        }
    }

    // None means that this target was free. Its old contents are unspecified.
    pub fn observe(
        &mut self,
        h: &Header,
        batch: usize,
        new: bool,
        old: Option<bool>,
    ) -> Result<()> {
        require(batch < h.batches(), "invalid batch")?;
        let old = old.unwrap_or(true);
        if h.phase == VERIFIED || batch < h.progress {
            self.confirmed += 1;
            require(
                if h.phase == ROLLBACK { old } else { new },
                "confirmed prefix mismatch",
            )
        } else if h.phase == PREPARED || (h.phase == APPLYING && batch > h.progress) {
            self.remaining += 1;
            require(old, "untouched suffix mismatch")
        } else if h.phase == ROLLBACK && batch > h.progress {
            self.remaining += 1;
            self.bounds = rollback_bounds(self.bounds, batch, new, old);
            require(self.bounds.0 <= self.bounds.1, "impossible rollback suffix")
        } else {
            require(
                matches!(h.phase, APPLYING | ROLLBACK) && batch == h.progress,
                "invalid progress",
            )?;
            self.current += 1;
            Ok(())
        }
    }
}

fn rollback_bounds((lo, hi): (usize, usize), batch: usize, new: bool, old: bool) -> (usize, usize) {
    (
        if old { lo } else { lo.max(batch) },
        if new { hi } else { hi.min(batch) },
    )
}

#[test]
fn interrupted_batch_allows_independent_old_new_and_torn_pages() {
    // The very same bytes in a confirmed batch or an untouched suffix
    // must still obey the corresponding side of the transition.
    for phase in [APPLYING, ROLLBACK] {
        let h = Header {
            phase,
            progress: 1,
            ..test_header()
        };
        for mut pattern in 0..3_u32.pow(8) {
            let mut progress = Progress::new(&h, Some(1));
            for _ in 0..8 {
                let old = pattern.is_multiple_of(3);
                let new = pattern % 3 == 1;
                pattern /= 3;
                progress.observe(&h, 1, new, Some(old)).unwrap();
                let mut control = Progress::new(&h, Some(1));
                assert_eq!(
                    control.observe(&h, 0, new, Some(old)).is_ok(),
                    if phase == APPLYING { new } else { old }
                );
                assert_eq!(control.observe(&h, 2, new, Some(old)).is_ok(), old);
            }
            assert_eq!(progress.current, 8);
        }
    }
}

#[test]
fn suffix_matches_exhaustive_boundary_search() {
    for size in 0..=7 {
        for mask in 0..(1usize << (2 * size)) {
            let new = |j: usize| mask & (1usize << (2 * j)) != 0;
            let old = |j: usize| mask & (2usize << (2 * j)) != 0;
            let (lo, hi) = (0..size).fold((0, size), |bounds, j| {
                rollback_bounds(bounds, j, new(j), old(j))
            });
            for k in 0..=size {
                let allowed = (0..k).all(new) && ((k + 1)..size).all(old);
                assert_eq!(
                    (lo..=hi).contains(&k),
                    allowed,
                    "size={size} mask={mask} k={k}"
                );
            }
        }
    }
}
