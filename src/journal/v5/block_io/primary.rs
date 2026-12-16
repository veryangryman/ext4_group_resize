// SPDX-License-Identifier: GPL-2.0-only
//! Device selection when block zero may have torn during replay.
use super::*;
use crate::image::{crc, le};

// The sealed index puts block zero alone in the last batch of a
// density change. During rollback a torn forward batch can still be
// ahead of the undo cursor. Progress::observe checks the whole suffix
// against one possible forward boundary before replay can write.
fn may_be_torn(h: &Header, start: Option<usize>) -> bool {
    if h.ipg[0] == h.ipg[1] || !matches!(h.phase, APPLYING | ROLLBACK) {
        return false;
    }
    let n = h.batches();
    h.progress < n
        && (h.progress + 1 == n || (h.phase == ROLLBACK && start.is_none_or(|k| k == n - 1)))
}

impl FileBlocks {
    // Use the very page considered for selection to check O_DIRECT
    // readback capability before publishing anything.
    pub(super) fn confirm_primary(&self, first: &Block) -> Result<()> {
        let reader = self.cleanup_reader()?.ok_or("missing device reader")?;
        require(
            self.read_direct(&reader, 0)? == *first,
            "direct readback mismatch",
        )
    }

    pub(super) fn check_primary(
        &self,
        claim: &crate::device::Claim,
        found: Option<&discovery::Found>,
        access: &binding::Access,
        diagnostic: bool,
    ) -> Result<()> {
        let expected = claim.expected_uuid();
        if let Some(f) = found {
            access.check_device(&f.header, claim)?;
        }
        let mut first = [0; BS];
        let missing = self.page(0, &mut first, true)? == Page::Missing;
        if !missing && claim.writable() {
            self.confirm_primary(&first)?;
        }
        let sb = &first[1024..2048];
        if !missing && sb[104..120] == expected {
            return Ok(());
        }
        let f = found.ok_or(if missing {
            "unreadable block 0 and no verified header"
        } else {
            "filesystem UUID mismatch and no verified header"
        })?;
        // Never classify a recognisable foreign filesystem as a torn
        // page, even if this converter does not support its features.
        let conflict = sb[56..58] == 0xef53u16.to_le_bytes()
            && (le(sb, 100) & 0x400 == 0 || sb[0x175] != 1 || crc(!0, &sb[..1020]) == le(sb, 1020));
        let (state, refusal) = if missing {
            ("unreadable", Some("unreadable block 0"))
        } else if conflict {
            ("conflict", Some("conflicting filesystem UUID"))
        } else if !may_be_torn(&f.header, f.rollback_start) {
            ("mismatch", Some("UUID mismatch outside interrupted batch"))
        } else {
            ("mismatch", None)
        };
        reportln!(
            "warning=primary_superblock primary_uuid={state} identity_source=journal recovery={}",
            if refusal.is_some() {
                "blocked"
            } else {
                "preflight_required"
            }
        )?;
        match refusal {
            Some(reason) if !diagnostic => Err(reason.into()),
            _ => Ok(()),
        }
    }
}

#[test]
fn only_a_possible_interrupted_primary_batch_can_use_the_journal_uuid() {
    let mut h = test_header();
    let n = h.batches();
    for phase in [
        PLANNING,
        PREPARED,
        APPLYING,
        VERIFIED,
        ROLLBACK,
        COMMITTED,
        ROLLED_BACK,
        CANCELLED,
    ] {
        h.phase = phase;
        for progress in 0..=n {
            h.progress = progress;
            let active = matches!(phase, APPLYING | ROLLBACK) && progress == n - 1;
            for start in [None, Some(0), Some(n - 1), Some(n)] {
                let pending =
                    phase == ROLLBACK && progress < n && [None, Some(n - 1)].contains(&start);
                assert_eq!(may_be_torn(&h, start), active || pending);
                let unchanged = Header {
                    ipg: [64, 64],
                    ..h.clone()
                };
                assert!(!may_be_torn(&unchanged, start));
            }
        }
    }
}
