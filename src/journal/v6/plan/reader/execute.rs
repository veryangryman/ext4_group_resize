// SPDX-License-Identifier: GPL-2.0-only
//! Offline ext4 executor.
mod cleanup;
pub(in crate::journal::v6) use cleanup::{direct_reader, read_aligned};
mod relocate;

use super::*;
use crate::journal::v6::boundary::{self, Receipt};
use std::{fs::File, os::fd::AsRawFd, process::Command};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::journal::v6) enum Action {
    RecoverPlanning,
    #[cfg(e4gr_v6)]
    Device {
        apply: bool,
    },
    Resume,
    StopVerified,
    Rollback,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::journal::v6) enum Event<'a> {
    Degraded,
    Transient(u64),
    SpareSynced,
    SpareFirstSlot,
    Relocated {
        object: usize,
        copy: usize,
        logical: u64,
        peer: u64,
        original: u64,
        failed: u64,
        spare: u64,
    },
    Mapping {
        original: u64,
        spare: u64,
        active: bool,
    },
    Published,
    Written(u64),
    Synced,
    Checked,
    Erasing(u64),
    Removed(usize),
    Receipt(&'a Receipt),
}

pub(super) enum Expected {
    Source,
    Target,
    Open,
}

// On the second crash both the frozen apply packet and the current
// rollback packet can contain arbitrary bytes, even within one sector.
pub(super) fn expected(h: &Header, i: u64) -> Expected {
    use Expected::*;
    match h.phase {
        Phase::Applying if i < h.applied => Target,
        Phase::Applying if i == h.applied => Open,
        Phase::Verified => Target,
        Phase::Rollback if i < h.restored || i >= h.frontier => Source,
        Phase::Rollback if i == h.restored || i == h.applied => Open,
        Phase::Rollback => Target,
        _ => Source,
    }
}

fn verify_fs(file: &File, h: &Header, fixed: Option<&Fixed>, target: bool) -> Result<()> {
    boundary::filesystem(file, h, fixed, target)?;
    check_fs(file)
}

pub(in crate::journal::v6) fn check_fs(file: &File) -> Result<()> {
    #[cfg(test)]
    let mut checker = Command::new("e2fsck");
    #[cfg(not(test))]
    let mut checker = Command::new("/usr/sbin/e2fsck");
    #[cfg(not(test))]
    checker.env_clear();
    let output = checker
        .env("LC_ALL", "C")
        .args(["-fn"])
        .arg(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            file.as_raw_fd()
        ))
        .output()
        .map_err(|e| e.to_string())?;
    require(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("Pass 5:"),
        &format!(
            "e2fsck -fn: {:?}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

struct Session<'a, F> {
    image: &'a Image,
    h: Header,
    event: F,
}

// Exercise admission and spare publication on a sparse journal fixture.
// Never enable execution of a synthetic plan against filesystem blocks.
#[cfg(test)]
pub(in crate::journal::v6::plan) fn admit_synthetic(
    source: &Image,
    event: impl FnMut(&Header, Event<'_>) -> Result<()>,
) -> Result<Header> {
    let (mut image, selected) = source.reopen()?;
    let h = selected.header;
    assert!(image.audit == Audit::Synthetic && h.phase == Phase::Prepared);
    image.reads.inject = source.reads.inject.clone();
    image.reads.start();
    let loaded = image.dependencies(&h)?;
    let mut session = Session {
        image: &image,
        h,
        event,
    };
    session.admit(loaded.as_ref())?;
    Ok(session.h)
}

impl<F: FnMut(&Header, Event<'_>) -> Result<()>> Session<'_, F> {
    fn fence(&self) -> Result<()> {
        self.image.confirm(&self.h)?;
        self.image.check_mirror(&self.h)
    }

    fn publish(&mut self, next: Header) -> Result<()> {
        self.fence()?;
        next.follows(&self.h)?;
        self.image.publish_slots(&next)?;
        self.h = next;
        (self.event)(&self.h, Event::Published)
    }

    fn transition(&mut self, phase: Phase) -> Result<()> {
        self.publish(self.h.successor(phase)?)
    }

    fn packet(&mut self, fixed: &Fixed, index: &Index) -> Result<()> {
        let rollback = self.h.phase == Phase::Rollback;
        let number = if rollback {
            self.h.restored
        } else {
            self.h.applied
        };
        let data = Data::read(
            &Store {
                image: self.image,
                fixed,
            },
            &self.h,
            index,
            number,
        )?;
        if data.damaged != [[0; 2]; 2] {
            (self.event)(&self.h, Event::Degraded)?;
        }
        let (targets, pages) = if rollback {
            (data.undo_targets, data.undo)
        } else {
            (data.targets, data.redo)
        };
        let mut next = self.h.successor(self.h.phase)?;
        if rollback {
            next.restored += 1;
        } else {
            next.applied += 1;
        }
        next.follows(&self.h)?;
        self.fence()?;
        let file = &self.image.file;
        let mut i = 0;
        while i < targets.len() {
            let first = targets[i];
            let mut end = i + 1;
            while end < targets.len() && targets[end] == first + (end - i) as u64 {
                end += 1;
            }
            file.write_all_at(pages[i..end].as_flattened(), first * BLOCK)
                .map_err(|e| e.to_string())?;
            (self.event)(&self.h, Event::Written(first))?;
            i = end;
        }
        if !targets.is_empty() {
            file.sync_data().map_err(|e| e.to_string())?;
            (self.event)(&self.h, Event::Synced)?;
            compare(file, &targets, &pages, "packet readback mismatch")?;
        }
        (self.event)(&self.h, Event::Checked)?;
        self.publish(next)
    }

    fn active(&mut self, fixed: &Fixed, index: Index, action: Action) -> Result<()> {
        use Phase::*;
        if self.h.phase == Prepared {
            if action == Action::Rollback {
                verify_fs(&self.image.file, &self.h, Some(fixed), false)?;
                return self.transition(Cancelled);
            }
            self.transition(Applying)?;
        }
        if action == Action::Rollback && matches!(self.h.phase, Applying | Verified) {
            let mut next = self.h.successor(Rollback)?;
            next.frontier = (self.h.applied + 1).min(self.h.packets);
            self.publish(next)?;
        }
        if self.h.phase == Rollback {
            while self.h.restored < self.h.frontier {
                self.packet(fixed, &index)?;
            }
            verify_fs(&self.image.file, &self.h, Some(fixed), false)?;
            return self.transition(RolledBack);
        }
        while self.h.applied < self.h.packets {
            self.packet(fixed, &index)?;
        }
        verify_fs(&self.image.file, &self.h, Some(fixed), true)?;
        if self.h.phase == Applying {
            self.transition(Verified)?;
        }
        if action != Action::StopVerified {
            self.transition(Committed)?;
        }
        Ok(())
    }
}

impl Image {
    // Open anew for every command. The caller must bind the command to
    // the exact observed operation, device binding and generation.
    pub(in crate::journal::v6) fn execute(
        &self,
        expected: &Header,
        action: Action,
        event: impl FnMut(&Header, Event<'_>) -> Result<()>,
    ) -> Result<Header> {
        use Phase::*;
        require(
            self.audit == Audit::Ext4 && self.external.is_none(),
            "expected offline ext4 volume",
        )?;
        let (mut image, selected) = self.reopen()?;
        let h = selected.header;
        require(h == *expected, "stale execution request")?;
        require(
            action != Action::Rollback || h.outcome != Committed.outcome(),
            "already committed",
        )?;
        require(
            match action {
                Action::RecoverPlanning => h.phase == Planning,
                Action::Rollback => true,
                _ => !matches!(h.phase, Init | Planning),
            },
            "unfinished preparation",
        )?;
        image.mirror = self.mirror.clone();
        if selected.missing.is_none() {
            image.check_mirror(&h)?;
        }
        image.reads.inject = self.reads.inject.clone();
        image.reads.start();
        let loaded = image.dependencies(&h)?;
        let mut session = Session {
            image: &image,
            h,
            event,
        };
        let fixed = loaded.as_ref().map(|l| &l.fixed);
        let index = session.admit(loaded.as_ref())?;
        if action == Action::RecoverPlanning {
            return Ok(session.h);
        }
        // Read the pause policy only from the authenticated PARAMS, after
        // the EIO probe and any mandatory repair of a single control slot.
        #[cfg(e4gr_v6)]
        let action = match action {
            Action::Device { apply }
                if matches!(session.h.phase, Prepared | Applying | Verified) =>
            {
                let pauses = fixed.ok_or("missing pause policy")?.params.pauses;
                if !apply && session.h.phase == Prepared && pauses & 1 != 0 {
                    return Ok(session.h);
                }
                if pauses & 2 != 0 {
                    Action::StopVerified
                } else {
                    Action::Resume
                }
            }
            other => other,
        };
        match session.h.phase {
            Prepared | Applying | Rollback | Verified => {
                session.active(
                    fixed.ok_or("missing active map")?,
                    index.ok_or("missing active index")?,
                    action,
                )?;
                if session.h.phase == Verified {
                    return Ok(session.h);
                }
            }
            Init | Planning => {
                session.transition(Cancelled)?;
            }
            _ => {}
        }
        session.cleanup(fixed)?;
        Ok(session.h)
    }
}
