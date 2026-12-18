// SPDX-License-Identifier: GPL-2.0-only
//! Fail the primary superblock packet after the first packet is durable.
use super::*;
use crate::journal::v6::body::fail;
use reader::execute::{Action, Event};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

fn progress(h: &Header) -> (Phase, u64, u64, u64) {
    (h.phase, h.applied, h.restored, h.frontier)
}

// A new error after admission must abort this command. Only a fresh
// admission can authenticate the peer and allocate a spare.
fn interrupt(image: &mut Image, start: &Header, failed: u64, rollback: bool) -> Result<Header> {
    let armed = Arc::new(AtomicBool::new(false));
    let fault = armed.clone();
    image.reads.inject = Some(Arc::new(move |x, n| {
        if fault.load(Ordering::SeqCst) && (x..x + n as u64).contains(&failed) {
            return Err(std::io::Error::from_raw_os_error(5));
        }
        Ok(())
    }));
    let (action, checkpoint) = if rollback {
        (Action::Rollback, (Phase::Rollback, 2, 1, 2))
    } else {
        (Action::StopVerified, (Phase::Applying, 1, 0, 0))
    };
    let before = image.exact_page(0)?;
    let mut published = None;
    let err = image
        .execute(start, action, |h, e| {
            assert!(
                published.is_none(),
                "executor continued after first packet: {e:?}"
            );
            if e == Event::Published && progress(h) == checkpoint {
                image.confirm(h)?;
                published = Some(h.clone());
                armed.store(true, Ordering::SeqCst);
            }
            Ok(())
        })
        .unwrap_err();
    assert_eq!(err, format!("journal EIO at {failed}, reopen for recovery"));
    let h = published.unwrap();
    image.confirm(&h)?;
    assert!(h.replacements.is_empty());
    assert!(image.exact_page(0)? == before);
    Ok(h)
}

fn refused(image: &Image, h: &Header, why: &str) -> Result<()> {
    let digest = || tool(&image.file, "sha256sum", &[]);
    let before = digest();
    let err = image
        .execute(h, Action::Resume, |_, e| panic!("unexpected {e:?}"))
        .unwrap_err();
    assert_eq!(err, why);
    image.confirm(h)?;
    assert_eq!(digest(), before);
    Ok(())
}

pub(super) fn recover(
    mut image: Image,
    fixed: &Fixed,
    ready: &Header,
    map: &File,
    copy: usize,
    rollback: bool,
) -> Result<(Image, Header)> {
    assert_eq!(ready.packets, 2);
    let packet = reader::Prepared::open(&image.file, Audit::Ext4)?.packet(1)?;
    assert_eq!(packet.targets, [0]);
    assert_eq!(packet.undo_targets, [0]);
    assert!(packet.redo[0] != packet.undo[0]);
    let (stream, logical, expected, name) = if rollback {
        (4, ready.undo - 1, packet.undo[0], "UNDO")
    } else {
        (3, ready.writes - 1, packet.redo[0], "REDO")
    };
    let store = Store {
        image: &image,
        fixed,
    };
    let blocks = [
        store.span(ready, stream, logical)?.0,
        store.span(ready, stream + 4, logical)?.0,
    ];
    let failed = blocks[copy];
    let peer = blocks[1 - copy];
    let spare = ready.fixed[4][0];
    assert_ne!(failed, peer);
    assert!(image.exact_page(peer)? == expected && image.exact_page(failed)? == expected);
    let start = if rollback {
        let h = image.execute(ready, Action::StopVerified, |_, _| Ok(()))?;
        assert_eq!(h.phase, Phase::Verified);
        inspect(&image.file, Some(map));
        h
    } else {
        ready.clone()
    };
    assert!(
        image.exact_page(0)?
            == if rollback {
                packet.redo[0]
            } else {
                packet.undo[0]
            }
    );
    let active = interrupt(&mut image, &start, failed, rollback)?;
    fail(&mut image, &blocks);
    refused(&image, &active, &format!("journal EIO at {}", blocks[1]))?;
    fail(&mut image, &[failed]);
    // A readable peer with bad bytes must never become a replacement.
    let mut wrong = expected;
    wrong[1024] ^= 1;
    image.file.write_all_at(&wrong, peer * BLOCK).unwrap();
    refused(&image, &active, "both copies have the same corrupt payload")?;
    image.file.write_all_at(&expected, peer * BLOCK).unwrap();
    image.file.sync_data().unwrap();

    // Interrupt the first relocation after sync, then after one slot.
    for stop in [Event::SpareSynced, Event::SpareFirstSlot] {
        let result = image.execute(&active, Action::Resume, |h, e| {
            assert_eq!(progress(h), progress(&active));
            require(e != stop, "cut")
        });
        assert_eq!(result.unwrap_err(), "cut");
        assert!(image.exact_page(spare)? == expected);
        if stop == Event::SpareSynced {
            image.confirm(&active)?;
        }
    }
    let (mut image, selected) = image.reopen()?;
    assert!(selected.missing.is_some());
    let one = selected.header;
    assert_eq!(one.replacements, [failed]);
    assert_eq!(progress(&one), progress(&active));
    // Lose the published spare as well. The next replacement must refer
    // directly to the original, with the same peer and packet position.
    fail(&mut image, &[failed, spare]);
    let mut relocated = false;
    let mut written = false;
    let stopped = image.execute(&one, Action::Resume, |h, e| {
        assert_eq!(progress(h), progress(&active));
        match e {
            Event::Relocated { .. } => {
                assert_eq!(
                    e,
                    Event::Relocated {
                        object: stream + 1,
                        copy,
                        logical,
                        peer,
                        original: failed,
                        failed: spare,
                        spare: spare + 1
                    }
                );
                image.confirm(h)?;
                assert!(image.exact_page(spare + 1)? == expected);
                assert!(!relocated);
                relocated = true;
            }
            Event::Written(block) => {
                assert!(relocated && !written);
                assert_eq!(block, 0);
                written = true;
            }
            Event::Synced => return Err("before progress".into()),
            _ => {}
        }
        Ok(())
    });
    assert_eq!(stopped.unwrap_err(), "before progress");
    assert!(written && image.exact_page(0)? == expected);
    // Simulate a torn sector in the still-open packet. Force a real replay.
    image.file.write_all_at(&[0xA5; 512], 1024).unwrap();
    image.file.sync_data().unwrap();
    let (mut image, selected) = image.reopen()?;
    let moved = selected.header;
    image.confirm(&moved)?;
    assert_eq!(moved.plan, ready.plan);
    assert_eq!(progress(&moved), progress(&active));
    assert_eq!(moved.replacements, [failed, failed]);
    assert!(image.exact_page(0)? != expected);
    fail(&mut image, &[failed, spare]);
    let end = if rollback {
        Phase::RolledBack
    } else {
        Phase::Verified
    };
    let mut writes = Vec::new();
    let mut mappings = Vec::new();
    let result = image.execute(&moved, Action::Resume, |h, e| {
        match e {
            Event::Mapping {
                original,
                spare,
                active,
            } => mappings.push((original, spare, active)),
            Event::Written(block) => writes.push(block),
            Event::Published if h.phase == end => return Err("replayed".into()),
            _ => {}
        }
        Ok(())
    });
    assert_eq!(result.unwrap_err(), "replayed");
    assert_eq!(writes, [0]);
    assert_eq!(
        mappings,
        [(failed, spare, false), (failed, spare + 1, true)]
    );
    let done = image.select()?.header;
    image.confirm(&done)?;
    assert_eq!(done.phase, end);
    assert_eq!(done.replacements, moved.replacements);
    assert!(image.exact_page(0)? == expected);
    println!(
        "packet_recovered target={} damaged_copy={copy} rollback={rollback} stream={name} logical={logical} old={failed} spare={}",
        ready.ipg[1],
        spare + 1
    );
    Ok((image, done))
}

// Restore access to the original only. Even an inactive spare contains
// journal data and must pass erase readback before releasing the volume.
pub(super) fn retired_spare(
    mut image: Image,
    held: &Header,
    spare: u64,
) -> Result<(Image, Header)> {
    assert_ne!(held.physical(held.replacements[0]), spare);
    assert!(image.exact_page(spare)? != [0; 4096]);
    fail(&mut image, &[spare]);
    let err = image
        .execute(held, Action::Resume, |_, _| Ok(()))
        .unwrap_err();
    assert!(
        err.starts_with(&format!("cleanup held at {spare}:")),
        "{err}"
    );
    let (opened, selected) = image.reopen()?;
    let fixed = selected.header;
    opened.confirm(&fixed)?;
    assert_eq!(fixed.phase, Phase::EraseFixed);
    assert_eq!(fixed.outcome, held.outcome);
    assert_eq!(fixed.replacements, held.replacements);
    assert!(opened.exact_page(held.replacements[0])? == [0; 4096]);
    Ok((opened, fixed))
}
