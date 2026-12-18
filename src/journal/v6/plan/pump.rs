// SPDX-License-Identifier: GPL-2.0-only
//! Shared bounded handoff. A producer must finish validating its indexes,
//! assignments and ordered output before the consumer can publish PREPARED.
use super::*;
use crate::{
    ffi::Sha256,
    sample::{Projection, feed as sink},
};
use std::sync::{Arc, mpsc::sync_channel};

pub(in crate::journal::v6) struct Outline {
    pub rows: Vec<sink::Row>,
    pub pairs: Vec<(u32, u32)>,
    pub assignment: sink::Assignment,
}

impl Outline {
    // Bind even the as yet unsealed suffix. This digest is only used in X.
    pub(super) fn digest(&self) -> Result<Hash> {
        let mut hash = Sha256::new()?;
        hash.update(b"E4GR/v6/projection\0")?;
        hash.update(&(self.pairs.len() as u64).to_le_bytes())?;
        for &(a, b) in &self.pairs {
            hash.update(&a.to_le_bytes())?;
            hash.update(&b.to_le_bytes())?;
        }
        hash.update(&(self.rows.len() as u64).to_le_bytes())?;
        for &(block, undo, digest) in &self.rows {
            hash.update(&block.to_le_bytes())?;
            hash.update(&[u8::from(undo)])?;
            hash.update(&digest)?;
        }
        hash.finish()
    }

    pub(super) fn deliver(
        self,
        image: &Image,
        h: &Header,
        reuse: bool,
        bookmark: Option<[u8; 56]>,
        project: impl FnOnce() -> Result<Projection> + Send,
        event: impl FnMut(Step, &Header) -> Result<()>,
    ) -> Result<Header> {
        let digest = self.digest()?;
        let target = match bookmark {
            Some(bookmark) => Target::Indexed {
                projection: digest,
                bookmark,
            },
            None => Target::Projection(digest),
        };
        let pairs = Arc::new(self.pairs);
        let replay = reuse.then(|| sink::Replay {
            pairs: Arc::clone(&pairs),
            assignment: self.assignment,
        });
        std::thread::scope(|scope| {
            // Drop the receiver on any writer error, including simulated
            // cuts. This wakes a blocked producer before scope joins it.
            let (tx, rx) = sync_channel::<Result<Option<Change>>>(8);
            let pairs = pairs.as_slice();
            scope.spawn(move || {
                let output = tx.clone();
                let send = Box::new(move |block, protected, page: &Page| {
                    output
                        .send(Ok(Some(Change {
                            block,
                            protected,
                            page: Box::new(*page),
                        })))
                        .map_err(|_| "journal writer stopped".to_owned())
                });
                let done =
                    sink::run(Some(send), replay, project).and_then(|(_, actual, assignment)| {
                        require(actual == pairs, "planner moves changed")?;
                        require(assignment == self.assignment, "planner assignment changed")
                    });
                let _ = tx.send(done.map(|()| None));
            });
            let mut expected = self.rows.into_iter();
            let changes = std::iter::from_fn(move || match rx.recv() {
                Ok(Ok(Some(change))) => Some((|| {
                    let row = (
                        change.block,
                        change.protected,
                        crate::ffi::try_sha256(&change.page[..])?,
                    );
                    require(expected.next() == Some(row), "planner page changed")?;
                    Ok(change)
                })()),
                Ok(Ok(None)) => expected
                    .next()
                    .map(|_| Err("truncated planner output".into())),
                Ok(Err(e)) => Some(Err(e)),
                Err(_) => Some(Err("missing planner completion".into())),
            });
            build(
                image,
                h,
                target,
                pairs.iter().copied().map(Ok),
                changes,
                event,
            )
        })
    }
}
