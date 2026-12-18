// SPDX-License-Identifier: GPL-2.0-only
//! Select one planner projection for streaming into the journal.
//! Snapshot export and file-based fixtures are available only under tests.
use std::{cell::RefCell, collections::BTreeMap};
#[cfg(test)]
use std::{
    fs::File,
    io::{BufWriter, Write, stdin},
};

#[derive(Default)]
pub(super) struct Blocks {
    pub streaming: Option<bool>,
    #[cfg(any(test, e4gr_v6))]
    pub feed: Option<bool>,
    blocks: BTreeMap<u64, Box<[u8; 4096]>>,
    pub assignments: BTreeMap<u32, u32>,
}

// The lab can count and fingerprint the selected projection, then rerun
// the same planner with a bounded consumer. Other strategies retain no pages.
#[cfg(any(test, e4gr_v6))]
pub(crate) mod feed {
    use super::*;
    use std::sync::Arc;
    pub type Row = (u64, bool, [u8; 32]);
    type Output = (Vec<Row>, Vec<(u32, u32)>, Assignment);
    pub type SendPage = Box<dyn FnMut(u64, bool, &[u8; 4096]) -> crate::Result<()>>;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Assignment {
        pub hybrid_score: Option<u128>,
        pub digest: [u8; 32],
    }
    pub struct Replay {
        pub pairs: Arc<Vec<(u32, u32)>>,
        pub assignment: Assignment,
    }

    struct Feed {
        rows: Vec<Row>,
        send: Option<SendPage>,
        replay: Option<Replay>,
        expected: Option<Assignment>,
        checked: Option<Assignment>,
    }
    thread_local! {
        static FEED: RefCell<Option<Feed>> = const { RefCell::new(None) };
    }

    pub fn selected(key: &str) -> Option<bool> {
        FEED.with_borrow(|s| s.as_ref().map(|_| capturing(key)))
    }

    pub fn take_replay() -> Option<Replay> {
        FEED.with_borrow_mut(|s| s.as_mut()?.replay.take())
    }

    pub fn checked(assignment: Assignment) -> crate::Result<()> {
        FEED.with_borrow_mut(|s| {
            let feed = s.as_mut().ok_or("missing planner feed")?;
            if feed.expected.is_some_and(|expected| expected != assignment) {
                return Err("planner assignment changed".into());
            }
            if feed.checked.replace(assignment).is_some() {
                return Err("duplicate planner assignment".into());
            }
            Ok(())
        })
    }

    pub fn run(
        send: Option<SendPage>,
        replay: Option<Replay>,
        project: impl FnOnce() -> crate::Result<Projection>,
    ) -> crate::Result<Output> {
        assert!(
            FEED.replace(Some(Feed {
                rows: Vec::new(),
                send,
                expected: replay.as_ref().map(|r| r.assignment),
                replay,
                checked: None,
            }))
            .is_none()
        );
        let result = project();
        let feed = FEED.take().unwrap();
        let projection = result?;
        assert!(projection.writes.is_empty());
        if feed.replay.is_some() {
            return Err("planner did not consume assignments".into());
        }
        Ok((
            feed.rows,
            projection.pairs,
            feed.checked.ok_or("missing planner assignment")?,
        ))
    }

    pub(super) fn record(block: u64, undo: bool, data: &[u8; 4096]) -> crate::Result<()> {
        FEED.with_borrow_mut(|s| {
            let feed = s.as_mut().unwrap();
            if let Some(send) = &mut feed.send {
                return send(block, undo, data);
            }
            feed.rows.push((block, undo, crate::ffi::try_sha256(data)?));
            Ok(())
        })
    }

    pub(super) fn check(addresses: impl Iterator<Item = (u64, bool)>) {
        FEED.with_borrow(|s| {
            let feed = s.as_ref().unwrap();
            if feed.send.is_none() {
                let mut rows: Vec<_> = feed.rows.iter().map(|&(n, u, _)| (n, u)).collect();
                rows.sort_unstable();
                assert!(rows.into_iter().eq(addresses));
            }
        })
    }
}

#[derive(Default)]
pub(super) struct Projection {
    pub writes: Vec<(usize, bool, Box<[u8; 4096]>)>,
    pub pairs: Vec<(u32, u32)>,
}

thread_local! {
    static CAPTURE: RefCell<Option<(String, Option<Projection>)>> = const { RefCell::new(None) };
}

pub(super) fn capturing(key: &str) -> bool {
    CAPTURE.with_borrow(|capture| capture.as_ref().is_some_and(|(wanted, _)| wanted == key))
}

pub(super) fn captured() -> bool {
    CAPTURE.with_borrow(|capture| matches!(capture, Some((_, Some(_)))))
}

// Parse the same projection options for estimates and active journals.
// Only the estimate opens in.img by name. During PLANNING the caller
// supplies the already verified descriptor to the analysis core.
pub(super) fn project_fixture(
    run: impl FnOnce(crate::Options) -> crate::Result<()>,
    ipg: u32,
    strategy: &str,
    policy: &str,
    scratch: Option<usize>,
    memory_mib: usize,
    excluded: &[std::ops::Range<usize>],
) -> crate::Result<Projection> {
    let args = [
        "--image",
        "in.img",
        "--write-map",
        &format!("--ipg={ipg}"),
        &format!("--inode-policy={policy}"),
    ];
    let mut args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    if let Some(blocks) = scratch {
        args.push("--journal-map".into());
        args.push(format!("--scratch-blocks={blocks}").into());
    }
    args.extend(
        excluded
            .iter()
            .map(|r| format!("--reserve-range={}..{}", r.start, r.end).into()),
    );
    if memory_mib != 0 {
        args.push("--index-dir=.".into());
        args.push(format!("--map-memory-mib={memory_mib}").into());
    }
    let opts = crate::parse(args.into_iter())?.unwrap();
    let key = format!("ipg={ipg} strategy={strategy} policy={policy}");
    CAPTURE.set(Some((key, None)));
    let result = run(opts);
    let (_, projection) = CAPTURE.take().unwrap();
    result?;
    projection.ok_or_else(|| "missing selected projection".into())
}

impl Blocks {
    pub(super) fn capture_rows(&self) -> bool {
        #[cfg(e4gr_v6)]
        if self.feed == Some(true) {
            return true;
        }
        cfg!(test)
    }

    pub(super) fn record(
        &mut self,
        block: u64,
        undo: bool,
        data: &[u8; 4096],
    ) -> crate::Result<()> {
        #[cfg(any(test, e4gr_v6))]
        if let Some(selected) = self.feed {
            return if selected {
                feed::record(block, undo, data)
            } else {
                Ok(())
            };
        }
        match self.streaming {
            Some(true) => crate::journal::merge::record(block, undo, data),
            Some(false) => Ok(()),
            None => {
                assert!(self.blocks.insert(block, Box::new(*data)).is_none());
                Ok(())
            }
        }
    }

    pub(super) fn pair(&mut self, a: u32, b: u32) -> crate::Result<()> {
        if self.streaming == Some(true) {
            crate::journal::merge::pair(a, b)
        } else {
            self.assignments.insert(a, b);
            Ok(())
        }
    }

    pub(super) fn capture(&self, key: &str, addresses: impl Iterator<Item = (u64, bool)> + Clone) {
        #[cfg(any(test, e4gr_v6))]
        if let Some(selected) = self.feed {
            assert!(self.blocks.is_empty());
            if selected {
                feed::check(addresses);
                self.capture_blocks(key, std::iter::empty());
            }
            return;
        }
        self.capture_blocks(key, addresses);
    }

    fn capture_blocks(&self, key: &str, addresses: impl Iterator<Item = (u64, bool)> + Clone) {
        assert!(
            self.blocks
                .keys()
                .copied()
                .eq(addresses.clone().map(|(a, _)| a))
        );
        let captured = CAPTURE.with_borrow_mut(|capture| {
            let Some((wanted, p)) = capture else {
                return false;
            };
            if key == wanted {
                assert!(p.is_none());
                let p = p.insert(Projection::default());
                p.writes
                    .extend(addresses.map(|(a, undo)| (a as usize, undo, self.blocks[&a].clone())));
                p.pairs
                    .extend(self.assignments.iter().map(|(&a, &b)| (a, b)));
            }
            true
        });
        #[cfg(not(test))]
        debug_assert!(captured);
        #[cfg(test)]
        if !captured && std::env::var_os("E4GR_TEST_SAMPLE").is_some() {
            self.save(key, self.blocks.len() as u64);
        }
    }
    #[cfg(test)]
    pub(super) fn save(&self, key: &str, count: u64) {
        assert_eq!(self.blocks.len() as u64, count);
        // Only the internally generated IPG, strategy and policy form the key.
        assert!(!key.contains('/'));
        let mut out = BufWriter::new(File::create_new(format!("{key}.blocks")).unwrap());
        for (addr, block) in &self.blocks {
            out.write_all(&addr.to_le_bytes()).unwrap();
            out.write_all(block.as_ref()).unwrap();
        }
        out.flush().unwrap();
    }
}

#[test]
#[ignore = "requires tests/virtual-fs.py in isolated tmpfs"]
fn project() {
    assert!(std::env::var_os("E4GR_TEST_SAMPLE").is_some());
    let args = stdin().lines().map(|line| line.unwrap().into());
    let opts = crate::parse(args).unwrap().unwrap();
    assert!(opts.write_map);
    assert_eq!(
        opts.index_dir.is_some(),
        std::env::var_os("E4GR_TEST_EXTERNAL").is_some()
    );
    crate::run(opts).unwrap();
}
