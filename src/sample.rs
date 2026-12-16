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
    blocks: BTreeMap<u64, Box<[u8; 4096]>>,
    pub assignments: BTreeMap<u32, u32>,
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
    pub(super) fn record(
        &mut self,
        block: u64,
        undo: bool,
        data: &[u8; 4096],
    ) -> crate::Result<()> {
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
