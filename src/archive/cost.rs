// SPDX-License-Identifier: GPL-2.0-only
//! Stream the compact summary and retain only one record per candidate plan.
use super::error;
use crate::{Result, journal::Work};
use std::{
    collections::BTreeMap,
    io::{BufRead, Read, Write},
};

const KEEP: &[&str] = &[
    "stage=",
    "image_bytes=",
    "flags=",
    "original_ipg=",
    "target_blocks=",
    "ipg=",
    "  inode_checks_ok=",
    "  above_limit=",
    "mapping=verified ",
    "references ipg=",
    "locality ipg=",
    "write_set=verified ",
];

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    ipg: u32,
    strategy: String,
    policy: String,
}

#[derive(Default)]
struct Plan {
    index: Option<[u64; 3]>,  // pairs, index pages, total pages per copy
    writes: Option<[u64; 3]>, // redo, undo, target inode capacity
}

fn field<'a>(line: &'a str, name: &str) -> Result<&'a str> {
    let mut values = line
        .split_ascii_whitespace()
        .filter_map(|s| s.split_once('='))
        .filter_map(|(k, v)| (k == name).then_some(v));
    let value = values
        .next()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("missing report field {name}"))?;
    if values.next().is_some() {
        return Err(format!("duplicate report field {name}"));
    }
    Ok(value)
}

fn passes(work: Work, bytes: u64) -> (u64, u64) {
    if work.writes == 0 {
        return (0, 0);
    }
    (
        work.writes.div_ceil(bytes / 8),
        work.moves.div_ceil(bytes / 4).max(1),
    )
}

impl Plan {
    fn estimate(&self, source: u64, budget: u64) -> Result<String> {
        let [moves, pages, copy] = self.index.ok_or("missing journal_plan")?;
        let [writes, undo, target] = self.writes.ok_or("missing write_set=verified")?;
        // Bound all operands before calling the shared v5 sizing function
        // on a saved (potentially incomplete or edited) report.
        if source == 0
            || target == 0
            || source.max(target) > u64::from(u32::MAX)
            || moves > source.min(target)
            || undo > writes
            || writes > u64::MAX / 4096
            || (writes == 0 && moves != 0)
            || budget < 8
        {
            return Err("invalid plan counts or memory budget".into());
        }
        let work = Work {
            writes,
            undo,
            moves,
        };
        if work.size() != (pages, copy) {
            return Err("unexpected v5 plan size".into());
        }
        let (a, b) = passes(work, budget);
        let scans = a.max(b);
        let reads = u128::from(pages) * u128::from(scans);
        // The 64-bit staged view already holds both arrays of Patch.
        let patches = 48 * (writes + undo);
        let staged = match budget.checked_sub(patches) {
            Some(left) if left >= 8 => {
                let (x, y) = passes(work, left);
                x.max(y).to_string()
            }
            _ => "insufficient".to_owned(),
        };
        let lower = if writes == 0 {
            0
        } else {
            patches + source.div_ceil(8) + target.div_ceil(8) + 8 * moves
        };
        Ok(format!(
            "redo={writes} undo={undo} pairs={moves} pages={pages} target_passes={a} pair_passes={b} structural_passes={scans} staged_passes={staged} index_reads={reads} logical_GiB={:.3} overlay_min_bytes={lower}",
            reads as f64 / 262144.0
        ))
    }
}

pub(super) fn summarize(
    mut input: impl BufRead,
    out: &mut impl Write,
    budget: Option<usize>,
    summary_ipgs: Option<&[u32]>,
) -> Result<()> {
    let mut source = None;
    let mut plans = Vec::new();
    let mut keys = BTreeMap::new();
    let mut line = String::new();
    loop {
        line.clear();
        const MAX_LINE: u64 = 1 << 20;
        let n = input
            .by_ref()
            .take(MAX_LINE)
            .read_line(&mut line)
            .map_err(error)?;
        if n == 0 {
            break;
        }
        if n as u64 == MAX_LINE {
            return Err("report line too long".into());
        }
        if summary_ipgs.is_some() && KEEP.iter().any(|prefix| line.starts_with(prefix)) {
            out.write_all(line.as_bytes()).map_err(error)?;
        }
        if budget.is_none() {
            continue;
        }
        let number = |name| {
            field(&line, name)?
                .parse::<u64>()
                .map_err(|_| format!("invalid {name}"))
        };
        if line.starts_with("original_ipg=") {
            if source.replace(number("inodes")?).is_some() {
                return Err("expected one analyzer report".into());
            }
            continue;
        }
        let index = line.starts_with("journal_plan ");
        if !index && !line.starts_with("write_set=verified ") {
            continue;
        }
        let key = Key {
            ipg: number("ipg")?.try_into().map_err(|_| "invalid ipg")?,
            strategy: field(&line, "strategy")?.to_owned(),
            policy: field(&line, "policy")?.to_owned(),
        };
        let pos = *keys.entry(key).or_insert_with(|| {
            plans.push(Plan::default());
            plans.len() - 1
        });
        let plan = &mut plans[pos];
        let duplicate = if index {
            if number("format")? != 5 {
                return Err("expected journal format 5".into());
            }
            plan.index.replace([
                number("pairs")?,
                number("index_blocks")?,
                number("one_copy_blocks")?,
            ])
        } else {
            plan.writes.replace([
                number("write_blocks")?,
                number("undo_blocks")?,
                number("inodes")?,
            ])
        };
        if duplicate.is_some() {
            return Err("duplicate plan record".into());
        }
    }
    let Some(limit) = budget else {
        return Ok(());
    };
    let source = source.ok_or("missing original_ipg")?;
    if keys.is_empty() {
        return Err("no verified plans in report".into());
    }
    let mut lines = vec![String::new(); plans.len()];
    for (key, &pos) in &keys {
        let cost = plans[pos].estimate(source, limit as u64)?;
        lines[pos] = format!(
            "ipg={} strategy={} policy={} {cost}",
            key.ipg, key.strategy, key.policy
        );
    }
    for row in lines {
        writeln!(out, "{row}").map_err(error)?;
    }
    for &ipg in summary_ipgs.unwrap_or_default() {
        for policy in ["hybrid", "full"] {
            if !keys
                .keys()
                .any(|key| key.ipg == ipg && key.policy == policy)
            {
                return Err(format!(
                    "no verified plan for ipg={ipg} policy={policy}, see report.txt"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_windows_and_staging() {
        let cost = Plan {
            index: Some([16385, 213, 8407]),
            writes: Some([8193, 1, 36864]),
        };
        let text = cost.estimate(147456, 65536).unwrap();
        assert!(text.contains("target_passes=2 pair_passes=2 structural_passes=2 staged_passes=insufficient index_reads=426 "));
        assert!(
            cost.estimate(147456, 65544)
                .unwrap()
                .contains("structural_passes=1 ")
        );
        let empty = Plan {
            index: Some([0; 3]),
            writes: Some([0, 0, 147456]),
        };
        assert!(
            empty
                .estimate(147456, 65536)
                .unwrap()
                .contains("structural_passes=0 staged_passes=0 index_reads=0 ")
        );
    }

    #[test]
    fn validate_saved_report_before_printing_estimates() {
        let header = "original_ipg=2048 inodes=4028491776\n";
        let key = "ipg=512 strategy=anchor policy=hybrid";
        let index = format!(
            "journal_plan {key} format=5 pairs=0 index_blocks=47441 one_copy_blocks=4411865\n"
        );
        let writes = format!(
            "write_set=verified {key} inodes=1007122944 write_blocks=2182212 undo_blocks=2182212\n"
        );
        let report = format!("{header}{index}{writes}");
        let mut data = Vec::new();
        summarize(report.as_bytes(), &mut data, Some(12 << 30), None).unwrap();
        assert!(
            String::from_utf8(data)
                .unwrap()
                .contains("index_reads=47441 ")
        );
        for bad in [
            format!("{header}{index}"),
            format!("{report}{writes}"),
            format!("{report}{}", index.replace("hybrid", "full")),
            report.replace("format=5", "format=6"),
            report.replace("47441", "47440"),
            report.replace("pairs=0", "pairs=0 pairs=1"),
            report.replace("write_blocks=2182212", "write_blocks=18446744073709551615"),
        ] {
            let mut out = Vec::new();
            assert!(summarize(bad.as_bytes(), &mut out, Some(12 << 30), None).is_err());
            assert!(out.is_empty());
        }
    }
}
