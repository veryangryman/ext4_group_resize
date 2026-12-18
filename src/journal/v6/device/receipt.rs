// SPDX-License-Identifier: GPL-2.0-only
//! Decode one boundary reference. Validation stays in the boundary module.
use super::*;
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) const PREFIX: &str = "v6 receipt=";
const PAGE_HEX: usize = 2 * BLOCK as usize;
const MAX_HEX: usize = PAGE_HEX * (2 * fixed::PAGE_LIMIT + 1);

pub(super) fn parse(text: &str) -> Result<Receipt> {
    require(
        !text.is_empty()
            && text.len() <= MAX_HEX
            && text.len().is_multiple_of(PAGE_HEX)
            && text.is_ascii(),
        "invalid receipt length",
    )?;
    text.as_bytes()
        .chunks_exact(PAGE_HEX)
        .map(|part| manifest::decode_hex(std::str::from_utf8(part).unwrap()))
        .collect::<Result<Vec<Page>>>()
        .map(Receipt)
}

pub(super) fn read(path: &Path) -> Result<Receipt> {
    let io = |e| format!("receipt file: {e}");
    let m = std::fs::symlink_metadata(path).map_err(io)?;
    require(m.is_file(), "expected regular receipt file")?;
    let file = File::options()
        .read(true)
        .custom_flags(0o400000 | 0o4000) // Linux O_NOFOLLOW | O_NONBLOCK
        .open(path)
        .map_err(io)?;
    let opened = file.metadata().map_err(io)?;
    require(
        opened.is_file() && opened.dev() == m.dev() && opened.ino() == m.ino(),
        "receipt file changed",
    )?;
    let len = opened.len();
    require(
        len <= (MAX_HEX + PREFIX.len() + 1) as u64,
        "receipt file too large",
    )?;
    let mut text = String::new();
    file.take(len + 1).read_to_string(&mut text).map_err(io)?;
    require(text.len() as u64 == len, "receipt file length changed")?;
    let line = text.strip_suffix('\n').unwrap_or(&text);
    parse(line.strip_prefix(PREFIX).unwrap_or(line))
}

#[test]
fn large_receipt_file() -> Result<()> {
    use std::io::Write;
    let (mut h, mut fixed) = fixed::tests::fixture();
    // 2007 runs occupy 16 MAP pages even with a one-page passport.
    fixed.params.excluded.clear();
    fixed.runs.retain(|r| !matches!(r.stream, 3 | 7));
    for (stream, start) in [(3, 8000), (7, 10000)] {
        fixed.runs.extend((0..1000).map(|logical| fixed::Run {
            stream,
            logical,
            physical: start + logical * 2,
            len: 1,
        }));
    }
    fixed.runs.sort_unstable_by_key(|r| (r.stream, r.logical));
    h.streams[3].cap = 1000;
    h.fixed[0] = [2000, 16];
    h.fixed[1] = [2100, 16];
    h.fixed[2][1] = 1;
    h.fixed[3][1] = 1;
    let init = fixed.bind(h)?;
    let receipt = Receipt::new(&init, &fixed)?;
    let token = hex(receipt.0.as_flattened());
    assert_eq!(token.len(), 147456);
    let path = std::env::temp_dir().join(format!("v6-receipt-{}", hex(&manifest::seed()?)));
    let mut file = File::create_new(&path).unwrap();
    writeln!(file, "{PREFIX}{token}").unwrap();
    assert_eq!(read(&path)?, receipt);
    writeln!(file, "{token}").unwrap();
    assert!(read(&path).is_err());
    file.set_len((PREFIX.len() + token.len() - 1) as u64)
        .unwrap();
    assert!(read(&path).is_err());
    file.set_len(MAX_HEX as u64 + 100).unwrap();
    assert_eq!(read(&path).unwrap_err(), "receipt file too large");
    std::fs::remove_file(path).unwrap();
    Ok(())
}
