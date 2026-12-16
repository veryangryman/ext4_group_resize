// SPDX-License-Identifier: GPL-2.0-only
//! Independent read-only comparisons when the on-volume header is missing.
//! A reference can never publish an operation, a decision or a write address.
use super::*;
use crate::{
    ffi::{Sha256, try_sha256},
    manifest::decode_hex,
};
use block_io::{BlockIo, FileBlocks};
use std::path::Path;

// Transport the exact checksummed header. Omit zero words to keep the
// usual stdout line short even with room for 256 unused replacements.
fn token(b: &Block) -> String {
    let mut mask = [0u8; BS / 64];
    let mut words = Vec::new();
    for (i, word) in b.chunks_exact(8).enumerate() {
        if word != [0; 8] {
            mask[i / 8] |= 1 << (i % 8);
            words.extend_from_slice(word);
        }
    }
    format!("v5-{}{}", binding::hex(&mask), binding::hex(&words))
}

fn unpack(text: &str) -> Result<Block> {
    let raw = text
        .strip_prefix("v5-")
        .ok_or("unsupported boundary receipt")?;
    const PREFIX: usize = BS / 32;
    require(
        raw.is_ascii() && (PREFIX..=PREFIX + BS * 2).contains(&raw.len()),
        "invalid boundary receipt",
    )?;
    let mask = decode_hex::<{ BS / 64 }>(&raw[..PREFIX])?;
    let mut words = &raw[PREFIX..];
    let mut b = [0; BS];
    for (i, out) in b.chunks_exact_mut(8).enumerate() {
        if mask[i / 8] & (1 << (i % 8)) != 0 {
            let (word, rest) = words.split_at_checked(16).ok_or("short boundary receipt")?;
            out.copy_from_slice(&decode_hex::<8>(word)?);
            require(out != [0; 8], "noncanonical boundary receipt")?;
            words = rest;
        }
    }
    require(
        words.is_empty() && try_sha256(&b[..4064])? == b[4064..],
        "boundary receipt checksum",
    )?;
    Ok(b)
}

fn edge(h: &Header) -> Result<&'static str> {
    if h.phase == PLANNING && h.seq == 1 && h.progress == 0 {
        Ok("start")
    } else if h.terminal() && h.cleanup == 2 {
        Ok("finish")
    } else {
        Err("not a boundary header".into())
    }
}

pub(super) fn emit(h: &Header) -> Result<()> {
    reportln!(
        "boundary={} op={} command={} phase={} seq={} receipt={}",
        edge(h)?,
        binding::hex(&h.op),
        binding::hex(&h.binding.command),
        h.phase,
        h.seq,
        token(&h.encode())
    )
}

// Ordinary discovery must continue to reject a damaged signature. Here
// only a prefix of the first publication at its exact address is a
// diagnosable exception. It still prevents a successful clean check.
fn grid(file: &FileBlocks, h: &Header) -> Result<bool> {
    let mut pair = [[0; BS]; 2];
    let mut torn = false;
    let expected = h.encode();
    for base in Grid::V5.positions(file.blocks()) {
        file.grid_pair(base, pair.as_flattened_mut())?;
        for (i, b) in pair.iter().enumerate() {
            if !discovery::marked(b) {
                continue;
            }
            require(
                try_sha256(&b[..4064])? != b[4064..],
                "active journal header: use status",
            )?;
            require(
                h.phase == PLANNING
                    && base as usize + i == h.positions()[0]
                    && b[..512] == expected[..512],
                "unexpected journal signature on grid",
            )?;
            torn = true;
        }
    }
    Ok(torn)
}

fn inspect(file: &FileBlocks, access: &binding::Access, h: &Header) -> Result<(String, bool)> {
    let boundary = edge(h)?;
    require(
        h.volume_blocks as u64 == file.blocks(),
        "boundary volume mismatch",
    )?;
    discovery::check_slots(h.volume_blocks, h.slots)?;
    discovery::check_grid(h)?;
    file.check_reference(access, h)?;
    meter::phase("discover")?;
    let torn = grid(file, h)?;
    // Maps may be incomplete or already erased. Only the fixed addresses
    // from the checked header can be used in the ownership proof.
    map::direct::verify_fixed(h, Check::Actual, |addr, out, retry| {
        file.page(addr, out, retry)
    })?;
    completion::check(&file.descriptor_path())?;
    #[cfg(e4gr_device)]
    let reader = file.cleanup_reader()?;
    let read = |addr: usize| -> Result<Block> {
        let mut page = [0; BS];
        file.read_block(addr as u64, &mut page)?;
        #[cfg(e4gr_device)]
        if let Some(r) = &reader {
            require(
                file.read_direct(r, addr as u64)? == page,
                "direct readback mismatch",
            )?;
        }
        Ok(page)
    };
    let prefix = format!(
        "boundary_check={boundary} op={} phase={} seq={} {} filesystem=matched e2fsck=ok written=0",
        binding::hex(&h.op),
        h.phase,
        h.seq,
        h.verify.describe()
    );
    if h.phase == PLANNING {
        let mut matched = 0;
        for base in h.maps {
            let mut sum = Sha256::new()?;
            for i in 0..h.map_len() {
                sum.update(&read(base + i)?)?;
            }
            matched += usize::from(sum.finish()? == h.map_hash);
        }
        return Ok((
            format!("{prefix} matching_maps={matched} torn_first_header={torn} cleanup=unknown"),
            !torn,
        ));
    }
    let mut residual = 0;
    let mut first = None;
    for addr in h
        .fixed_body()
        .chain(h.slots.into_iter().flat_map(|s| [s, s + 1]))
    {
        if read(addr)? != [0; BS] {
            residual += 1;
            first.get_or_insert(addr);
        }
    }
    let state = first.map_or_else(
        || "fixed=zero".to_owned(),
        |addr| format!("fixed=residual first_nonzero={addr}"),
    );
    Ok((
        format!("{prefix} {state} nonzero_blocks={residual} streams=not_rechecked"),
        first.is_none(),
    ))
}

pub(super) fn check(
    file: &FileBlocks,
    access: &binding::Access,
    receipt: Option<&str>,
    path: Option<&Path>,
) -> Result<()> {
    let header = receipt
        .map(|text| {
            let b = unpack(text)?;
            Header::decode(
                &b,
                file.blocks() as usize,
                [number(&b, 96), number(&b, 104)],
                number(&b, 24) % 2,
            )
        })
        .transpose()?;
    let (report, ok) = file.stable(|| match path {
        Some(path) => mirror::with_boundary(path, |h| {
            require(
                header.as_ref().is_none_or(|r| r == h),
                "boundary receipt and mirror differ",
            )?;
            inspect(file, access, h)
        }),
        None => inspect(
            file,
            access,
            header.as_ref().ok_or("missing boundary receipt")?,
        ),
    })?;
    let reference = match (receipt, path) {
        (Some(_), Some(_)) => "both",
        (Some(_), None) => "receipt",
        _ => "mirror",
    };
    reportln!("{report} reference={reference}")?;
    require(ok, "journal residue: keep target isolated")
}

#[test]
fn bounded_receipt_roundtrip() {
    for mut b in [test_header().encode(), [0; BS], [255; BS]] {
        let hash = sha256(&b[..4064]);
        b[4064..].copy_from_slice(&hash);
        let s = token(&b);
        assert_eq!(unpack(&s).unwrap(), b);
        assert!(unpack(&s[..s.len() - 1]).is_err());
        assert!(unpack(&(s + "ff")).is_err());
    }
    assert!(unpack("v5-☃").is_err());
}
