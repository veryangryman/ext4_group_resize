// SPDX-License-Identifier: GPL-2.0-only
//! Evidence and single-slot cleanup at the INIT and RELEASE boundaries.
use super::{fixed::Fixed, mirror::Mirror, slots::Image, *};
use crate::image::Grid;
use std::{fs::File, os::unix::fs::FileExt, path::Path};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Receipt(pub Vec<Page>);

impl Receipt {
    pub(super) fn compact(h: &Header) -> Result<Self> {
        require(h.phase == Phase::Release, "expected RELEASE")?;
        let page = h.encode()?;
        // Never interpret a truncated full receipt as a short one.
        let mut marker = [0; 4096];
        marker[..8].copy_from_slice(b"E4GRFIX6");
        marker[8..40].copy_from_slice(&page[END..]);
        Ok(Self(vec![page, marker]))
    }

    pub(super) fn new(h: &Header, fixed: &Fixed) -> Result<Self> {
        require(
            matches!(h.phase, Phase::Init | Phase::Release),
            "not a boundary",
        )?;
        let mut pages = vec![h.encode()?];
        for object in fixed.pages(h)? {
            pages.extend(object);
        }
        Fixed::authenticated(h, &pages[1..])?;
        Ok(Self(pages))
    }

    fn decode(&self) -> Result<(Header, Option<Fixed>)> {
        let (page, pages) = self.0.split_first().ok_or("missing boundary")?;
        let h = Header::decode(page)?;
        require(
            matches!(h.phase, Phase::Init | Phase::Release),
            "not a boundary",
        )?;
        if pages.len() == 1 && *self == Self::compact(&h)? {
            return Ok((h, None));
        }
        let fixed = Fixed::authenticated(&h, pages)?;
        Ok((h, Some(fixed)))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Status {
    Start,
    TornFirst,
    Finish(u32),
    FinishFixedOnly(u32),
}

fn read(file: &File, addr: u64) -> Result<Page> {
    let mut page = [0; 4096];
    file.read_exact_at(&mut page, addr * BLOCK)
        .map_err(|e| e.to_string())?;
    Ok(page)
}

pub(super) fn filesystem(
    file: &File,
    h: &Header,
    fixed: Option<&Fixed>,
    target: bool,
) -> Result<()> {
    require(slots::length(file)? == h.bytes, "boundary length")?;
    let expected = if target { h.target } else { h.source };
    let actual = plan::reader::stream::physical(file, h, fixed, target, std::iter::empty())?;
    require(actual == expected, "boundary manifest")
}

fn zero(file: &File, x: u64) -> Result<()> {
    if read(file, x)? != [0; 4096] {
        return Err(format!("boundary residue at block {x}"));
    }
    Ok(())
}

fn erased(file: &File, h: &Header, fixed: Option<&Fixed>, live: bool) -> Result<()> {
    for base in h.slots {
        for i in 0..2 {
            if !live || i != h.seq % 2 {
                zero(file, base + i)?;
            }
        }
    }
    erased_regions(file, h, fixed)
}

// Physical, including retired addresses and every spare. Do not read
// beyond the high water marks just because capacity was reserved.
pub(super) fn erased_regions(file: &File, h: &Header, fixed: Option<&Fixed>) -> Result<()> {
    let mut pages = vec![[0; 4096]; 64];
    let mut check = |start: u64, len: u64| -> Result<()> {
        for offset in (0..len).step_by(pages.len()) {
            let n = (len - offset).min(pages.len() as u64) as usize;
            let chunk = &mut pages[..n];
            file.read_exact_at(chunk.as_flattened_mut(), (start + offset) * BLOCK)
                .map_err(|e| e.to_string())?;
            if let Some(i) = chunk.iter().position(|p| p != &[0; 4096]) {
                return Err(format!(
                    "boundary residue at block {}",
                    start + offset + i as u64
                ));
            }
        }
        Ok(())
    };
    for [start, len] in h.fixed {
        check(start, len)?;
    }
    let Some(fixed) = fixed else { return Ok(()) };
    let mut checked = 0;
    for r in &fixed.runs {
        let id = if r.stream == 0 {
            0
        } else {
            1 + (r.stream - 1) % 4
        };
        let n = r
            .len
            .min(h.streams[id as usize].high.saturating_sub(r.logical));
        check(r.physical, n)?;
        checked += n;
    }
    require(checked == h.authorized(), "incomplete erasure check")
}

#[test]
fn full_receipt_checks_the_partial_last_run_only_up_to_high() -> Result<()> {
    let (mut h, mut fixed) = fixed::tests::fixture();
    let file = Image::blank(h.bytes)?;
    fixed.runs = vec![fixed::Run {
        stream: 0,
        logical: 0,
        physical: 100,
        len: 100,
    }];
    h.streams[0].cap = 100;
    h.streams[0].high = 65;
    file.write_all_at(&[1], 165 * BLOCK).unwrap();
    erased_regions(&file, &h, Some(&fixed))?;
    for x in [100, 163, 164] {
        let last = (x + 1) * BLOCK - 1;
        file.write_all_at(&[1], last).unwrap();
        assert_eq!(
            erased_regions(&file, &h, Some(&fixed)).unwrap_err(),
            format!("boundary residue at block {x}")
        );
        file.write_all_at(&[0], last).unwrap();
    }
    Ok(())
}

impl Image {
    pub(super) fn begin_reported(
        file: File,
        h: &Header,
        fixed: &Fixed,
        path: Option<&Path>,
        report: impl FnOnce(&Receipt) -> Result<()>,
    ) -> Result<Self> {
        let receipt = Receipt::new(h, fixed)?;
        Self::initialize_with(h, file, Audit::Ext4, |input| {
            filesystem(input, h, Some(fixed), false)?;
            let mirror = path.map(|p| Mirror::create(p, h, fixed)).transpose()?;
            report(&receipt)?;
            Ok(mirror)
        })
    }

    pub(super) fn report_release<'a>(
        &self,
        h: &Header,
        fixed: impl Into<Option<&'a Fixed>>,
        report: impl FnOnce(&Receipt) -> Result<()>,
    ) -> Result<()> {
        require(h.phase == Phase::Release, "not released")?;
        self.confirm(h)?;
        let fixed = fixed.into();
        let receipt = match fixed {
            Some(f) => Receipt::new(h, f)?,
            None => Receipt::compact(h)?,
        };
        filesystem(&self.file, h, fixed, h.outcome == 1)?;
        erased(&self.file, h, fixed, true)?;
        self.confirm(h)?;
        self.finish_mirror(h)?;
        report(&receipt)
    }
}

struct Reference {
    h: Header,
    fixed: Option<Fixed>,
    mirror: Option<Mirror>,
}

fn reference(
    operation: [u8; 16],
    command: [u8; 16],
    binding: Hash,
    receipt: Option<&Receipt>,
    path: Option<&Path>,
) -> Result<Reference> {
    // Retain the lock and recheck the opened file without rereading PLAN.
    let (mirror, mirrored) = path.map(Mirror::receipt).transpose()?.unzip();
    if let (Some(a), Some(b)) = (receipt, &mirrored) {
        let (_, fixed) = a.decode()?;
        require(
            a == b || (fixed.is_none() && a.0.first() == b.0.first()),
            "boundary references differ",
        )?;
    }
    let (h, fixed) = mirrored
        .as_ref()
        .or(receipt)
        .ok_or("missing boundary reference")?
        .decode()?;
    require(
        (operation, command, binding) == (h.operation, h.command, h.binding),
        "wrong boundary identity",
    )?;
    Ok(Reference { h, fixed, mirror })
}

fn scan(file: &File, h: &Header) -> Result<bool> {
    require(slots::length(file)? == h.bytes, "boundary length")?;
    let mut torn = false;
    let expected = h.encode()?;
    for grid in [Grid::Quarters, Grid::Thirds, Grid::Fifths] {
        for base in grid.positions(h.bytes / BLOCK) {
            for x in base..base + 2 {
                let page = read(file, x)?;
                if page.starts_with(b"E4GRJNL") {
                    require(
                        h.phase == Phase::Init
                            && x == h.slots[0] + 1
                            && page[..512] == expected[..512]
                            && page[END..] != codec::digest(&page)?,
                        "active or unexpected journal signature",
                    )?;
                    torn = true;
                }
            }
        }
    }
    Ok(torn)
}

fn finished(h: &Header, fixed: Option<&Fixed>) -> Status {
    if fixed.is_some() {
        Status::Finish(h.outcome)
    } else {
        Status::FinishFixedOnly(h.outcome)
    }
}

pub(super) fn check(
    file: &File,
    operation: [u8; 16],
    command: [u8; 16],
    binding: Hash,
    receipt: Option<&Receipt>,
    path: Option<&Path>,
) -> Result<Status> {
    let Reference { h, fixed, .. } = reference(operation, command, binding, receipt, path)?;
    let torn = scan(file, &h)?;
    filesystem(file, &h, fixed.as_ref(), h.outcome == 1)?;
    if h.phase == Phase::Release {
        erased(file, &h, fixed.as_ref(), false)?;
        Ok(finished(&h, fixed.as_ref()))
    } else if torn {
        Ok(Status::TornFirst)
    } else {
        Ok(Status::Start)
    }
}

// Only the final remove(parity + 2) can leave no surviving RELEASE.
// Keep the digest at the end as evidence even for a long zero prefix.
fn torn_release(page: &Page, expected: &Page) -> bool {
    expected[END..] != ZERO
        && (512..4096)
            .step_by(512)
            .any(|cut| page[..cut].iter().all(|&b| b == 0) && page[cut..] == expected[cut..])
}

#[test]
fn release_requires_whole_sector_prefix_and_intact_suffix() {
    let expected = [0x5a; 4096];
    for cut in [
        0, 1, 511, 512, 513, 1024, 1536, 2048, 2560, 3072, 3584, 4064, 4096,
    ] {
        let mut page = expected;
        page[..cut].fill(0);
        assert_eq!(
            torn_release(&page, &expected),
            (512..4096).contains(&cut) && cut % 512 == 0
        );
    }
    let mut hole = expected;
    hole[..512].fill(0);
    hole[1024..1536].fill(0);
    assert!(!torn_release(&hole, &expected));
}

#[derive(Clone, Copy)]
pub(super) enum Edge {
    First,
    Last,
}

pub(super) fn erase(
    file: &File,
    access: &slots::Access,
    edge: Edge,
    (operation, command): ([u8; 16], [u8; 16]),
    binding: Hash,
    receipt: Option<&Receipt>,
    path: Option<&Path>,
) -> Result<(Status, Option<u64>)> {
    use plan::reader::execute::{check_fs, direct_reader, read_aligned};
    let Reference { h, fixed, mirror } = reference(operation, command, binding, receipt, path)?;
    let target = match edge {
        Edge::First => {
            require(h.phase == Phase::Init, "cancel-boundary requires INIT")?;
            h.slots[0] + 1
        }
        Edge::Last => {
            require(
                h.phase == Phase::Release,
                "finish-boundary requires RELEASE",
            )?;
            h.slots[1] + h.seq % 2
        }
    };
    let guard = || -> Result<()> {
        access.check(file)?;
        access.bind(&h)?;
        if let Some(m) = &mirror {
            m.check_boundary(&h)?;
        }
        #[cfg(e4gr_v6)]
        if let slots::Access::Device(claim) = access {
            require(claim.writable(), "expected writable device claim")?;
            claim.check_uuid(file)?;
        }
        Ok(())
    };
    guard()?;
    let torn = scan(file, &h)?;
    let direct = direct_reader(file)?;
    let page = read(file, target)?;
    let pending = page != [0; 4096];
    let [a, b] = h.slots;
    let addresses = [a, a + 1, b, b + 1];
    let mut others = [[0; 4096]; 4];
    match edge {
        Edge::First => {
            // The suffix and other slots may still contain arbitrary free bytes.
            // Only the exact first sector of the broken INIT authorizes a write.
            require(
                !pending
                    || (torn
                        && page[..512] == h.encode()?[..512]
                        && page[END..] != codec::digest(&page)?),
                "unrecognized INIT residue",
            )?;
            for (i, x) in addresses.into_iter().enumerate() {
                if x != target {
                    others[i] = read(file, x)?;
                    require(
                        !others[i].starts_with(b"E4GRJNL"),
                        "unexpected journal signature",
                    )?;
                }
            }
        }
        Edge::Last => require(
            !pending || torn_release(&page, &h.encode()?),
            "unrecognized RELEASE residue",
        )?,
    }
    let verify_slots = |expected: &Page| -> Result<()> {
        for (i, x) in addresses.into_iter().enumerate() {
            let want = if x == target { expected } else { &others[i] };
            require(
                read(file, x)? == *want && read_aligned(&direct, x)? == *want,
                &format!("unexpected boundary slot at block {x}"),
            )?;
        }
        Ok(())
    };
    verify_slots(&page)?;
    filesystem(file, &h, fixed.as_ref(), h.outcome == 1)?;
    check_fs(file)?;
    let status = match edge {
        Edge::First => Status::Start,
        Edge::Last => {
            erased_regions(file, &h, fixed.as_ref())?;
            finished(&h, fixed.as_ref())
        }
    };
    let store = |old: &Page, new: &Page| -> Result<()> {
        guard()?;
        verify_slots(old)?;
        crate::output::meter::check()?;
        if old != new {
            let n = file
                .write_at(new, target * BLOCK)
                .map_err(|e| e.to_string())?;
            require(n == 4096, "short boundary erase")?;
        }
        file.sync_data().map_err(|e| e.to_string())?;
        verify_slots(new)?;
        guard()
    };
    if pending && matches!(edge, Edge::First) {
        // Keep the authorization sector intact until the entire suffix is
        // durable and verified, including on retry after a failed flush.
        let mut prefix = [0; 4096];
        prefix[..512].copy_from_slice(&page[..512]);
        store(&page, &prefix)?;
        store(&prefix, &[0; 4096])?;
    } else {
        store(&page, &[0; 4096])?;
    }
    Ok((status, pending.then_some(target)))
}
