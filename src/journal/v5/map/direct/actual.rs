// SPDX-License-Identifier: GPL-2.0-only
//! Verify actual bytes, even when the plan or the maps have been erased.
//! A partially applied or partially undone batch is not a filesystem.
use super::*;
use overlay::allocation::{CheckAllocation, Journal};

fn side(h: &Header) -> Result<Option<usize>> {
    match h.phase {
        PLANNING | CANCELLED | PREPARED | ROLLED_BACK => Ok(Some(0)),
        VERIFIED | COMMITTED => Ok(Some(1)),
        APPLYING | ROLLBACK if h.progress < h.batches() => Ok(None),
        APPLYING | ROLLBACK if h.progress == h.batches() => {
            Ok(Some(usize::from(h.phase == APPLYING)))
        }
        _ => Err("invalid actual filesystem phase".into()),
    }
}

pub(super) fn verify(
    h: &Header,
    check: Check,
    retained: usize,
    scope: &str,
    journal: impl FnOnce(usize) -> Result<Journal>,
    read: &impl Fn(usize, &mut Block, bool) -> Result<Page>,
) -> Result<()> {
    if !matches!(
        check,
        Check::Actual | Check::Recovery(_) | Check::Forward | Check::Undo(_)
    ) {
        return Ok(());
    }
    let Some(side) = side(h)? else {
        require(
            check != Check::Actual,
            "actual filesystem has incomplete batches",
        )?;
        println!("actual_check skipped=incomplete_batches");
        return Ok(());
    };

    meter::phase("verify_fs")?;
    check_parameters(h)?;
    let (root, bytes, limit) = measure(
        h,
        side,
        retained,
        Some(&crate::inventory::bounded::ACTUAL),
        journal,
        &|addr, out| {
            require(read(addr, out, false)? == Page::Exact, "actual read failed")?;
            Ok(None)
        },
    )?;
    // Early headers bind the original root through the parameters. Neither
    // manifest field is populated until publication of the prepared plan.
    if matches!(h.phase, PLANNING | CANCELLED) {
        require(h.parameters(root) == h.params, "planning source mismatch")?;
    } else {
        require(root == h.manifests[side], "actual manifest mismatch")?;
    }
    let name = ["source", "target"][side];
    println!(
        "actual_check phase={} cleanup={} side={name} ipg={} journal={scope} journal_bytes={bytes} inventory_limit={limit} root={} matched=true",
        h.phase,
        h.cleanup,
        h.ipg[side],
        binding::hex(&root)
    );
    Ok(())
}

// At first publication there is no stored root to compare against.
// Use the same checks on physical ownership and the control block.
pub(super) fn measure(
    h: &Header,
    side: usize,
    retained: usize,
    phases: Option<&'static crate::inventory::bounded::Phases>,
    journal: impl FnOnce(usize) -> Result<Journal>,
    read: &impl Fn(usize, &mut Block) -> Result<Option<BlockDigest>>,
) -> Result<(Hash, usize, usize)> {
    let get = |addr: u64, out: &mut Block| {
        require(addr < h.blocks as u64, "actual read outside volume")?;
        read(addr as usize, out)
    };
    let mut page = [0; BS];
    get(h.control as u64, &mut page)?;
    require(
        crate::ffi::try_sha256(&page)? == h.control_hash,
        "actual control mismatch",
    )?;
    get(0, &mut page)?;
    let geo = crate::image::Header::snapshot(&page, h.blocks as u64 * BS as u64)?;
    plan::check_geometry(&geo, h, side)?;

    let budget = crate::inventory::proof::index_limit()?
        .checked_sub(retained)
        .ok_or("replay index budget")?;
    let journal = journal(budget)?;
    let bytes = journal.bytes();
    let limit = budget - bytes;
    let mut allocation = CheckAllocation::actual(h, &journal, side == 1);
    let root = crate::ffi::view::stream::root(
        &geo,
        limit,
        crate::inventory::bounded::Observe {
            phases,
            inodes: None,
            allocated: &mut |span| allocation.visit(span),
        },
        h.verify,
        h.op,
        get,
    )?;
    allocation.finish(h.blocks)?;
    Ok((root, bytes, limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_version_requires_a_complete_direction() {
        let mut h = test_header();
        for (phase, target) in [
            (PLANNING, 0),
            (PREPARED, 0),
            (VERIFIED, 1),
            (COMMITTED, 1),
            (ROLLED_BACK, 0),
            (CANCELLED, 0),
        ] {
            h.phase = phase;
            assert_eq!(side(&h).unwrap(), Some(target));
        }
        for (phase, target) in [(APPLYING, 1), (ROLLBACK, 0)] {
            h.phase = phase;
            for k in 0..h.batches() {
                h.progress = k;
                assert_eq!(side(&h).unwrap(), None);
                let check = |mode| {
                    verify(
                        &h,
                        mode,
                        0,
                        "mapped",
                        |_| panic!("unexpected journal"),
                        &|_, _, _| panic!("unexpected I/O"),
                    )
                };
                assert!(check(Check::Actual).is_err());
                check(Check::Recovery(None)).unwrap();
            }
            h.progress = h.batches();
            assert_eq!(side(&h).unwrap(), Some(target));
            h.progress += 1;
            assert!(side(&h).is_err());
        }
    }
}
