// SPDX-License-Identifier: GPL-2.0-only
//! Append-only relocation for active plans and step-one maps. Each
//! missing block is bound to a peer from an authenticated complete copy.
use super::*;
use repair::Patch;

pub(super) fn propose(h: &Header, patches: &[Patch]) -> Result<Option<Header>> {
    if patches.is_empty() {
        return Ok(None);
    }
    require(
        h.cleanup < 2 && h.original.len() + patches.len() <= h.capacity as usize,
        "insufficient journal spares",
    )?;
    let mut next = h.clone();
    next.seq += 1;
    for p in patches {
        // A failed spare gets another spare for the same original.
        require(
            next.physical(p.original) == h.physical(p.original) && p.peer != h.physical(p.original),
            "invalid repair addresses",
        )?;
        next.original.push(p.original);
    }
    validate_next(h, &next)?;
    Ok(Some(next))
}

pub(super) fn install(
    file: &mut FileBlocks,
    h: &Header,
    next: &mut Header,
    patches: &[Patch],
    mode: Check,
) -> Result<map::direct::Verified> {
    let mut page = [0; BS];
    for p in patches {
        let spare = next.physical(p.original);
        // Like a failed peer, an unreadable unused spare is not writable.
        file.read_block(spare as u64, &mut page)?;
        file.read_block(p.peer as u64, &mut page)?;
        require(
            crate::ffi::try_sha256(&page)? == p.digest,
            "repair peer changed",
        )?;
        file.store(spare as u64, &page)?;
    }
    let validate = |file: &FileBlocks, next: &Header| {
        file.stable(|| {
            let proof = file.preflight(next, mode)?;
            proof.check_repaired(next, patches)?;
            let mut page = [0; BS];
            for p in patches {
                file.read_block(next.physical(p.original) as u64, &mut page)?;
                require(
                    crate::ffi::try_sha256(&page)? == p.digest,
                    "replacement digest mismatch",
                )?;
            }
            Ok(proof)
        })
    };
    validate(file, next)?;
    publish(file, h, next)?;
    published(file, next)?;
    let proof = validate(file, next)?;
    for p in patches {
        println!(
            "relocated seq={} phase={} kind={} copy={} logical={} original={} physical={} error=EIO retries=2 peer=verified spare={} used={} capacity={} cleanup={}",
            next.seq,
            h.phase,
            p.kind,
            p.copy,
            p.logical,
            p.original,
            h.physical(p.original),
            next.physical(p.original),
            next.original.len(),
            next.capacity,
            h.cleanup
        );
    }
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_preserves_original_after_repeated_failure() {
        let h = Header {
            phase: COMMITTED,
            cleanup: 1,
            seq: 13,
            root_len: 4,
            root: [7; 32],
            manifests: [[1; 32], [2; 32]],
            ..test_header()
        };
        let [a, b] = h.maps;
        let patch = |original| Patch {
            original,
            peer: a,
            digest: [0; 32],
            kind: "map",
            copy: 1,
            logical: 0,
        };
        let next = propose(&h, &[patch(b), patch(b + 1)]).unwrap().unwrap();
        assert_eq!(next.original, [b, b + 1]);
        let again = propose(&next, &[patch(b)]).unwrap().unwrap();
        assert_eq!(again.original, [b, b + 1, b]);
        assert_eq!(again.physical(b), h.spare + 2);
        assert_eq!(again.physical(b + 1), h.spare + 1);
        for original in [h.control, h.spare, b + 30, a] {
            assert!(propose(&again, &[patch(original)]).is_err());
        }
        assert!(propose(&again, &[patch(b), patch(b)]).is_err());
        let full = Header {
            capacity: 3,
            ..again
        };
        assert!(propose(&full, &[patch(b)]).is_err());
    }
}
