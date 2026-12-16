// SPDX-License-Identifier: GPL-2.0-only
//! Journal repair for confirmed file EIO and synthetic faults. Logical addresses
//! always come from the original map. Only journal reads follow redirects.
use super::*;
use crate::ffi::Sha256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    Eio,
    Once,
    Mixed,
    Short,
    Write,
    Flush,
    Corrupt,
}

pub(super) struct Patch {
    pub(super) original: usize,
    pub(super) peer: usize,
    pub(super) digest: Hash,
    pub(super) kind: &'static str,
    pub(super) copy: usize,
    pub(super) logical: usize,
}

// One descriptor per affected object, even for a multi-page index.
struct Recheck {
    kind: &'static str,
    offset: usize,
    count: usize,
    copy: usize,
    hash: Hash,
}

#[derive(Default)]
pub(super) struct Io {
    faults: BTreeMap<usize, Fault>,
    pending: Vec<Patch>,
    objects: Vec<Recheck>,
    pub warnings: usize,
    cut: Option<usize>,
}

impl Io {
    pub fn needs_repair(&self) -> bool {
        !self.pending.is_empty()
    }

    #[cfg(test)]
    pub fn injected() -> Self {
        let mut io = Self::default();
        for entry in std::env::var("E4GR_TEST_FAULTS")
            .unwrap_or_default()
            .split_whitespace()
        {
            let (kind, addr) = entry.split_once(':').unwrap();
            let fault = match kind {
                "eio" => Fault::Eio,
                "once" => Fault::Once,
                "mixed" => Fault::Mixed,
                "short" => Fault::Short,
                "write" => Fault::Write,
                "flush" => Fault::Flush,
                "corrupt" => Fault::Corrupt,
                _ => panic!("invalid test fault"),
            };
            assert!(io.faults.insert(addr.parse().unwrap(), fault).is_none());
        }
        io.cut = std::env::var("E4GR_TEST_REPAIR_CUT")
            .ok()
            .map(|x| x.parse().unwrap());
        io
    }

    pub fn opened(&self, h: &Header) -> Result<()> {
        println!(
            "journal op={} seq={} phase={} progress={} cleanup={} spare_used={} capacity={}",
            h.op.iter().map(|v| format!("{v:02x}")).collect::<String>(),
            h.seq,
            h.phase,
            h.progress,
            h.cleanup,
            h.original.len(),
            h.capacity
        );
        for row in h.replacement_rows() {
            println!("{row}");
        }
        require(
            self.faults.keys().all(|&b| {
                b < h.blocks && b != h.control && !h.slots.iter().any(|&a| b == a || b == a + 1)
            }),
            "fault outside journal body",
        )
    }

    pub fn validate(&self, h: &Header, map: &Map) -> Result<()> {
        // Unused capacity is erased on completion but never relocated.
        let used = h.recipe.as_ref().map_or(usize::MAX, |r| r.sizes().1);
        require(
            h.original.iter().all(|&b| {
                h.map_page(b)
                    || map.streams[..2]
                        .iter()
                        .any(|s| s.iter().take(used).any(|a| a == b))
            }),
            "replacement outside journal body",
        )?;
        require(
            self.faults.keys().all(|b| map.reserved.contains(b)),
            "fault outside journal body",
        )?;
        if h.phase == PLANNING {
            require(
                !map.streams
                    .iter()
                    .flat_map(Runs::iter)
                    .any(|b| self.faults.contains_key(&b)),
                "unresolved planning I/O",
            )?;
        }
        Ok(())
    }

    // One exact read, independent of all previously returned buffers.
    fn read<'a>(&mut self, disk: &'a [Block], addr: usize) -> Result<Option<&'a Block>> {
        match self.faults.get(&addr).copied() {
            Some(Fault::Eio) => Ok(None),
            Some(Fault::Once) => {
                self.faults.remove(&addr);
                Ok(None)
            }
            Some(Fault::Mixed) => {
                self.faults.insert(addr, Fault::Once);
                Ok(None)
            }
            Some(Fault::Short) => Err("short read".into()),
            _ => Ok(Some(&disk[addr])),
        }
    }

    // The two hashes cover whole objects. A good page from each bad
    // index must never be combined into a usable index.
    pub fn choose(
        &mut self,
        disk: &[Block],
        h: &Header,
        kind: &'static str,
        offset: usize,
        addresses: [impl ExactSizeIterator<Item = usize> + Clone; 2],
        hash: Hash,
    ) -> Result<usize> {
        let count = addresses[0].len();
        require(count != 0 && addresses[1].len() == count, "object lengths")?;
        let mut good = [true; 2];
        let mut missing = Vec::new();
        let mut shortage = false;
        for copy in 0..2 {
            let mut transient = false;
            let mut digest = Sha256::new()?;
            for (page, original) in addresses[copy].clone().enumerate() {
                let addr = h.physical(original);
                let block = match self.read(disk, addr)? {
                    Some(b) => b,
                    None => match (self.read(disk, addr)?, self.read(disk, addr)?) {
                        (None, None) => {
                            println!(
                                "error=EIO kind={kind} copy={copy} logical={} original={original} physical={addr} retries=2",
                                offset + page
                            );
                            good[copy] = false;
                            if h.original.len() + self.pending.len() + missing.len()
                                < h.capacity as usize
                            {
                                missing.push((copy, page, original));
                            } else {
                                shortage = true;
                            }
                            continue;
                        }
                        (Some(a), Some(b)) if a == b => {
                            transient = true;
                            println!(
                                "warning=transient_read kind={kind} copy={copy} address={addr} retries=2"
                            );
                            b
                        }
                        _ => return Err("inconsistent read probes".into()),
                    },
                };
                digest.update(block)?;
            }
            if transient && good[copy] {
                digest = Sha256::new()?;
                for original in addresses[copy].clone() {
                    digest.update(
                        self.read(disk, h.physical(original))?
                            .ok_or("repeat object read failed")?,
                    )?;
                }
            }
            if good[copy] && digest.finish()? != hash {
                good[copy] = false;
                println!(
                    "warning=hash_mismatch kind={kind} copy={copy} logical={offset} blocks={count}"
                );
            }
        }
        let source = match good {
            [true, true] => {
                require(
                    addresses[0]
                        .clone()
                        .zip(addresses[1].clone())
                        .all(|(a, b)| disk[h.physical(a)] == disk[h.physical(b)]),
                    "copy conflict",
                )?;
                0
            }
            [false, false] => return Err("both copies damaged".into()),
            [first, _] => {
                self.warnings += 1;
                usize::from(!first)
            }
        };
        require(!shortage, "insufficient journal spares")?;
        if !missing.is_empty() {
            self.objects.push(Recheck {
                kind,
                offset,
                count,
                copy: 1 - source,
                hash,
            });
        }
        let mut peers = addresses[source].clone();
        let mut next = 0;
        for (copy, page, original) in missing {
            let peer = h.physical(peers.nth(page - next).ok_or("missing repair peer")?);
            next = page + 1;
            self.pending.push(Patch {
                original,
                peer,
                digest: sha256(&disk[peer]),
                kind,
                copy,
                logical: offset + page,
            });
        }
        Ok(source)
    }

    // The snapshot cannot change the validated index between preflight
    // and replay. Payloads are still checked again at each use.
    pub fn payload<'a>(
        &self,
        disk: &'a [Block],
        h: &Header,
        map: &Map,
        offset: usize,
        hash: Hash,
    ) -> Result<&'a Block> {
        for stream in &map.streams[..2] {
            let addr = h.physical(stream.at(offset));
            match self.faults.get(&addr) {
                Some(Fault::Eio) => continue,
                Some(Fault::Short | Fault::Mixed | Fault::Once) => {
                    return Err("unexpected replay read error".into());
                }
                _ => (),
            }
            if sha256(&disk[addr]) == hash {
                return Ok(&disk[addr]);
            }
        }
        Err("both copies damaged".into())
    }

    fn verify(&mut self, disk: &[Block], h: &Header, map: &Map) -> Result<()> {
        let objects = std::mem::take(&mut self.objects);
        for obj in &objects {
            let mut digest = Sha256::new()?;
            for i in obj.offset..obj.offset + obj.count {
                let original = if obj.kind == "map" {
                    h.maps[obj.copy] + i
                } else {
                    map.streams[obj.copy].at(i)
                };
                let data = self
                    .read(disk, h.physical(original))?
                    .ok_or("replacement read EIO")?;
                digest.update(data)?;
            }
            require(
                digest.finish()? == obj.hash,
                "reconstructed object mismatch",
            )?;
        }
        self.objects = objects;
        Ok(())
    }

    // Called only after checking dependencies, direction, W and the current
    // pair. A cut leaves an ordinary snapshot, potentially with a single slot.
    pub fn relocate(&mut self, disk: &mut [Block], h: &mut Header, map: &Map) -> Result<bool> {
        if self.pending.is_empty() {
            return Ok(true);
        }
        require(
            h.cleanup < 2 && h.original.len() + self.pending.len() <= h.capacity as usize,
            "insufficient journal spares",
        )?;
        let mut next = h.clone();
        next.seq += 1;
        next.original
            .extend(self.pending.iter().map(|p| p.original));
        require(next.follows(h), "invalid replacement transition")?;
        let mut left = self.cut.unwrap_or(usize::MAX);
        for i in 0..self.pending.len() {
            let p = &self.pending[i];
            if left == 0 {
                return Ok(false);
            }
            let addr = h.spare + h.original.len() + i;
            require(
                self.faults.get(&addr) != Some(&Fault::Write),
                "spare write error",
            )?;
            require(sha256(&disk[p.peer]) == p.digest, "repair peer changed")?;
            let data = disk[p.peer];
            self.store(disk, addr, &data)?;
            left -= 1;
            if self.faults.get(&addr) == Some(&Fault::Corrupt) {
                disk[addr][0] ^= 1;
            }
        }
        for p in &self.pending {
            let addr = next.physical(p.original);
            require(
                self.faults.get(&addr) != Some(&Fault::Flush),
                "spare flush error",
            )?;
            require(sha256(&disk[addr]) == p.digest, "spare verification")?;
        }
        self.verify(disk, &next, map)?;
        if !next.publish_until(disk, &mut left, self)? {
            return Ok(false);
        }
        let published = scan(disk)?;
        require(
            published == next && next.positions().iter().all(|&a| disk[a] == next.encode()),
            "unconfirmed replacement table",
        )?;
        self.verify(disk, &published, map)?;
        for p in self.pending.drain(..) {
            println!(
                "relocated seq={} phase={} kind={} copy={} logical={} original={} physical={} error=EIO retries=2 peer=verified spare={} used={} capacity={} cleanup={}",
                next.seq,
                next.phase,
                p.kind,
                p.copy,
                p.logical,
                p.original,
                h.physical(p.original),
                next.physical(p.original),
                next.original.len(),
                next.capacity,
                next.cleanup
            );
        }
        self.objects.clear();
        *h = published;
        Ok(left != 0)
    }

    pub fn erase(&mut self, disk: &mut [Block], addr: usize) -> Result<bool> {
        let fault = self.faults.get(&addr).copied();
        if fault != Some(Fault::Write) {
            self.store(disk, addr, &[0; BS])?;
        }
        let ok = !matches!(fault, Some(Fault::Write | Fault::Flush | Fault::Corrupt))
            && matches!(self.read(disk, addr),Ok(Some(p)) if zero(p));
        if !ok {
            println!("cleanup=held address={addr} pointers=retained");
        }
        Ok(ok)
    }
}
#[test]
fn replacements_are_a_separate_append_only_transition() {
    let h = Header {
        phase: APPLYING,
        progress: 2,
        seq: 5,
        root_len: 4,
        root: [7; 32],
        manifests: [[1; 32], [2; 32]],
        ..test_header()
    };
    let patched = Header {
        seq: 6,
        original: vec![100, 542, 789],
        ..h.clone()
    };
    assert!(patched.follows(&h));
    assert_eq!(
        Header::decode(&patched.encode(), h.blocks, h.slots, 0).unwrap(),
        patched
    );
    let next = Header {
        seq: 7,
        original: vec![100, 542, 789, 100],
        ..patched.clone()
    };
    assert!(next.follows(&patched));
    assert_eq!(next.physical(100), h.spare + 3);
    assert_eq!(next.physical(h.spare), h.spare);
    assert!(next.next(APPLYING, 3).follows(&next));
    for bad in [
        Header {
            progress: 3,
            ..next.clone()
        },
        Header {
            phase: ROLLBACK,
            progress: 0,
            ..next.clone()
        },
        Header {
            original: vec![100, 541, 789, 100],
            ..next.clone()
        },
        Header {
            original: vec![100, 542],
            ..next.clone()
        },
        Header {
            seq: 8,
            ..next.clone()
        },
    ] {
        assert!(!bad.follows(&patched));
    }
    for addr in [
        0,
        h.control,
        h.spare,
        h.slots[0],
        h.slots[1] + 1,
        h.blocks,
        usize::MAX,
    ] {
        let bad = Header {
            original: vec![addr],
            ..patched.clone()
        };
        assert!(Header::decode(&bad.encode(), h.blocks, h.slots, 0).is_err());
    }
    let mut bad = patched.encode();
    put32(&mut bad, 356, 257);
    assert!(Header::decode(&bad, h.blocks, h.slots, 0).is_err());
    let committed = Header {
        seq: 13,
        phase: COMMITTED,
        progress: 0,
        cleanup: 1,
        ..h
    };
    let repaired = Header {
        seq: 14,
        original: vec![100],
        ..committed.clone()
    };
    assert!(repaired.follows(&committed));
    assert!(
        !Header {
            original: vec![500],
            ..repaired.clone()
        }
        .follows(&committed)
    );
    let end = repaired.next(COMMITTED, 0);
    assert!(
        !Header {
            seq: 16,
            original: vec![100, 101],
            ..end.clone()
        }
        .follows(&end)
    );
}

#[test]
fn fragmented_peer_and_whole_object_selection() {
    let mut disk = vec![[0; BS]; 1024];
    let h = test_header();
    let addresses: [&[usize]; 2] = [&[501, 702, 703], &[800, 801, 690]];
    for pages in addresses {
        for (i, &addr) in pages.iter().enumerate() {
            disk[addr].fill((i + 1) as u8);
        }
    }
    let bytes = [[1; BS], [2; BS], [3; BS]];
    let hash = sha256(bytes.as_flattened());
    let mut io = Io::default();
    io.faults.insert(702, Fault::Eio);
    io.faults.insert(703, Fault::Eio);
    assert_eq!(
        io.choose(
            &disk,
            &h,
            "index",
            0,
            addresses.map(|s| s.iter().copied()),
            hash
        )
        .unwrap(),
        1
    );
    assert_eq!(io.pending.len(), 2);
    assert_eq!(io.pending[0].peer, 801);
    assert_eq!(io.pending[1].peer, 690);
    io.faults.insert(800, Fault::Eio);
    assert!(
        io.choose(
            &disk,
            &h,
            "index",
            0,
            addresses.map(|s| s.iter().copied()),
            hash
        )
        .is_err()
    );
}
