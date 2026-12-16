// SPDX-License-Identifier: GPL-2.0-only
//! Compare occupied inode sets. Only the subsequent object walk needs pairs.
//! Removing opposite endpoints from independent sets allows arbitrary cycles.
use super::*;

pub(super) struct Sets {
    pub bits: [Vec<u8>; 2],
    pub bytes: usize,
}

#[derive(Debug)]
pub(super) struct Mapping {
    source: Vec<u8>,
    pub moves: Vec<(u32, u32)>,
    pub occupied: u64,
}

impl Mapping {
    pub fn numbers(&self) -> impl Iterator<Item = u32> + '_ {
        self.source.iter().enumerate().flat_map(|(i, &byte)| {
            let mut bits = byte;
            std::iter::from_fn(move || {
                if bits == 0 {
                    return None;
                }
                let n = i * 8 + bits.trailing_zeros() as usize + 1;
                bits &= bits - 1;
                Some(n as u32)
            })
        })
    }
}

impl Sets {
    pub fn new(groups: u32, ipg: [u32; 2], limit: usize) -> Result<Self> {
        let mut bits = [Vec::new(), Vec::new()];
        let mut bytes = 0;
        for (dst, p) in bits.iter_mut().zip(ipg) {
            let count = groups.checked_mul(p).ok_or("inode capacity overflow")?;
            let len = count.div_ceil(8) as usize;
            require(len <= limit - bytes, "inode bitmap budget")?;
            dst.try_reserve_exact(len)
                .map_err(|_| "inode bitmap allocation")?;
            bytes += dst.capacity();
            require(bytes <= limit, "inode bitmap budget")?;
            dst.resize(len, 0);
        }
        Ok(Self { bits, bytes })
    }

    fn take(bits: &mut [u8], n: u32, side: &str) -> Result<()> {
        let bit = n.checked_sub(1).ok_or("zero inode")? as usize;
        let Some(byte) = bits.get_mut(bit / 8) else {
            return Err(format!("{side} inode {n} outside capacity"));
        };
        let mask = 1 << (bit % 8);
        if *byte & mask == 0 {
            return Err(format!("{side} inode {n} is free or already paired"));
        }
        *byte &= !mask;
        Ok(())
    }

    fn remove(&mut self, pins: plan::Pins, old: u32, new: u32) -> Result<()> {
        require(pins.movable(old) && pins.movable(new), "pinned inode pair")?;
        Self::take(&mut self.bits[0], old, "source")?;
        Self::take(&mut self.bits[1], new, "target")
    }

    fn retained(&self) -> Result<u64> {
        let [source, target] = &self.bits;
        let shared = source.len().min(target.len());
        // Inode numbers are global. Group boundaries can move, and a
        // longer bitmap can only have zeros beyond the shorter version.
        let longer = if source.len() > target.len() {
            source
        } else {
            target
        };
        let diff = source
            .iter()
            .zip(target)
            .position(|(a, b)| a != b)
            .or_else(|| {
                longer[shared..]
                    .iter()
                    .position(|&b| b != 0)
                    .map(|i| shared + i)
            });
        if let Some(i) = diff {
            return Err(mismatch(
                i,
                source.get(i).copied().unwrap_or(0),
                target.get(i).copied().unwrap_or(0),
            ));
        }
        Ok(crate::geometry::count(&source[..shared]))
    }

    // The structural pass already checked ordering, uniqueness, padding
    // and counts. Bind this reread (including the non-pair pages) to it.
    pub fn verify(
        mut self,
        h: &Header,
        pins: plan::Pins,
        targets: usize,
        pairs: usize,
        fetch: impl Fn(u64, &mut Block) -> Result<()>,
        object_budget: Option<usize>,
    ) -> Result<Option<Mapping>> {
        let mut moves = Vec::new();
        if let Some(limit) = object_budget {
            let max = limit / size_of::<(u32, u32)>();
            require(pairs <= max, "object mapping budget")?;
            moves
                .try_reserve_exact(pairs)
                .map_err(|_| "object mapping allocation")?;
            require(moves.capacity() <= max, "object mapping budget")?;
        }
        if pairs != 0 {
            let first = 1 + targets.div_ceil(46);
            require(
                first + pairs.div_ceil(512) == h.root_len,
                "inode pair page count",
            )?;
            let mut digest = Sha256::new()?;
            let mut page = [0; BS];
            let mut left = pairs;
            for j in 0..h.root_len {
                fetch(j as u64, &mut page)?;
                digest.update(&page)?;
                if j >= first {
                    for row in page.chunks_exact(8).take(left) {
                        let (a, b) = (word(row, 0), word(row, 4));
                        self.remove(pins, a, b)?;
                        if object_budget.is_some() {
                            moves.push((a, b));
                        }
                        left -= 1;
                    }
                }
            }
            require(
                left == 0 && digest.finish()? == h.root,
                "index changed during inode check",
            )?;
        }
        let retained = self.retained()?;
        println!(
            "inode_check occupied={} moved={pairs} retained={retained} bitmap_bytes={} bijective=true",
            retained + pairs as u64,
            self.bytes
        );
        // Only restore source bits after confirming the entire index hash
        // and the retained set. The target bitmap is no longer needed.
        Ok(object_budget.map(|_| {
            let [mut source, _] = self.bits;
            for &(old, _) in &moves {
                let bit = (old - 1) as usize;
                source[bit / 8] |= 1 << (bit % 8);
            }
            Mapping {
                source,
                moves,
                occupied: retained + pairs as u64,
            }
        }))
    }
}

fn mismatch(byte: usize, source: u8, target: u8) -> String {
    let bit = (source ^ target).trailing_zeros();
    let n = byte * 8 + bit as usize + 1;
    let side = if source & (1 << bit) != 0 {
        "source"
    } else {
        "target"
    };
    format!("retained inode {n} only in {side}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const FREE: plan::Pins = plan::Pins {
        lpf: 0,
        orphan: 0,
        stable: false,
    };

    fn set(bits: &mut [u8], n: usize) {
        bits[(n - 1) / 8] |= 1 << ((n - 1) % 8);
    }

    #[test]
    fn compare_all_small_maps_with_explicit_forward_mapping() {
        // For each of 11..14: retain, or point at any of the other three.
        // Include non-injective choices and moves from an unoccupied slot.
        for code in 0..256 {
            let to: [usize; 4] = std::array::from_fn(|i| (code >> (2 * i)) & 3);
            for source in 0u8..16 {
                let mut expected = 0u8;
                let mut valid = true;
                for (i, &dest) in to.iter().enumerate() {
                    if source & (1 << i) == 0 {
                        valid &= dest == i;
                    } else {
                        valid &= expected & (1 << dest) == 0;
                        expected |= 1 << dest;
                    }
                }
                for target in 0u8..16 {
                    let mut sets = Sets::new(1, [16, 16], 4).unwrap();
                    sets.bits[0][1] = source << 2;
                    sets.bits[1][1] = target << 2;
                    let result = to
                        .iter()
                        .enumerate()
                        .filter(|&(i, &d)| i != d)
                        .try_for_each(|(i, &d)| sets.remove(FREE, 11 + i as u32, 11 + d as u32))
                        .and_then(|_| sets.retained());
                    assert_eq!(
                        result.is_ok(),
                        valid && target == expected,
                        "source={source} target={target} to={to:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn cycle_crosses_pair_pages_and_covers_index_padding() {
        let mut index = [[0; BS]; 4];
        let mut sets = Sets::new(1, [528, 544], 134).unwrap();
        for i in 0..513 {
            let row = &mut index[2 + i / 512][i % 512 * 8..];
            put32(row, 0, 11 + i as u32);
            put32(row, 4, 11 + ((i + 1) % 513) as u32);
            for side in &mut sets.bits {
                set(side, 11 + i);
            }
        }
        let h = Header {
            root: sha256(index.as_flattened()),
            root_len: 4,
            ..test_header()
        };
        let verify = |flip: Option<u64>, budget| {
            let copy = Sets {
                bits: sets.bits.clone(),
                bytes: sets.bytes,
            };
            copy.verify(
                &h,
                FREE,
                1,
                513,
                |j, out| {
                    *out = index[j as usize];
                    if flip == Some(j) {
                        out[BS - 1] ^= 1;
                    }
                    Ok(())
                },
                budget,
            )
        };
        assert!(verify(None, None).unwrap().is_none());
        assert_eq!(
            verify(None, Some(513 * 8 - 1)).unwrap_err(),
            "object mapping budget"
        );
        let map = verify(None, Some(513 * 8)).unwrap().unwrap();
        assert!(map.numbers().eq(11..=523));
        assert_eq!(map.moves.len(), 513);
        assert_eq!(map.moves[512], (523, 11));
        for page in [0, 1, 3] {
            assert_eq!(
                verify(Some(page), Some(513 * 8)).unwrap_err(),
                "index changed during inode check"
            );
        }
    }

    #[test]
    fn pins_are_checked_in_both_directions_even_with_empty_pairs() {
        let pins = plan::Pins {
            lpf: 11,
            orphan: 513,
            stable: false,
        };
        let stable = plan::Pins {
            stable: true,
            ..pins
        };
        let h = test_header();
        for n in [0, 1, 2, 8, 10, 11, 513] {
            for (a, b) in [(n, 12), (12, n)] {
                let mut sets = Sets::new(1, [528, 528], 132).unwrap();
                assert_eq!(sets.remove(pins, a, b).unwrap_err(), "pinned inode pair");
            }
        }
        assert!(FREE.movable(11));
        stable.check(stable, &h, 0).unwrap();
        assert!(stable.check(stable, &h, 1).is_err());
        for changed in [
            stable,
            plan::Pins { lpf: 0, ..pins },
            plan::Pins {
                orphan: 514,
                ..pins
            },
        ] {
            assert_eq!(
                pins.check(changed, &h, 0).unwrap_err(),
                "changed inode pins"
            );
        }
    }

    #[test]
    fn capacity_tail_and_bitmap_budget_are_exact() {
        for ipg in [[16, 48], [48, 16]] {
            assert!(Sets::new(1, ipg, 7).is_err());
            let mut sets = Sets::new(1, ipg, 8).unwrap();
            for side in &mut sets.bits {
                set(side, 16);
            }
            assert_eq!(sets.retained().unwrap(), 1);
            let wide = usize::from(ipg[1] > ipg[0]);
            set(&mut sets.bits[wide], 48);
            assert!(sets.retained().unwrap_err().contains("retained inode 48"));
            assert!(Sets::take(&mut sets.bits[wide], u32::MAX, "test").is_err());
        }
        assert!(Sets::new(u32::MAX, [16, 16], usize::MAX).is_err());
    }
}
