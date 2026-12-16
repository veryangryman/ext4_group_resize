// SPDX-License-Identifier: GPL-2.0-only
//! Verify W in descriptor order on a single immutable index and map copy.
//! No assumption of global batch order and no temporary writes to S.
use super::{
    bounded::{Geometry, field},
    *,
};
use crate::ffi::Sha256;

const ROW: usize = 88;
const PER: u64 = (BS / ROW) as u64;
const MAX_BYTES: usize = 64 << 10;

struct Index {
    rows: u64,
    pages: u64,
    root: Hash,
}

#[derive(Debug)]
struct Stats {
    bytes: usize,
    passes: u64,
}

fn disjoint(sorted: &[u64], start: u64, end: u64) -> Result<()> {
    let i = sorted.partition_point(|&x| x < start);
    require(
        sorted.get(i).is_none_or(|&x| x >= end),
        "invalid plan target",
    )
}

pub(super) fn check_ranges(
    g: Geometry,
    map_hash: Hash,
    read_map: impl Fn(u64, &mut Block) -> Result<()>,
    sorted: &[u64],
) -> Result<()> {
    for (a, b) in g.fixed()? {
        disjoint(sorted, a, b)?;
    }
    // Include unused capacity of both data streams and all of S.
    // Never trust a partial or changed copy.
    g.walk(map_hash, read_map, |_, _, start, len| {
        require(
            start < g.blocks && len > 0 && len <= g.blocks - start,
            "journal range",
        )?;
        disjoint(sorted, start, start + len)
    })
}

impl Index {
    // Hash all pages each time, including the prefix and the inode pairs.
    // Rows before 'first' have already been compared with every later row.
    fn window(
        &self,
        read: &impl Fn(u64, &mut Block) -> Result<()>,
        geometry: Geometry,
        map_hash: Hash,
        first: u64,
        end: u64,
        targets: &mut Vec<u64>,
    ) -> Result<()> {
        let mut page = [0; BS];
        let mut hash = Sha256::new()?;
        targets.clear();
        for j in 0..self.pages {
            read(j, &mut page)?;
            hash.update(&page)?;
            if j == 0 {
                require(
                    &page[..8] == b"E4GRPLN1"
                        && field(&page, 24) == self.rows
                        && field(&page, 56) == self.pages
                        && page[168..200] == map_hash
                        && 1 + self.rows.div_ceil(PER) + field(&page, 48).div_ceil(512)
                            == self.pages,
                    "target index layout",
                )?;
                continue;
            }
            if j > self.rows.div_ceil(PER) {
                continue;
            }
            let base = (j - 1) * PER;
            for (pos, row) in (base..self.rows).zip(page.chunks_exact(ROW)) {
                if pos < first {
                    continue;
                }
                let addr = field(row, 0);
                require(addr < geometry.blocks, "invalid plan target")?;
                if pos < end {
                    targets.push(addr);
                    if pos + 1 == end {
                        targets.sort_unstable();
                        require(
                            targets.windows(2).all(|p| p[0] != p[1]),
                            "invalid plan target",
                        )?;
                    }
                } else if addr >= targets[0] && addr <= targets[targets.len() - 1] {
                    require(targets.binary_search(&addr).is_err(), "invalid plan target")?;
                }
            }
        }
        require(hash.finish()? == self.root, "target index hash mismatch")
    }

    fn verify(
        &self,
        g: Geometry,
        map_hash: Hash,
        read_map: impl Fn(u64, &mut Block) -> Result<()>,
        read_index: impl Fn(u64, &mut Block) -> Result<()>,
        bytes: usize,
    ) -> Result<Stats> {
        require(
            self.rows > 0
                && self.rows <= g.blocks
                && self.pages <= g.blocks
                && self.pages > self.rows.div_ceil(PER),
            "target index bounds",
        )?;
        let limit =
            (bytes / size_of::<u64>()).min(usize::try_from(self.rows).unwrap_or(usize::MAX));
        require(limit > 0, "target address budget")?;
        let mut targets = Vec::new();
        targets
            .try_reserve_exact(limit)
            .map_err(|_| "target address allocation")?;
        require(
            targets.capacity() <= bytes / size_of::<u64>(),
            "target address budget",
        )?;
        let mut first = 0u64;
        let mut passes = 0;
        while first < self.rows {
            let end = first + (self.rows - first).min(limit as u64);
            self.window(&read_index, g, map_hash, first, end, &mut targets)?;
            check_ranges(g, map_hash, &read_map, &targets)?;
            first = end;
            passes += 1;
        }
        Ok(Stats {
            bytes: targets.capacity() * size_of::<u64>(),
            passes,
        })
    }
}

#[cfg(test)]
pub(super) fn test_limit(bytes: usize) -> Result<usize> {
    Ok(std::env::var("E4GR_TEST_TARGET_BYTES")
        .ok()
        .map(|v| v.parse::<usize>().map_err(|_| "invalid target budget"))
        .transpose()?
        .unwrap_or(bytes)
        .min(bytes))
}

fn check(
    h: &Header,
    n: usize,
    copy: usize,
    read_map: impl Fn(u64, &mut Block) -> Result<()>,
    read_index: impl Fn(u64, &mut Block) -> Result<()>,
) -> Result<()> {
    #[cfg(not(test))]
    let bytes = MAX_BYTES;
    #[cfg(test)]
    let bytes = test_limit(MAX_BYTES)?;
    let index = Index {
        rows: n as u64,
        pages: h.root_len as u64,
        root: h.root,
    };
    let stats = index.verify(h.into(), h.map_hash, read_map, read_index, bytes)?;
    println!(
        "target_validation rows={n} passes={} address_bytes={} map_copy={copy}",
        stats.passes, stats.bytes
    );
    Ok(())
}

impl Map {
    pub fn check_targets<'a>(
        &self,
        disk: &[Block],
        h: &Header,
        n: usize,
        page: impl Fn(usize) -> &'a Block,
    ) -> Result<()> {
        let copy = self.selected.ok_or("missing verified map copy")?;
        check(
            h,
            n,
            copy,
            |j, b| {
                *b = disk[h.physical(h.maps[copy] + j as usize)];
                Ok(())
            },
            |j, b| {
                *b = *page(j as usize);
                Ok(())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn geometry(rows: u64) -> Geometry {
        Geometry {
            blocks: 75_198_509_434,
            rows,
            slots: [21, 31],
            maps: [1000, 20_000],
            spare: 60,
            capacity: 256,
            control: 45,
        }
    }

    #[test]
    fn windows_cover_boundaries_and_recheck_both_inputs() {
        let mut g = geometry(3);
        g.blocks = u64::MAX;
        let base = 1u64 << 48;
        let mut map = [0; BS];
        for (id, b) in map.chunks_exact_mut(32).take(3).enumerate() {
            put32(b, 0, id as u32);
            b[16..24].copy_from_slice(&(base + 256 * id as u64).to_le_bytes());
            put(b, 24, 128);
        }
        let digest = sha256(&map);
        // Three descriptor pages followed by one page of inode pairs.
        const N: usize = 97;
        let mut pages = [[0; BS]; 5];
        pages[0][..8].copy_from_slice(b"E4GRPLN1");
        put(&mut pages[0], 24, N);
        put(&mut pages[0], 48, 1);
        put(&mut pages[0], 56, 5);
        pages[0][168..200].copy_from_slice(&digest);
        let mut values = std::array::from_fn::<_, N, _>(|i| base - 1 - i as u64);
        values[0] = u64::MAX - 1;
        values[1] = base + 128;
        values[N - 1] = 0;
        let verify = |values: [u64; N], capacity: usize, damage: usize| {
            let mut p = pages;
            for (i, a) in values.iter().enumerate() {
                let off = i % 46 * ROW;
                p[1 + i / 46][off..off + 8].copy_from_slice(&a.to_le_bytes());
            }
            let index = Index {
                rows: N as u64,
                pages: 5,
                root: sha256(p.as_flattened()),
            };
            let pass = Cell::new(0);
            index.verify(
                g,
                digest,
                |j, b| {
                    assert_eq!(j, 0);
                    *b = map;
                    if pass.get() == 2 && damage == 1 {
                        b[16] ^= 1;
                    }
                    Ok(())
                },
                |i, b| {
                    if i == 0 {
                        pass.set(pass.get() + 1);
                    }
                    *b = p[i as usize];
                    if pass.get() == 2 {
                        if damage == 2 && i == 4 {
                            b[0] ^= 1;
                        }
                        if damage == 3 && i == 1 {
                            return Err("index read failure".into());
                        }
                    }
                    Ok(())
                },
                capacity * 8,
            )
        };
        for k in [1, 2, 7, 45, 46, 47, 96, 97, 128] {
            let stats = verify(values, k, 0).unwrap();
            assert_eq!(stats.passes as usize, N.div_ceil(k));
            assert_eq!(stats.bytes, 8 * k.min(N));
            for (i, j) in [(0, 1), (45, 46), (46, 92), (0, 96), (1, 95)] {
                let mut bad = values;
                bad[j] = bad[i];
                assert_eq!(verify(bad, k, 0).unwrap_err(), "invalid plan target");
            }
        }
        for (a, b) in g
            .fixed()
            .unwrap()
            .into_iter()
            .chain((0..3).map(|i| (base + i * 256, base + i * 256 + 128)))
        {
            for addr in [a, a + (b - a) / 2, b - 1] {
                let mut bad = values;
                bad[N - 1] = addr;
                assert_eq!(verify(bad, 46, 0).unwrap_err(), "invalid plan target");
            }
        }
        let mut bad = values;
        bad[0] = u64::MAX;
        assert_eq!(verify(bad, 46, 0).unwrap_err(), "invalid plan target");
        for (failure, reason) in [
            (1, "map hash mismatch"),
            (2, "target index hash mismatch"),
            (3, "index read failure"),
        ] {
            assert_eq!(verify(values, 46, failure).unwrap_err(), reason);
        }
    }

    #[test]
    #[ignore = "requires the isolated map-memory.sh fixture"]
    fn file_profile() -> Result<()> {
        use std::{fs::File, os::unix::fs::FileExt};
        let bytes = std::env::var("E4GR_TEST_MAP_BYTES")
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let g = geometry(1 << 20);
        let hash = |name| -> Hash { std::fs::read(name).unwrap().try_into().unwrap() };
        let map_hash = hash("map.sha256");
        let map = File::open("map.bin").unwrap();
        let descriptors = File::open("targets.bin").unwrap();
        let index = Index {
            rows: 393216,
            pages: descriptors.metadata().unwrap().len() / BS as u64,
            root: hash("targets.sha256"),
        };
        let calls = Cell::new(0u64);
        let read_map = |j, b: &mut Block| {
            calls.set(calls.get() + 1);
            map.read_exact_at(b, j * BS as u64)
                .map_err(|e| e.to_string())
        };
        let checked = bounded::Checked::open(g, map_hash, bytes, read_map)?;
        assert!(index.pages + index.rows <= checked.lengths[0]);
        calls.set(0);
        let index_reads = Cell::new(0u64);
        let result = index.verify(
            g,
            map_hash,
            read_map,
            |j, b| {
                index_reads.set(index_reads.get() + 1);
                descriptors
                    .read_exact_at(b, j * BS as u64)
                    .map_err(|e| e.to_string())
            },
            bytes,
        );
        if std::env::var_os("E4GR_TEST_MAP_OVERLAP").is_some() {
            assert_eq!(result.unwrap_err(), "invalid plan target");
            println!(
                "target_collision index_reads={} map_reads={}",
                index_reads.get(),
                calls.get()
            );
        } else {
            let stats = result?;
            assert_eq!(stats.passes, index.rows.div_ceil((bytes / 8) as u64));
            assert_eq!(index_reads.get(), stats.passes * index.pages);
            assert_eq!(calls.get(), stats.passes * g.rows.div_ceil(128));
            println!(
                "address_bytes={} passes={} index_reads={} map_reads={}",
                stats.bytes,
                stats.passes,
                index_reads.get(),
                calls.get()
            );
        }
        Ok(())
    }
}
