// SPDX-License-Identifier: GPL-2.0-only
//! Authenticate whole index streams before parsing anything as an address.
use super::*;

pub(super) struct Index {
    pub(super) pages: [Vec<Page>; 2],
    pub masks: [u8; 2],
    pub prefix: Prefix,
}

fn chain(h: &Header, stream: usize, start: u64, pages: &[Page], mut root: Hash) -> Result<Hash> {
    for (j, page) in pages.iter().enumerate() {
        root = codec::link(h, stream, start + j as u64, root, page)?;
    }
    Ok(root)
}

fn allocate<T>(len: u64) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len.try_into().map_err(|_| "index length overflow")?)
        .map_err(|_| "index allocation failed")?;
    Ok(v)
}

fn dword(p: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(p[offset..offset + 4].try_into().unwrap())
}

fn check_page(h: &Header, kind: u32, page: &Page, number: u64, first: u64, n: u64) -> Result<()> {
    let size = if kind == 3 { 8 } else { 96 };
    let mut canonical = codec::index(h, kind, number, first);
    canonical[28..32].copy_from_slice(&(n as u32).to_le_bytes());
    require(
        page[..64] == canonical[..64] && page[64 + size * n as usize..].iter().all(|&v| v == 0),
        "invalid index page header or padding",
    )
}

pub(super) fn word(p: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(p[offset..offset + 8].try_into().unwrap())
}

pub(in crate::journal::v6) const MAX_INDEX_BYTES: u128 = 8u128 << 30;

pub(in crate::journal::v6) fn index_bytes(pairs: u64, rows: u64, moves: u64, writes: u64) -> u128 {
    // Bound the two cached streams and the larger uniqueness sort.
    // Use wide arithmetic before converting untrusted counts to usize.
    (u128::from(pairs) + u128::from(rows)) * 4096
        + (u128::from(moves) * 4).max(u128::from(writes) * 8)
}

pub(in crate::journal::v6) fn check_budget(
    pairs: u64,
    rows: u64,
    moves: u64,
    writes: u64,
    ext4: bool,
) -> Result<()> {
    let bytes = index_bytes(pairs, rows, moves, writes);
    require(bytes <= MAX_INDEX_BYTES, "v6 index exceeds 8 GiB")?;
    if ext4 {
        require(
            bytes <= crate::inventory::proof::index_limit()? as u128,
            "ext4 index budget",
        )?;
    }
    Ok(())
}

#[test]
fn archive_index_boundaries() {
    // Estimated move counts, B=4096. The next write needs one more ROWS page.
    for (p, a, w, r, bytes) in [
        (55_667_276, 110_451, 76_769_081, 1_836_761, 8_589_933_000),
        (104_466_492, 207_275, 73_027_627, 1_747_244, 8_589_930_840),
    ] {
        assert_eq!(index_bytes(a, r, p, w), bytes);
        assert!(check_budget(a, r, p, w, false).is_ok());
        assert_eq!(
            check_budget(a, r + 1, p, w + 1, false).unwrap_err(),
            "v6 index exceeds 8 GiB"
        );
    }
}

#[test]
fn archive_pairs_cross_signed_boundary_and_page_end() -> Result<()> {
    let (mut h, mut fixed) = crate::journal::v6::fixed::tests::fixture();
    fixed.params.bpg = 32_768;
    h.blocks = 68_719_443_968;
    for (ipg, last) in [(896, 1_879_047_296u32), (512, 1_073_741_312)] {
        h.ipg = [2048, ipg];
        // Entries 504 and 505 straddle the PAIRS page boundary.
        let mut pairs: Vec<_> = (0..502).map(|i| (last + 1 + i, 11 + i)).collect();
        pairs.extend([
            (0x7fff_ffff, 513),
            (0x8000_0000, 514),
            (4_294_965_248, last),
        ]);
        h.moves = pairs.len() as u64;
        let mut packet = Packet::default();
        let prefix = Prefix::default();
        for &(old, new) in &pairs {
            packet.pair(&h, &prefix, old, new);
        }
        let [pages, ..] = packet.pages;
        let mut index = Index {
            pages: [pages, Vec::new()],
            masks: [0; 2],
            prefix,
        };
        index.validate_pairs(&h, &fixed)?;
        assert!(index.pairs().eq(pairs.iter().copied()));
        assert_eq!(index.pair(503), (0x8000_0000, 514));
        assert_eq!(index.pair(504), (4_294_965_248, last));
        assert_eq!(&index.pages[0][1][64..68], &[0, 248, 255, 255]);
        for offset in [64, 68] {
            index.pages[0][1][offset] += 1;
            assert_eq!(
                index.validate_pairs(&h, &fixed).unwrap_err(),
                "invalid inode move"
            );
            index.pages[0][1][offset] -= 1;
        }
    }
    Ok(())
}

impl Index {
    pub fn bytes(&self) -> usize {
        self.pages
            .iter()
            .map(|v| v.capacity() * size_of::<Page>())
            .sum()
    }

    pub fn active(store: &Store<'_>, h: &Header) -> Result<Self> {
        h.validate()?;
        require(
            matches!(
                h.phase,
                Phase::Prepared | Phase::Applying | Phase::Verified | Phase::Rollback
            ),
            "expected active plan",
        )?;
        Self::authenticated(store, h, |prefix| Ok(prefix.root(h, h.target)? == h.plan))
    }

    pub fn sealed(store: &Store<'_>, h: &Header, projection: Target) -> Result<Self> {
        h.validate()?;
        require(
            h.phase == Phase::Planning
                && h.writes != 0
                && h.packets == 1 + (h.writes - 1).div_ceil(h.batch),
            "unfinished planning index",
        )?;
        indexes::verify_handoff(store, h, projection)?;
        Self::authenticated(store, h, |prefix| {
            Ok(projection.point(prefix, h)?.1 == h.checkpoint)
        })
    }

    fn authenticated(
        store: &Store<'_>,
        h: &Header,
        matches: impl Fn(&Prefix) -> Result<bool>,
    ) -> Result<Self> {
        let lengths = std::array::from_fn(|i| h.streams[i + 1].sealed);
        check_budget(
            lengths[0],
            lengths[1],
            h.moves,
            h.writes,
            store.image.audit == Audit::Ext4,
        )?;
        let mut roots = [[ZERO; 2]; 2];
        let mut pages = [allocate(lengths[0])?, allocate(lengths[1])?];
        let mut second = vec![[0; 4096]; 64];
        for i in 0..2 {
            for start in (0..lengths[i]).step_by(64) {
                let n = (lengths[i] - start).min(64) as usize;
                let saved = &mut pages[i];
                saved.resize(saved.len() + n, [0; 4096]);
                let first = &mut saved[start as usize..];
                store.read_sealed(h, i + 1, 0, start, first)?;
                store.read_sealed(h, i + 1, 1, start, &mut second[..n])?;
                let same = roots[i][0] == roots[i][1] && first == &second[..n];
                roots[i][0] = chain(h, i, start, first, roots[i][0])?;
                roots[i][1] = if same {
                    roots[i][0]
                } else {
                    chain(h, i, start, &second[..n], roots[i][1])?
                };
            }
        }
        let mut masks = [0u8; 2];
        let mut matched = None;
        for a in 0..2 {
            for b in 0..2 {
                let pair = [roots[0][a], roots[1][b]];
                let prefix = Prefix {
                    lengths,
                    roots: pair,
                    moves: h.moves,
                    packets: h.packets,
                    built: h.built,
                };
                if matches(&prefix)? {
                    require(
                        matched.get_or_insert(prefix).roots == pair,
                        "ambiguous plan roots",
                    )?;
                    masks[0] |= 1 << a;
                    masks[1] |= 1 << b;
                }
            }
        }
        let prefix = matched.ok_or("no complete authenticated index")?;
        // Only a damaged first copy costs a second pass over the surviving one.
        for i in 0..2 {
            if masks[i] == 2 {
                for (j, chunk) in pages[i].chunks_mut(64).enumerate() {
                    store.read_sealed(h, i + 1, 1, (j * 64) as u64, chunk)?;
                }
                require(
                    chain(h, i, 0, &pages[i], ZERO)? == roots[i][1],
                    "index changed while opening",
                )?;
            }
        }
        let index = Self {
            pages,
            masks,
            prefix,
        };
        index.validate_pairs(h, store.fixed)?;
        index.validate_rows(h, store.fixed)?;
        Ok(index)
    }

    // Only after validate_pairs has proved full pages and canonical counts.
    pub fn pair(&self, i: usize) -> (u32, u32) {
        let page = &self.pages[0][i / 504];
        let at = 64 + (i % 504) * 8;
        (dword(page, at), dword(page, at + 4))
    }

    pub fn pairs(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.pages[0].iter().flat_map(|page| {
            let n = dword(page, 28) as usize;
            page[64..64 + 8 * n]
                .chunks_exact(8)
                .map(|r| (dword(r, 0), dword(r, 4)))
        })
    }

    fn validate_pairs(&self, h: &Header, fixed: &Fixed) -> Result<()> {
        let groups = h.blocks.div_ceil(fixed.params.bpg);
        let [old_max, new_max] = h.ipg.map(|ipg| groups * ipg);
        require(
            !fixed.params.stable || h.moves == 0,
            "moves under stable_inodes",
        )?;
        for (i, page) in self.pages[0].iter().enumerate() {
            let first = i as u64 * 504;
            check_page(h, 3, page, i as u64, first, (h.moves - first).min(504))?;
        }
        let mut destinations = allocate(h.moves)?;
        let mut prev = 10;
        for (old, new) in self.pairs() {
            require(
                prev < old
                    && u64::from(old) <= old_max
                    && new > 10
                    && u64::from(new) <= new_max
                    && old != new,
                "invalid inode move",
            )?;
            prev = old;
            destinations.push(new);
        }
        destinations.sort_unstable();
        require(
            destinations.windows(2).all(|w| w[0] != w[1]),
            "duplicate inode destination",
        )
    }

    // Ranges on disk are derived from W and B, never from an untrusted count.
    pub fn packet(h: &Header, i: u64) -> Result<(u64, u64, Range<usize>)> {
        require(i < h.packets, "packet out of range")?;
        let last = i == h.packets - 1;
        let first = if last { h.writes - 1 } else { i * h.batch };
        let n = if last {
            1
        } else {
            (h.writes - 1 - first).min(h.batch)
        };
        let page = (first / h.batch) * h.batch.div_ceil(42) + (first % h.batch).div_ceil(42);
        let end = page + n.div_ceil(42);
        require(end <= h.streams[2].sealed, "packet beyond ROWS")?;
        Ok((first, n, page as usize..end as usize))
    }

    pub fn rows(&self, range: Range<usize>) -> impl Iterator<Item = &[u8]> {
        self.pages[1][range]
            .iter()
            .flat_map(|p| p[64..64 + dword(p, 28) as usize * 96].chunks_exact(96))
    }

    fn validate_rows(&self, h: &Header, fixed: &Fixed) -> Result<()> {
        let reserved = reserved(h, fixed);
        let mut targets = allocate(h.writes)?;
        let mut undo = 0;
        for i in 0..h.packets {
            let (first, n, pages) = Self::packet(h, i)?;
            for (j, k) in pages.clone().enumerate() {
                let skip = 42 * j as u64;
                check_page(
                    h,
                    4,
                    &self.pages[1][k],
                    k as u64,
                    first + skip,
                    (n - skip).min(42),
                )?;
            }
            let mut previous = None;
            for row in self.rows(pages) {
                let block = word(row, 0);
                let ordinal = targets.len() as u64;
                let pos = reserved.partition_point(|r| r.end <= block);
                require(
                    block < h.blocks
                        && reserved.get(pos).is_none_or(|r| block < r.start)
                        && previous.is_none_or(|prev| prev < block)
                        && word(row, 8) == ordinal,
                    "invalid target, ordering or REDO ordinal",
                )?;
                require(
                    dword(row, 24) == if block == 0 { 2 } else { 1 }
                        && (block != 0 || ordinal == h.writes - 1),
                    "invalid target class or primary position",
                )?;
                match dword(row, 28) {
                    0 => {
                        require(word(row, 16) == undo && undo < h.undo, "invalid UNDO rank")?;
                        undo += 1;
                    }
                    1 => require(
                        block != 0 && word(row, 16) == u64::MAX && row[64..] == ZERO,
                        "invalid free target",
                    )?,
                    _ => return Err("unknown ROWS flags".into()),
                }
                previous = Some(block);
                targets.push(block);
            }
        }
        require(
            targets.len() as u64 == h.writes && undo == h.undo,
            "index count mismatch",
        )?;
        targets.sort_unstable();
        require(
            targets.windows(2).all(|w| w[0] != w[1]),
            "duplicate target across packets",
        )
    }
}
