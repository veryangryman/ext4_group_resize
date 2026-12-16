// SPDX-License-Identifier: GPL-2.0-only
//! Structural checks on the active E4GRPLN1 index before any payload reads.
use super::*;

pub(super) fn verify(
    h: &Header,
    map: &bounded::Checked<impl Fn(u64, &mut Block) -> Result<()>>,
    read_map: impl Fn(u64, &mut Block) -> Result<()>,
    read: &impl Fn(usize, &mut Block, bool) -> Result<Page>,
    check: Check,
    result: &mut Verified,
) -> Result<()> {
    let (check, stream) = match check {
        Check::Forward => (Check::Recovery(None), Some(0)),
        Check::Undo(start) => (Check::Recovery(start), Some(1)),
        _ => (check, None),
    };
    let original = |s, j: usize| {
        map.lookup(s, j as u64)?
            .map(|x| x as usize)
            .ok_or_else(|| "index outside map".into())
    };
    let (index, missing) = compare(h, read, ("index", 0..h.root_len, h.root), &original, true)?;
    let selected = index.selected;
    let fetch = |j: u64, page: &mut Block| {
        let addr = h.physical(original(selected, j as usize)?);
        require(
            read(addr, page, false)? == Page::Exact,
            "index reread failed",
        )
    };
    let mut prefix = [0; BS];
    fetch(0, &mut prefix)?;
    let [n, u, pairs] = reader::counts(h, map.lengths[0] as usize, &prefix)?;

    // The legacy fixture has no counts in its header. Now we know the
    // actual used prefix of each data stream, including redo and undo.
    if h.recipe.is_none() {
        let mut pending: Vec<_> = h
            .original
            .iter()
            .copied()
            .filter(|&x| !h.map_page(x))
            .collect();
        let used = (h.root_len + n + u) as u64;
        map.walk(|s, off, start, len| {
            if s < 2 && off < used {
                let end = start + len.min(used - off);
                pending.retain(|&x| (x as u64) < start || x as u64 >= end);
            }
            Ok(())
        })?;
        require(pending.is_empty(), "replacement outside plan")?;
    }
    let stats = rows(
        h,
        &prefix,
        [n, u, pairs],
        read_map,
        fetch,
        crate::inventory::proof::index_limit()?,
    )?;
    stats.report(n, result.map.selected);
    let passes = stats.pairs;
    let copies = index.digests.iter().filter(|&&x| x == Some(h.root)).count();
    let suffix = if check.payloads() {
        ""
    } else {
        " payload_check=not_run"
    };
    println!(
        "index_check pages={} copies={copies} selected={selected} missing={} redo={n} undo={u} pairs={pairs} pair_passes={passes}{suffix}",
        h.root_len,
        missing.len()
    );
    result.add_missing(h, missing)?;
    result.index = Some(index);
    let mut overlay = check
        .projection()
        .then(|| overlay::Overlay::new(n, u))
        .transpose()?;
    if stream == Some(1) {
        result.undo_ends = overlay
            .as_mut()
            .ok_or("missing undo projection")?
            .undo_counts(h.batches())?;
    }
    if check.payloads() {
        result.payload = Some(payload::verify(
            h,
            map,
            [n, u],
            fetch,
            read,
            result,
            overlay.as_mut(),
        )?);
    }
    if let Check::State(start)
    | Check::Overlay(start)
    | Check::Views(start)
    | Check::Objects(start)
    | Check::Recovery(start) = check
    {
        result.current = Some(current::verify(h, n, start, fetch, read)?);
    }
    if let Some(mut overlay) = overlay {
        if matches!(check, Check::Recovery(_)) {
            meter::phase("verify_views_setup")?;
        }
        let order = stream.map(|side| overlay.replay_order(side)).transpose()?;
        overlay.check(h, map, check, read, pairs, fetch)?;
        if matches!(check, Check::Recovery(_)) {
            meter::phase("verify_views_finish")?;
        }
        if let Some((side, order)) = stream.zip(order) {
            result.replay = overlay.into_replay(side, order);
        }
    }
    Ok(())
}

// A sorted window detects duplicates inside it and against every later
// entry. Earlier windows already covered the prefix, including cross-page
// collisions. Neither targets across batches nor destinations are ordered.
struct Window<T> {
    values: Vec<T>,
    range: Range<usize>,
}

impl<T: Ord> Window<T> {
    fn new(first: usize, count: usize, bytes: usize) -> Result<Self> {
        let mut len = (count - first).min(bytes / size_of::<T>());
        require(first == count || len > 0, "target address budget")?;
        let mut values = Vec::new();
        // A stricter process limit can make the runtime budget optimistic.
        while values.try_reserve_exact(len).is_err() {
            len /= 2;
            require(len > 0, "index window allocation")?;
        }
        require(
            values.capacity() <= bytes / size_of::<T>(),
            "index window budget",
        )?;
        Ok(Self {
            values,
            range: first..first + len,
        })
    }

    fn push(&mut self, pos: usize, value: T, error: &'static str) -> Result<()> {
        if pos < self.range.start {
            return Ok(());
        }
        if pos < self.range.end {
            self.values.push(value);
            if pos + 1 == self.range.end {
                self.values.sort_unstable();
                require(self.values.windows(2).all(|w| w[0] != w[1]), error)?;
            }
        } else if value >= self.values[0] && value <= self.values[self.values.len() - 1] {
            require(self.values.binary_search(&value).is_err(), error)?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Stats {
    targets: usize,
    pairs: usize,
    address_bytes: usize,
    destination_bytes: usize,
}

impl Stats {
    pub(super) fn report(&self, n: usize, copy: usize) {
        println!(
            "target_validation rows={n} passes={} address_bytes={} map_copy={copy} destination_bytes={} structural_passes={}",
            self.targets,
            self.address_bytes,
            self.destination_bytes,
            self.targets.max(self.pairs)
        );
    }
}

// Both the staged and active index have a canonical prefix. Hash the
// complete selected copy on EVERY pass, even if only one window remains.
// Descriptor pages precede pair pages, so their buffers never coexist.
pub(super) fn rows(
    h: &Header,
    prefix: &Block,
    [n, u, pairs]: [usize; 3],
    read_map: impl Fn(u64, &mut Block) -> Result<()>,
    fetch: impl Fn(u64, &mut Block) -> Result<()>,
    bytes: usize,
) -> Result<Stats> {
    #[cfg(test)]
    let bytes = targets::test_limit(bytes)?;
    let first_pair_page = 1 + n.div_ceil(46);
    require(
        n > 0
            && n <= h.blocks
            && h.root_len <= h.blocks
            && first_pair_page + pairs.div_ceil(512) == h.root_len,
        "target index bounds",
    )?;
    let mut stats = Stats::default();
    let mut page = [0; BS];
    let (mut first_target, mut first_pair) = (0, 0);
    while first_target < n || first_pair < pairs {
        let mut digest = Sha256::new()?;
        let mut load = |j: usize, page: &mut Block| {
            fetch(j as u64, page)?;
            digest.update(page)
        };
        load(0, &mut page)?;
        require(&page == prefix, "index prefix changed")?;

        let mut addresses = Window::new(first_target, n, bytes)?;
        let mut order = reader::Order::default();
        for j in 1..first_pair_page {
            load(j, &mut page)?;
            let base = (j - 1) * 46;
            for i in base..n.min(base + 46) {
                let addr = order.push(h, n, i, &page)?;
                addresses.push(i, addr as u64, "invalid plan target")?;
            }
        }
        order.finish(h, u)?;
        if first_target < n {
            targets::check_ranges(h.into(), h.map_hash, &read_map, &addresses.values)?;
            stats.targets += 1;
            stats.address_bytes = stats.address_bytes.max(addresses.values.capacity() * 8);
            first_target = addresses.range.end;
        }
        drop(addresses);

        let mut destinations = Window::new(first_pair, pairs, bytes)?;
        let mut previous = 10;
        for j in first_pair_page..h.root_len {
            load(j, &mut page)?;
            let base = (j - first_pair_page) * 512;
            let count = (pairs - base).min(512);
            require(zero(&page[count * 8..]), "noncanonical plan index")?;
            for i in 0..count {
                let (a, b) = (word(&page, 8 * i), word(&page, 8 * i + 4));
                require(a > previous && b >= 11 && a != b, "invalid inode pair")?;
                previous = a;
                destinations.push(base + i, b, "invalid inode pair")?;
            }
        }
        require(digest.finish()? == h.root, "index hash mismatch")?;
        if first_pair < pairs || stats.pairs == 0 {
            stats.pairs += 1;
            stats.destination_bytes = stats
                .destination_bytes
                .max(destinations.values.capacity() * 4);
            first_pair = destinations.range.end;
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn one_scan_per_joint_window_with_authenticated_rereads() {
        const N: usize = 104;
        let high = 1usize << 34;
        let mut map = [0; BS];
        for (s, start) in [301, 401].into_iter().enumerate() {
            put(&mut map, s * 32, s);
            put(&mut map, s * 32 + 16, start);
            put(&mut map, s * 32 + 24, 10);
        }
        let check = |pairs: usize, bytes, damage| {
            let mut h = Header {
                blocks: high + N,
                rows: 2,
                map_hash: sha256(&map),
                root_len: 4 + pairs.div_ceil(512),
                ..test_header()
            };
            let counts = [N, 0, pairs];
            let mut index = vec![[0; BS]; h.root_len];
            plan::prefix(&mut index[0], &h, counts, 8);
            for i in 0..N {
                let page = &mut index[1 + i / 46];
                let off = i % 46 * 88;
                // First target of the last batch can repeat the first
                // address without violating the within-batch ordering.
                let addr = match (damage, i) {
                    ("duplicate", 91) => high,
                    ("overlap", 91) => 410,
                    _ => high + i,
                };
                put(page, off, addr);
                put(page, off + 8, i / 13);
            }
            for i in 0..pairs {
                let page = &mut index[4 + i / 512];
                let off = i % 512 * 8;
                put32(page, off, 11 + i as u32);
                let dest = if damage == "pair" && i == 514 { 0 } else { i };
                put32(page, off + 4, 1000 + dest as u32);
            }
            h.root = sha256(index.as_flattened());
            let maps = Cell::new(0);
            let reads = Cell::new(0);
            let result = rows(
                &h,
                &index[0],
                counts,
                |j, b| {
                    assert_eq!(j, 0);
                    maps.set(maps.get() + 1);
                    *b = map;
                    if damage == "map" && maps.get() == 2 {
                        b[16] ^= 1;
                    }
                    Ok(())
                },
                |j, b| {
                    let i = reads.get();
                    assert_eq!(j as usize, i % h.root_len);
                    reads.set(i + 1);
                    *b = index[j as usize];
                    if i == h.root_len + 1 && damage == "index" {
                        b[24] ^= 1;
                    }
                    Ok(())
                },
                bytes,
            );
            result.map(|v| (v.targets, v.pairs, maps.get(), reads.get()))
        };
        assert_eq!(check(515, 2060, "").unwrap(), (1, 1, 1, 6));
        assert_eq!(check(515, 2059, "").unwrap(), (1, 2, 1, 12));
        assert_eq!(check(515, 256, "").unwrap(), (4, 9, 4, 54));
        assert_eq!(check(0, 256, "").unwrap(), (4, 1, 4, 16));
        for bytes in [256, 2060] {
            for defect in ["duplicate", "overlap"] {
                assert_eq!(
                    check(515, bytes, defect).unwrap_err(),
                    "invalid plan target"
                );
            }
            assert_eq!(check(515, bytes, "pair").unwrap_err(), "invalid inode pair");
        }
        assert_eq!(check(515, 256, "map").unwrap_err(), "map hash mismatch");
        assert_eq!(
            check(515, 2059, "index").unwrap_err(),
            "index hash mismatch"
        );
        assert_eq!(check(0, 7, "").unwrap_err(), "target address budget");
    }
}
