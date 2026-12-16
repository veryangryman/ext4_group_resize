// SPDX-License-Identifier: GPL-2.0-only
//! Reopen a sealed plan on a test snapshot. W cannot overlap the journal.
//! A relocation can replace pages of a rejected index, never the chosen one.
use super::*;

pub(super) struct Reader {
    copy: usize,
    n: usize,
    pairs: usize,
}

type Payload = (usize, Hash);

pub(super) fn payload_hashes(row: &[u8]) -> (Hash, Option<Hash>) {
    (get(row, 24), (word(row, 16) == 1).then(|| get(row, 56)))
}

#[derive(Default, Clone, Copy)]
struct Cursor {
    row: usize,
    undo: usize,
}

struct Entry {
    addr: usize,
    batch: usize,
    new: Payload,
    old: Option<Payload>,
}
impl Entry {
    fn payload(&self, rollback: bool) -> Option<Payload> {
        if rollback { self.old } else { Some(self.new) }
    }
    fn advance(&self, cursor: &mut Cursor) {
        cursor.row += 1;
        cursor.undo += usize::from(self.old.is_some());
    }
}

pub(super) fn counts(h: &Header, capacity: usize, first: &Block) -> Result<[usize; 3]> {
    let i = h.root_len;
    require(i > 0 && i < capacity, "index length")?;
    let n = number(first, 24);
    let u = number(first, 32);
    let batches = number(first, 40);
    let pairs = number(first, 48);
    require(
        n > 0
            && n <= capacity
            && u <= n
            && (1..=n).contains(&batches)
            && pairs <= i * 512
            && h.progress <= batches
            && i == 1 + n.div_ceil(46) + pairs.div_ceil(512)
            && i + n + u <= capacity
            && batches == h.batches()
            && h.recipe.as_ref().is_none_or(|r| r.matches(n, u, pairs)),
        "plan bounds",
    )?;
    let mut prefix = [0; BS];
    plan::prefix(&mut prefix, h, [n, u, pairs], batches);
    require(first == &prefix, "noncanonical plan index")?;
    Ok([n, u, pairs])
}

#[derive(Default)]
pub(super) struct Order {
    prev: Option<(usize, usize)>,
    undo: usize,
}

impl Order {
    pub fn push(&mut self, h: &Header, n: usize, j: usize, page: &Block) -> Result<usize> {
        let off = j % 46 * 88;
        let row = &page[off..off + 88];
        let (a, b) = (number(row, 0), number(row, 8));
        let old = word(row, 16) == 1;
        require(
            a < h.blocks
                && b < h.batches()
                && h.recipe.as_ref().is_none_or(|recipe| {
                    !recipe.excludes(a)
                        && b == recipe.batch(j)
                        && (a == 0) == (h.ipg[0] != h.ipg[1] && j + 1 == n)
                })
                && (a != 0 || (old && j + 1 == n)),
            "invalid plan target",
        )?;
        require(
            match self.prev {
                None => b == 0,
                Some((p, last)) => b == p + 1 || (b == p && a > last),
            },
            "invalid batch order",
        )?;
        self.prev = Some((b, a));
        require(
            word(row, 16) <= 1
                && zero(&row[20..24])
                && (old || zero(&row[56..]))
                && ((j % 46 != 45 && j + 1 != n) || zero(&page[off + 88..])),
            "noncanonical plan index",
        )?;

        self.undo += usize::from(old);
        Ok(a)
    }

    pub fn finish(self, h: &Header, u: usize) -> Result<()> {
        require(self.undo == u, "undo count")?;
        require(
            self.prev.is_some_and(|(b, _)| b + 1 == h.batches()),
            "noncanonical plan index",
        )
    }
}

impl Reader {
    fn page<'a>(&self, disk: &'a [Block], h: &Header, map: &Map, page: usize) -> &'a Block {
        &disk[h.physical(map.streams[self.copy].at(page))]
    }

    fn entry(&self, disk: &[Block], h: &Header, map: &Map, c: Cursor) -> Entry {
        let page = self.page(disk, h, map, 1 + c.row / 46);
        let row = &page[c.row % 46 * 88..][..88];
        let (new, old) = payload_hashes(row);
        Entry {
            addr: number(row, 0),
            batch: number(row, 8),
            new: (h.root_len + c.row, new),
            old: old.map(|hash| (h.root_len + self.n + c.undo, hash)),
        }
    }

    pub fn open(disk: &[Block], h: &Header, map: &Map, io: &mut Io) -> Result<Self> {
        if h.recipe.is_some() {
            planning::layout(h, map)?;
        }
        let capacity = map.streams[0].len();
        let i = h.root_len;
        require(i > 0 && i < capacity, "index length")?;
        let copy = io.choose(
            disk,
            h,
            "index",
            0,
            [0, 1].map(|s| map.streams[s].iter().take(i)),
            h.root,
        )?;
        let first = &disk[h.physical(map.streams[copy].at(0))];
        let [n, u, pairs] = counts(h, capacity, first)?;
        require(
            h.original.iter().all(|&b| {
                h.map_page(b)
                    || map.streams[..2]
                        .iter()
                        .any(|s| s.iter().take(i + n + u).any(|a| a == b))
            }),
            "replacement outside plan",
        )?;
        let reader = Self { copy, n, pairs };
        map.check_targets(disk, h, n, |i| reader.page(disk, h, map, i))?;
        reader.check_rows(disk, h, map, io, u)?;
        reader.check_views(disk, h, map, io)?;
        println!("replay_stream index_copy={copy} index_pages={i} redo={n} undo={u} pairs={pairs}");
        Ok(reader)
    }

    fn check_rows(
        &self,
        disk: &[Block],
        h: &Header,
        map: &Map,
        io: &mut Io,
        u: usize,
    ) -> Result<()> {
        let mut order = Order::default();
        let mut c = Cursor::default();
        let start = if h.phase == ROLLBACK {
            state::rollback_start(&history(disk)?)
        } else {
            None
        };
        let mut progress = state::Progress::new(h, start);
        let mut read = |kind, (offset, hash): Payload| -> Result<&Block> {
            let streams = [0, 1].map(|s| std::iter::once(map.streams[s].at(offset)));
            let source = io.choose(disk, h, kind, offset, streams, hash)?;
            Ok(&disk[h.physical(map.streams[source].at(offset))])
        };
        for j in 0..self.n {
            let r = self.entry(disk, h, map, c);
            let (a, b) = (r.addr, r.batch);
            order.push(h, self.n, j, self.page(disk, h, map, 1 + j / 46))?;
            // Check both directions even if only one batch was requested.
            let new = read("redo", r.new)?;
            let old = if let Some(data) = r.old {
                require(c.undo < u, "too many undo rows")?;
                Some(read("undo", data)?)
            } else {
                None
            };
            let actual = &disk[a];
            progress.observe(h, b, actual == new, old.map(|x| actual == x))?;
            r.advance(&mut c);
        }
        order.finish(h, u)
    }

    fn check_views(&self, disk: &[Block], h: &Header, map: &Map, io: &Io) -> Result<()> {
        let start = 1 + self.n.div_ceil(46);
        let moves = plan::Pairs::new(self.pairs, |j| {
            let p = self.page(disk, h, map, start + j / 512);
            (word(p, j % 512 * 8), word(p, j % 512 * 8 + 4))
        });
        if !self.pairs.is_multiple_of(512) {
            require(
                zero(&self.page(disk, h, map, h.root_len - 1)[self.pairs % 512 * 8..]),
                "noncanonical plan index",
            )?;
        }
        let entries = (0..self.n).scan(Cursor::default(), |c, _| {
            let r = self.entry(disk, h, map, *c);
            r.advance(c);
            Some(r)
        });
        let roots = plan::views(
            disk,
            h,
            map,
            entries.clone().map(|r| (r.addr, r.old.is_some())),
            moves,
            |side, view| {
                for r in entries.clone() {
                    if let Some((off, hash)) = r.payload(side == 0) {
                        view.push((r.addr, io.payload(disk, h, map, off, hash)?));
                    }
                }
                Ok(())
            },
        )?;
        require(roots == h.manifests, "manifest mismatch")
    }

    pub fn replay(
        &self,
        disk: &mut [Block],
        h: &mut Header,
        map: &Map,
        io: &mut Io,
        limit: usize,
    ) -> Result<()> {
        let mut c = Cursor::default();
        while c.row < self.n {
            let r = self.entry(disk, h, map, c);
            if r.batch >= h.progress {
                break;
            }
            r.advance(&mut c);
        }
        for _ in 0..limit.min(h.batches() - h.progress) {
            // Rewind both offsets for readback, even for an undo batch
            // containing only formerly free targets.
            let start = c;
            for verify in [false, true] {
                c = start;
                while c.row < self.n {
                    let r = self.entry(disk, h, map, c);
                    if r.batch != h.progress {
                        break;
                    }
                    if let Some((off, hash)) = r.payload(h.phase == ROLLBACK) {
                        let data = io.payload(disk, h, map, off, hash)?;
                        if verify {
                            require(&disk[r.addr] == data, "batch verification")?;
                        } else {
                            let data = *data;
                            io.store(disk, r.addr, &data)?;
                        }
                    }
                    r.advance(&mut c);
                }
                require(c.row > start.row, "empty batch")?;
            }
            *h = h.next(h.phase, h.progress + 1);
            h.publish(disk, io)?;
        }
        Ok(())
    }
}

#[test]
fn fragmented_replay_rechecks_payloads_and_tracks_sparse_undo() {
    // No filesystem view here. Isolate cursor movement and rereads after
    // validating the rows, using the independent fixture encoder.
    assert_eq!(size_of::<Reader>(), 3 * size_of::<usize>());
    let mut h = Header {
        slots: [4, 6],
        phase: APPLYING,
        root_len: 3,
        blocks: 512,
        ..test_header()
    };
    let mut disk = vec![[0; BS]; h.blocks];
    let plan = plan::Plan {
        changes: (0..52)
            .map(|j| plan::Change {
                addr: if j == 51 {
                    0
                } else {
                    128 - 8 * (j / 8) + j % 8
                },
                batch: if j == 51 { 7 } else { j / 8 },
                new: Box::new([j as u8 + 1; BS]),
                old: (j % 3 == 0 && !(8..16).contains(&j)).then(|| Box::new([0; BS])),
            })
            .collect(),
        pairs: vec![],
    };
    let (index, data) = plan.encode(&h);
    let mut map = Map::default();
    let mut addresses = [Vec::new(), Vec::new()];
    for (i, page) in index
        .chunks_exact(BS)
        .chain(data.chunks_exact(BS))
        .enumerate()
    {
        for (s, stream) in addresses.iter_mut().enumerate() {
            let addr = 256 + 2 * i + s;
            stream.push(addr);
            disk[addr].copy_from_slice(page);
        }
    }
    for (s, addrs) in addresses.into_iter().enumerate() {
        map.streams[s] = addrs.into_iter().collect();
    }
    h.root = sha256(&index);
    let reader = Reader {
        copy: 1,
        n: 52,
        pairs: 0,
    };
    let mut io = Io::default();
    reader
        .check_rows(
            &disk,
            &h,
            &map,
            &mut io,
            plan.changes.iter().filter(|r| r.old.is_some()).count(),
        )
        .unwrap();
    // Damage after the first pass. No confirmation with both copies lost.
    let off = h.root_len + 46;
    for stream in &map.streams[..2] {
        disk[stream.at(off)][0] ^= 1;
    }
    assert!(reader.replay(&mut disk, &mut h, &map, &mut io, 8).is_err());
    assert_eq!(h.progress, 5);
    disk[map.streams[1].at(off)][0] ^= 1;
    reader.replay(&mut disk, &mut h, &map, &mut io, 8).unwrap();
    assert_eq!(h.progress, 8);
    for r in &plan.changes {
        assert_eq!(&disk[r.addr], r.new.as_ref());
    }
    h = h.next(ROLLBACK, 0);
    for stop in 1..=8 {
        reader.replay(&mut disk, &mut h, &map, &mut io, 1).unwrap();
        assert_eq!(h.progress, stop);
        for r in &plan.changes {
            let expected = if r.batch < stop {
                r.old.as_deref().unwrap_or(&r.new)
            } else {
                &r.new
            };
            assert_eq!(&disk[r.addr], expected);
        }
    }
}
