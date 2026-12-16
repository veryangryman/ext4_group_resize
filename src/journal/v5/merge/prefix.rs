// SPDX-License-Identifier: GPL-2.0-only
//! Optional restart points within a single 8-way merge. Only the complete
//! parent level is authoritative. Never release it or advance PLANNING here.
use super::*;

const INTERVAL: usize = 256; // one MiB of packed output
const MAGIC: &[u8; 8] = b"E4GRMRG1";

#[derive(Default)]
struct Mark {
    pages: usize,
    chain: Hash,
    taken: [usize; FAN_IN],
}

impl Mark {
    fn encode(&self, parent: Hash) -> Block {
        let mut b = [0; BS];
        b[..8].copy_from_slice(MAGIC);
        b[8..40].copy_from_slice(&parent);
        put(&mut b, 40, self.pages);
        b[48..80].copy_from_slice(&self.chain);
        for (i, n) in self.taken.iter().enumerate() {
            put(&mut b, 80 + 8 * i, *n);
        }
        let hash = sha256(&b[..BS - 32]);
        b[BS - 32..].copy_from_slice(&hash);
        b
    }

    fn decode(b: &Block, parent: Hash) -> Option<Self> {
        if &b[..8] != MAGIC || b[8..40] != parent || b[BS - 32..] != sha256(&b[..BS - 32]) {
            return None;
        }
        let mark = Self {
            pages: number(b, 40),
            chain: get(b, 48),
            taken: std::array::from_fn(|i| number(b, 80 + 8 * i)),
        };
        (mark.encode(parent) == *b).then_some(mark)
    }

    fn check<T: Sortable>(&self, input: &Paged<T>, width: usize, rows: usize) -> Result<()> {
        // At a chunk boundary all offsets belong to the next chunk.
        let start = rows / (width * FAN_IN) * (width * FAN_IN);
        let mut count = 0;
        let mut last = None;
        let mut next = None;
        for (id, &taken) in self.taken.iter().enumerate() {
            let base = start + id * width;
            let len = width.min(input.len().saturating_sub(base));
            require(taken <= len, "invalid merge cursor")?;
            count += taken;
            if taken > 0 {
                let key = (input.get(base + taken - 1)?.key(), id);
                last = Some(last.map_or(key, |v| std::cmp::max(v, key)));
            }
            if taken < len {
                let key = (input.get(base + taken)?.key(), id);
                next = Some(next.map_or(key, |v| std::cmp::min(v, key)));
            }
        }
        // min_by_key on the heads prefers the earlier run on a tie.
        require(count == rows - start && last < next, "invalid merge cursor")
    }
}

fn extend(previous: Hash, page: &Block) -> Hash {
    let mut pair = [0; 64];
    pair[..32].copy_from_slice(&previous);
    pair[32..].copy_from_slice(&sha256(page));
    sha256(&pair)
}

// Free pages in the gap after T or in the unused part of Z. The fixed
// roots, active working set, parent levels and the new output are off limits.
fn slots(
    s: &Runs,
    work: usize,
    tail: usize,
    book: &Book,
    new: &Range<usize>,
) -> Option<[usize; 2]> {
    let mut free = (planning::STAGES + work..s.len()).filter(|&i| {
        i < tail
            || (!new.contains(&(i - tail)) && book.0.iter().all(|l| !l.pages.contains(&(i - tail))))
    });
    Some([s.at(free.next()?), s.at(free.next()?)])
}

pub(crate) struct Prefix {
    pub(crate) next: usize,
    interval: usize,
    output: Runs,
    slots: [usize; 2],
    slot: usize,
    mark: Mark,
    start: usize,
    count: usize,
}

impl Default for Prefix {
    fn default() -> Self {
        Self {
            next: usize::MAX,
            interval: 0,
            output: Runs::default(),
            slots: [0; 2],
            slot: 0,
            mark: Mark::default(),
            start: 0,
            count: 0,
        }
    }
}

impl Stream {
    pub(crate) fn resume<T: Sortable>(
        &self,
        input: &Paged<T>,
        spare: &mut Paged<T>,
        width: usize,
    ) -> Result<Prefix> {
        if self.id == 0 {
            return Ok(Prefix::default());
        }
        CURRENT.with_borrow(|s| {
            let s = s.as_ref().unwrap();
            let parent = s.book.0.last().ok_or("missing merge parent")?;
            require(
                parent.id == self.id
                    && parent.width_after()? == width
                    && input.len() == self.count
                    && spare.len() == 0,
                "wrong merge parent",
            )?;
            #[cfg(not(test))]
            let interval = INTERVAL;
            #[cfg(test)]
            let interval = std::env::var("E4GR_TEST_MERGE_PAGES")
                .ok()
                .map(|v| v.parse::<usize>().map_err(|_| "invalid merge interval"))
                .transpose()?
                .unwrap_or(INTERVAL);
            require((1..=INTERVAL).contains(&interval), "invalid merge interval")?;
            let per = BS / T::SIZE;
            if self.count <= per {
                return Ok(Prefix::default());
            }
            let tail = extent(&s.h, &s.s)?;
            let new = s.book.allocate(tail.len(), parent.pages.len())?;
            let Some(slots) = slots(
                &s.s,
                s.h.staged()?.pages,
                s.s.len() - tail.len(),
                &s.book,
                &new,
            ) else {
                if self.count > interval * per {
                    println!(
                        "merge_prefix=unavailable stream={} reason=no_slots",
                        self.id
                    );
                }
                return Ok(Prefix::default());
            };
            let mut prefix = Prefix {
                interval,
                output: tail.slice(new),
                slots,
                count: self.count,
                ..Prefix::default()
            };
            let mut candidates = [
                Mark::decode(&s.store.load(slots[0])?, s.h.root),
                Mark::decode(&s.store.load(slots[1])?, s.h.root),
            ];
            let newest = usize::from(
                candidates[1].as_ref().map(|m| m.pages) > candidates[0].as_ref().map(|m| m.pages),
            );
            for slot in [newest, 1 - newest] {
                let Some(mark) = candidates[slot].take() else {
                    continue;
                };
                require(
                    mark.pages > 0 && mark.pages < prefix.output.len(),
                    "invalid merge prefix length",
                )?;
                let pages = prefix.output.slice(0..mark.pages);
                let chain = pages.iter().try_fold([0; 32], |h, i| {
                    Ok::<_, String>(extend(h, &s.store.load(i)?))
                })?;
                if chain != mark.chain {
                    println!(
                        "merge_prefix=discarded pages={} reason=checksum",
                        mark.pages
                    );
                    continue;
                }
                let rows = mark.pages * per;
                mark.check(input, width, rows)?;
                for a in pages.iter() {
                    let page = s.store.load(a)?;
                    require(zero(&page[per * T::SIZE..]), "invalid merge prefix padding")?;
                    for bytes in page[..per * T::SIZE].chunks_exact(T::SIZE) {
                        spare.push(T::decode(bytes)?)?;
                    }
                }
                prefix.mark = mark;
                prefix.slot = 1 - slot;
                prefix.start = rows / (width * FAN_IN) * (width * FAN_IN);
                println!(
                    "merge_prefix=restored stream={} pass={} skipped_rows={} chunk_start={}",
                    self.id,
                    parent.pass + 1,
                    rows,
                    prefix.start
                );
                break;
            }
            prefix.advance(per);
            Ok(prefix)
        })
    }
}

impl Prefix {
    pub(crate) fn consumed(&self, start: usize, id: usize) -> usize {
        if start == self.start {
            self.mark.taken[id]
        } else {
            0
        }
    }

    pub(crate) fn pages(&self) -> usize {
        self.mark.pages
    }

    fn advance(&mut self, per: usize) {
        // Pack one page as soon as its last row enters the write cache.
        // Leave the short tail for normal whole-level publication.
        let n = self.mark.pages + 1;
        self.next = if n.next_multiple_of(self.interval) * per < self.count {
            n * per
        } else {
            usize::MAX
        };
    }

    pub(crate) fn save<T: Sortable>(
        &mut self,
        spare: &Paged<T>,
        taken: [usize; FAN_IN],
    ) -> Result<()> {
        let per = BS / T::SIZE;
        CURRENT.with_borrow_mut(|s| -> Result<()> {
            let s = s.as_mut().unwrap();
            let mut raw = [0; BS];
            for (j, bytes) in raw.chunks_exact_mut(T::SIZE).enumerate() {
                spare.get(self.mark.pages * per + j)?.encode(bytes);
            }
            let addr = self.output.at(self.mark.pages);
            scratch::publish(|left| s.store.persist(addr, &raw, left))?;
            self.mark.chain = extend(self.mark.chain, &raw);
            self.mark.pages += 1;
            self.advance(per);
            if !self.mark.pages.is_multiple_of(self.interval) {
                return Ok(());
            }
            self.mark.taken = taken;
            let raw = self.mark.encode(s.h.root);
            let addr = self.slots[self.slot];
            scratch::publish(|left| s.store.persist(addr, &raw, left))?;
            println!(
                "merge_prefix=saved parent={} pages={} rows={} slot={}",
                s.h.progress,
                self.mark.pages,
                spare.len(),
                addr
            );
            self.slot = 1 - self.slot;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::external::{Record, Workspace};

    // Equal keys in different input runs have distinct payloads.
    #[derive(Clone, Copy)]
    struct Row(usize);
    const WIDTH: usize = 16384;
    impl Record for Row {
        const SIZE: usize = 32;
        const TAG: [u8; 4] = *b"TEST";
        fn encode(self, b: &mut [u8]) {
            put(b, 0, self.0);
        }
        fn decode(b: &[u8]) -> Result<Self> {
            Ok(Self(number(b, 0)))
        }
    }
    impl Sortable for Row {
        type Key = usize;
        fn key(&self) -> usize {
            self.0 % WIDTH
        }
    }

    #[test]
    fn three_mebibytes_then_one_row_across_tied_heads() -> Result<()> {
        interrupted_merge(false)?;
        interrupted_merge(true)
    }

    fn interrupted_merge(wide: bool) -> Result<()> {
        const N: usize = 6 * WIDTH + 1;
        const PACKED: usize = N.div_ceil(BS / Row::SIZE);
        const WORK: usize = N.div_ceil(Row::PER_PAGE);
        let mut h = test_header();
        let recipe = Recipe::new(h.ipg, [3, 0, 8, 1, 1, 0])?
            .configure([1, 2 * WORK, WIDTH, 0], || unreachable!())?;
        let recipe = if wide {
            let mut r = recipe.bounded(2, 2, 2 * PACKED + 2)?;
            r.wide_merges = true;
            r
        } else {
            recipe.checkpoints(2, 2 * PACKED + 2)?
        };
        let s: Runs = (2200..2200 + recipe.scratch()).collect();
        h.recipe = Some(recipe);
        let mut disk = vec![[0; BS]; h.blocks];
        let build = || -> Result<()> {
            let dir = crate::ffi::index_dir(&std::env::temp_dir())?;
            let w = Workspace::new(dir, 1 << 20);
            let mut v = Vec::new();
            let mut sort = w.sort(&mut v)?;
            for i in 0..N {
                sort.push(&mut v, Row(i))?;
            }
            let rows = sort.complete(&mut v)?;
            for (i, expected) in (0..WIDTH).flat_map(|k| (k..N).step_by(WIDTH)).enumerate() {
                assert_eq!(rows.get(i)?.0, expected);
            }
            Ok(())
        };
        let project = |disk: &mut Vec<Block>, h: &mut Header, book, left: &mut usize| {
            scratch::project(
                disk,
                s.slice(2..2 + 2 * WORK).iter(),
                WIDTH,
                left,
                |volume| {
                    run(
                        volume,
                        h,
                        [Runs::default(), Runs::default(), s.clone()],
                        book,
                        &mut Io::default(),
                        build,
                    )
                },
            )
        };
        // First level, then all but ten cached work pages, 768 packed
        // pages, and three alternate marks. Interrupt before the last row
        // reaches durable storage.
        let mut left = WORK + PACKED + 3 + WORK - 10 + PACKED - 1 + 3;
        assert!(project(&mut disk, &mut h, Book::default(), &mut left)?.is_none());
        assert_eq!((left, h.progress), (0, 1));
        assert_eq!(word(&disk[s.at(0)], 32), if wide { 3 } else { 2 });
        let latest = Mark::decode(&disk[s.at(s.len() - 2)], h.root).unwrap();
        assert_eq!(latest.pages, 768);
        assert_eq!(latest.taken.iter().sum::<usize>(), N - 1);
        let restore = |disk: &[Block], h: &Header| {
            planning::read_checkpoint(h, s.len(), |stream, i, out| {
                assert_eq!(stream, 2);
                *out = disk[s.at(i)];
                Ok(())
            })
        };
        let Some(planning::Saved::Merges(book)) = restore(&disk, &h)? else {
            panic!("expected merge checkpoint");
        };
        // No budget for rewriting even one packed prefix page.
        left = 2 * WORK + 1 + 3;
        assert!(project(&mut disk, &mut h, book, &mut left)?.is_some());
        assert_eq!((left, h.progress), (0, 2));
        assert!(restore(&disk, &h)?.is_some());
        Ok(())
    }

    #[test]
    fn marks_do_not_displace_live_or_pending_levels() {
        let s: Runs = [10, 11, 30, 40, 50, 90, 92, 93, 102, 103]
            .into_iter()
            .collect();
        let book = Book(vec![Level {
            id: 1,
            tag: Row::TAG,
            size: 32,
            count: 200,
            width: 40,
            pass: 0,
            pages: 0..2,
            input: [0; 32],
            output: [0; 32],
        }]);
        assert_eq!(slots(&s, 3, 5, &book, &(2..5)), None);
        assert_eq!(slots(&s, 2, 5, &book, &(2..4)), Some([50, 103]));
        assert_eq!(slots(&s, 1, 5, &book, &(2..5)), Some([40, 50]));
    }
}
