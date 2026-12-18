// SPDX-License-Identifier: GPL-2.0-only
//! Two alternating directories, an append-only saved prefix and no persistent
//! dependency on the scratch allocator's process-local page numbers.
use super::*;

const MAGIC: &[u8; 8] = b"E4GRIDX6";
const PER_PAGE: usize = 32;

// Only the slot-zero directory survives the transition to plan packets.
// The proof is checked before any packet and again before PREPARED.
pub(in crate::journal::v6::plan) fn verify_handoff(
    store: &Store<'_>,
    h: &Header,
    target: Target,
) -> Result<()> {
    let Target::Indexed {
        projection,
        bookmark,
    } = target
    else {
        return Ok(());
    };
    let p = &store.fixed.params;
    let count = word(&bookmark, 8);
    require(
        &bookmark[..8] == MAGIC
            && count > 0
            && count <= p.run_limit
            && p.run_limit <= 4096
            && word(&bookmark, 16)
                .checked_add(2 * p.run_limit.div_ceil(PER_PAGE as u64))
                .is_some_and(|n| n <= p.saved),
        "invalid index handoff",
    )?;
    let root = store.read_x(h, h.built % 2)?;
    require(
        codec::checkpoint(&root)? == h.checkpoint
            && if h.built == 0 {
                root == Book::root_page(h, 0, &bookmark)
            } else {
                &root[..8] == b"E4GRBLD6"
                    && root[192..224] == projection
                    && root[288..344] == bookmark
            },
        "different index handoff",
    )?;
    let mut hash = Sha256::new()?;
    for i in 0..count.div_ceil(PER_PAGE as u64) {
        hash.update(&store.read_x(h, 2 + p.scratch + i)?)?;
    }
    require(hash.finish()? == bookmark[24..], "index directory changed")
}

pub(super) struct Area {
    pub image: Image,
    pub fixed: Fixed,
    map: Header,
    directory: u64,
    payload: u64,
    capacity: u64,
}
#[derive(PartialEq, Eq)]
pub(super) struct Entry {
    pub tag: [u8; 4],
    pub size: u32,
    pub id: u64,
    pub pass: u64,
    pub width: u64,
    pub start: u64,
    pub count: u64,
    pub offset: u64,
    pub input: Hash,
    pub output: Hash,
}

#[derive(Default)]
pub(super) struct Book {
    pub entries: Vec<Entry>,
    pub end: u64,
    pub closed: bool,
}

fn word(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

impl Entry {
    pub fn end(&self) -> Result<u64> {
        require(
            (1..=32).contains(&self.size) && self.count > 0,
            "invalid index dimensions",
        )?;
        self.offset
            .checked_add(self.count.div_ceil(BLOCK / u64::from(self.size)))
            .ok_or_else(|| "saved index overflow".into())
    }
    fn encode(&self, dst: &mut [u8]) {
        dst[..4].copy_from_slice(&self.tag);
        dst[4..8].copy_from_slice(&self.size.to_le_bytes());
        for (out, n) in dst[8..56].chunks_exact_mut(8).zip([
            self.id,
            self.pass,
            self.width,
            self.start,
            self.count,
            self.offset,
        ]) {
            out.copy_from_slice(&n.to_le_bytes());
        }
        dst[64..96].copy_from_slice(&self.input);
        dst[96..128].copy_from_slice(&self.output);
    }
    fn decode(row: &[u8]) -> Result<Self> {
        require(row[56..64] == [0; 8], "index reserved bytes")?;
        Ok(Self {
            tag: row[..4].try_into().unwrap(),
            size: u32::from_le_bytes(row[4..8].try_into().unwrap()),
            id: word(row, 8),
            pass: word(row, 16),
            width: word(row, 24),
            start: word(row, 32),
            count: word(row, 40),
            offset: word(row, 48),
            input: row[64..96].try_into().unwrap(),
            output: row[96..128].try_into().unwrap(),
        })
    }
}

impl Book {
    fn directory(&self) -> Vec<Page> {
        let mut pages = vec![[0; 4096]; self.entries.len().div_ceil(PER_PAGE)];
        for (row, entry) in pages
            .as_flattened_mut()
            .chunks_exact_mut(128)
            .zip(&self.entries)
        {
            entry.encode(row);
        }
        pages
    }

    pub fn bookmark(&self) -> Result<[u8; 56]> {
        let mut b = [0; 56];
        b[..8].copy_from_slice(MAGIC);
        b[8..16].copy_from_slice(&(self.entries.len() as u64).to_le_bytes());
        b[16..24].copy_from_slice(&self.end.to_le_bytes());
        b[24..].copy_from_slice(&try_sha256(self.directory().as_flattened())?);
        Ok(b)
    }

    fn root(&self, h: &Header, slot: u64) -> Result<Page> {
        Ok(Self::root_page(h, slot, &self.bookmark()?))
    }

    fn root_page(h: &Header, slot: u64, bookmark: &[u8; 56]) -> Page {
        let mut page = [0; 4096];
        page[..56].copy_from_slice(bookmark);
        page[56..72].copy_from_slice(&h.operation);
        page[72..80].copy_from_slice(&h.epoch.to_le_bytes());
        page[80..88].copy_from_slice(&slot.to_le_bytes());
        page[88..120].copy_from_slice(&h.map);
        page[120..152].copy_from_slice(&h.params);
        page[152..184].copy_from_slice(&h.source);
        page
    }

    pub fn publish(&self, area: &Area, h: &mut Header, closing: bool, stop: Stop) -> Result<()> {
        area.image.confirm(h)?;
        let slot = if closing {
            0
        } else {
            self.entries.len() as u64 % 2
        };
        let dir = self.directory();
        let base = area.base(slot);
        let store = area.store();
        for (i, p) in dir.iter().enumerate() {
            sort::write(&store, h, base + i as u64, p)?;
        }
        let root = self.root(h, slot)?;
        sort::write(&store, h, slot, &root)?;
        area.image.file.sync_data().map_err(|e| e.to_string())?;
        let entry = self.entries.last().unwrap();
        require(
            area.scan(entry, |_| Ok(()))? == entry.output,
            "index run readback",
        )?;
        for (i, p) in dir.into_iter().enumerate() {
            require(
                store.read_x(h, base + i as u64)? == p,
                "index directory readback",
            )?;
        }
        require(store.read_x(h, slot)? == root, "index root readback")?;
        require(stop != Stop::BeforeSeal(self.entries.len()), "index cut")?;
        let mut next = h.successor(Phase::Planning)?;
        next.checkpoint = codec::checkpoint(&root)?;
        area.image.publish_slots(&next)?;
        *h = next;
        Ok(())
    }
}

impl Area {
    pub fn new(image: Image, map: Header, fixed: Fixed) -> Result<Self> {
        let p = &fixed.params;
        // Limit the in-memory directory before reading any persisted count.
        require(p.scratch > 0 && p.run_limit <= 4096, "invalid index budget")?;
        let directory = p.run_limit.div_ceil(PER_PAGE as u64);
        require(p.saved > 2 * directory, "insufficient saved index space")?;
        let payload = 2 + p.scratch + 2 * directory;
        let capacity = p.saved - 2 * directory;
        Ok(Self {
            image,
            map,
            fixed,
            directory,
            payload,
            capacity,
        })
    }
    pub fn store(&self) -> Store<'_> {
        Store {
            image: &self.image,
            fixed: &self.fixed,
        }
    }
    fn base(&self, slot: u64) -> u64 {
        2 + self.fixed.params.scratch + slot * self.directory
    }
    pub fn check_limit(&self, n: usize, end: u64) -> Result<()> {
        require(
            n as u64 <= self.fixed.params.run_limit && end <= self.capacity,
            "saved index capacity",
        )
    }
    pub fn save(&self, x: u64, page: &Page) -> Result<()> {
        require(x < self.capacity, "outside saved index")?;
        sort::write(&self.store(), &self.map, self.payload + x, page)
    }
    pub fn scan(&self, e: &Entry, mut consume: impl FnMut(&Page) -> Result<()>) -> Result<Hash> {
        let end = e.end()?;
        self.check_limit(0, end)?;
        let mut hash = Sha256::new()?;
        for x in e.offset..end {
            let page = self.store().read_x(&self.map, self.payload + x)?;
            hash.update(&page)?;
            consume(&page)?;
        }
        hash.finish()
    }

    pub fn load(&self, h: &Header) -> Result<Option<Book>> {
        if h.checkpoint == ZERO {
            return Ok(Some(Book::default()));
        }
        let store = self.store();
        let (slot, page, off) = if h.built > 0 {
            let p = store.read_x(h, h.built % 2)?;
            require(
                codec::checkpoint(&p)? == h.checkpoint && &p[..8] == b"E4GRBLD6",
                "damaged index build checkpoint",
            )?;
            (0, p, 288)
        } else {
            let mut found = None;
            for slot in 0..2 {
                let p = store.read_x(h, slot)?;
                if codec::checkpoint(&p)? == h.checkpoint {
                    require(found.is_none(), "ambiguous index checkpoint")?;
                    found = Some((slot, p, 0));
                }
            }
            let Some(point) = found else { return Ok(None) };
            point
        };
        let b = &page[off..off + 56];
        let n = word(b, 8);
        let end = word(b, 16);
        require(
            &b[..8] == MAGIC
                && n > 0
                && n <= self.fixed.params.run_limit
                && (slot == 0 || n % 2 == 1),
            "wrong index checkpoint",
        )?;
        let n = n as usize;
        self.check_limit(n, end)?;
        let dir = (0..n.div_ceil(PER_PAGE))
            .map(|i| store.read_x(h, self.base(slot) + i as u64))
            .collect::<Result<Vec<_>>>()?;
        if try_sha256(dir.as_flattened())? != b[24..] {
            return Ok(None);
        }
        let mut book = Book {
            closed: h.built > 0 || (slot == 0 && n % 2 == 1),
            ..Book::default()
        };
        for row in dir.as_flattened().chunks_exact(128).take(n) {
            let e = Entry::decode(row)?;
            require(
                e.offset == book.end && e.end()? <= end,
                "index range mismatch",
            )?;
            if self.scan(&e, |_| Ok(()))? != e.output {
                return Ok(None);
            }
            book.end = e.end()?;
            book.entries.push(e);
        }
        require(
            book.bookmark()? == b && (h.built > 0 || book.root(h, slot)? == page),
            "noncanonical index root",
        )?;
        Ok(Some(book))
    }
}

// T has no durable cursor. Even a failed producer can only dirty T.
impl scratch::Pages for Rc<Area> {
    fn read(&self, index: usize, page: &mut Page) -> Result<()> {
        require(
            (index as u64) < self.fixed.params.scratch,
            "outside index scratch",
        )?;
        *page = self.store().read_x(&self.map, 2 + index as u64)?;
        Ok(())
    }
    fn write(&self, index: usize, page: &Page) -> Result<()> {
        require(
            (index as u64) < self.fixed.params.scratch,
            "outside index scratch",
        )?;
        sort::write(&self.store(), &self.map, 2 + index as u64, page)
    }
}
