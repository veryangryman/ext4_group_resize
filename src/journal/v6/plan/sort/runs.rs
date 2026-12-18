// SPDX-License-Identifier: GPL-2.0-only
//! Fixed-width PAIRS runs. The schedule supplies all physical bounds.
use super::*;

impl Task {
    fn digest(&self) -> Result<Sha256> {
        let mut hash = Sha256::new()?;
        hash.update(b"E4GR/v6/sort-run\0")?;
        for n in [self.offset, self.rows.start as u64, self.rows.len() as u64] {
            hash.update(&n.to_le_bytes())?;
        }
        Ok(hash)
    }

    pub(super) fn verify(&self, store: &Store<'_>, h: &Header, expected: Hash) -> Result<bool> {
        let mut hash = self.digest()?;
        for i in 0..self.rows.len().div_ceil(ROWS) {
            hash.update(&store.read_x(h, self.offset + i as u64)?)?;
        }
        Ok(hash.finish()? == expected)
    }

    pub(super) fn generate(
        &self,
        store: &Store<'_>,
        h: &Header,
        tasks: &[Task],
        hashes: &[Hash],
        pairs: Input<'_>,
    ) -> Result<Hash> {
        if let Some(expected) = self.raw {
            let mut initial = Vec::with_capacity(self.rows.len());
            let raw = pairs.chunk(self.rows.clone(), |pair| initial.push(pair))?;
            require(raw == expected, "sort input changed before generation")?;
            initial.sort_unstable();
            let mut iter = initial.into_iter();
            return self.emit(store, h, || Ok(iter.next()));
        }
        let mut inputs = Vec::new();
        for i in self.children.clone() {
            let mut cursor = Cursor::new(&tasks[i], hashes[i])?;
            let first = cursor.next(store, h)?;
            inputs.push((first, cursor));
        }
        self.emit(store, h, || {
            let Some((head, cursor)) = inputs
                .iter_mut()
                .filter(|(x, _)| x.is_some())
                .min_by_key(|(x, _)| *x)
            else {
                return Ok(None);
            };
            Ok(std::mem::replace(head, cursor.next(store, h)?))
        })
    }

    fn emit(
        &self,
        store: &Store<'_>,
        h: &Header,
        mut next: impl FnMut() -> Result<Option<Pair>>,
    ) -> Result<Hash> {
        let mut previous = 10;
        let mut hash = self.digest()?;
        for i in (0..self.rows.len()).step_by(ROWS) {
            let mut page = [0; 4096];
            for dst in page.chunks_exact_mut(8).take(self.rows.len() - i) {
                let (a, b) = next()?.ok_or("short sort run")?;
                require(
                    a > previous && b > 10 && a != b,
                    "unordered or invalid sorted pair",
                )?;
                previous = a;
                dst[..4].copy_from_slice(&a.to_le_bytes());
                dst[4..].copy_from_slice(&b.to_le_bytes());
            }
            hash.update(&page)?;
            write(store, h, self.offset + (i / ROWS) as u64, &page)?;
        }
        require(next()?.is_none(), "excess sort run")?;
        hash.finish()
    }
}

// Rehash the actual bytes consumed during a merge or handoff. A previous
// verification pass cannot protect against a later change in the input.
pub(super) struct Cursor {
    offset: u64,
    count: usize,
    at: usize,
    page: Page,
    digest: Option<Sha256>,
    expected: Hash,
}

impl Cursor {
    pub(super) fn new(task: &Task, expected: Hash) -> Result<Self> {
        Ok(Self {
            offset: task.offset,
            count: task.rows.len(),
            at: 0,
            page: [0; 4096],
            digest: Some(task.digest()?),
            expected,
        })
    }

    pub(super) fn next(&mut self, store: &Store<'_>, h: &Header) -> Result<Option<Pair>> {
        if self.at == self.count {
            return Ok(None);
        }
        let pos = self.at % ROWS * 8;
        if pos == 0 {
            self.page = store.read_x(h, self.offset)?;
            self.offset += 1;
            self.digest.as_mut().unwrap().update(&self.page)?;
            if self.count - self.at <= ROWS {
                require(
                    self.digest.take().unwrap().finish()? == self.expected,
                    "sort input changed during read",
                )?;
            }
        }
        self.at += 1;
        let pair = &self.page[pos..pos + 8];
        Ok(Some((
            u32::from_le_bytes(pair[..4].try_into().unwrap()),
            u32::from_le_bytes(pair[4..].try_into().unwrap()),
        )))
    }
}
