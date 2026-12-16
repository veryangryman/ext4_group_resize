// SPDX-License-Identifier: GPL-2.0-only
//! First inode of every object page. A flat binary search across this file
//! can evict its own upper levels even when the next lookup is identical.
use super::{Object, Paged, Record, Result, Workspace};

const WIDTH: usize = u32::PER_PAGE;
const MAX_PAGES: usize = (u32::MAX as usize).div_ceil(Object::PER_PAGE);
const ROOT_KEYS: usize = MAX_PAGES.div_ceil(WIDTH).div_ceil(WIDTH);

pub(super) struct Keys {
    root: Vec<u32>,
    branches: Paged<u32>,
    leaves: Paged<u32>,
}

impl Keys {
    pub fn new(w: &Workspace) -> Result<Self> {
        Ok(Self {
            root: Vec::with_capacity(ROOT_KEYS),
            branches: w.pages(1)?,
            leaves: w.pages(3)?,
        })
    }

    pub fn push(&mut self, ino: u32) -> Result<()> {
        if self.leaves.len() >= MAX_PAGES {
            return Err("too many object pages".into());
        }
        if self.leaves.len().is_multiple_of(WIDTH) {
            if self.branches.len().is_multiple_of(WIDTH) {
                self.root.push(ino);
            }
            self.branches.push(ino)?;
        }
        self.leaves.push(ino)
    }

    pub fn seal(&mut self) -> Result<()> {
        self.leaves.seal()?;
        self.branches.seal()
    }

    // The parent selected one page by its lower bound. The last page
    // may be short. Return the absolute row, also the next page number.
    fn descend(rows: &Paged<u32>, page: usize, ino: u32) -> Result<usize> {
        let start = page * WIDTH;
        let mut lo = start;
        let mut hi = rows.len().min(start + WIDTH);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if rows.get(mid)? <= ino {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == start {
            return Err("invalid assignment index page".into());
        }
        Ok(lo - 1)
    }

    pub fn page(&self, ino: u32) -> Result<usize> {
        let branch = self
            .root
            .partition_point(|&key| key <= ino)
            .checked_sub(1)
            .ok_or("invalid assignment key")?;
        let leaf = Self::descend(&self.branches, branch, ino)?;
        Self::descend(&self.leaves, leaf, ino)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_keys_and_short_pages_read_one_page_per_level() {
        let w = Workspace::new(
            crate::ffi::index_dir(&std::env::temp_dir()).unwrap(),
            1 << 20,
        );
        let mut keys = Keys::new(&w).unwrap();
        let n = WIDTH * WIDTH + WIDTH + 3;
        // Cross a root boundary without materializing 81 million inodes.
        let key = |i: usize| u32::MAX - ((n - 1 - i) * 101) as u32;
        for i in 0..n {
            keys.push(key(i)).unwrap();
        }
        keys.seal().unwrap();
        assert_eq!(keys.root.len(), 2);
        assert!(keys.page(key(0) - 1).is_err());
        let traffic = || keys.branches.traffic().read + keys.leaves.traffic().read;
        for i in [
            0,
            WIDTH - 1,
            WIDTH,
            WIDTH * WIDTH - 1,
            WIDTH * WIDTH,
            n - 2,
            n - 1,
        ] {
            let before = traffic();
            assert_eq!(keys.page(key(i)).unwrap(), i);
            let after = traffic();
            assert!(after - before <= 8192);
            for _ in 0..20 {
                assert_eq!(keys.page(key(i).saturating_add(100)).unwrap(), i);
            }
            assert_eq!(traffic(), after);
        }
        keys.branches.truncate_for_test(4096);
        assert!(keys.page(u32::MAX).is_err());
        keys.leaves.truncate_for_test(4096);
        assert!(keys.page(key(WIDTH)).is_err());
    }
}
