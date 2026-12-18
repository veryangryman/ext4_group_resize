// SPDX-License-Identifier: GPL-2.0-only
//! Tighten undo only after normal packing fails. A table block with no
//! allocated inodes can still contain deleted records or arbitrary bytes.
use super::*;
use std::os::unix::fs::FileExt;

const WINDOW: usize = 32;

#[derive(Default)]
pub(super) struct Survey {
    pub live: u64,
    pub retained: u64,
    pub read: u64,
    pub stale: u64,
}

impl Survey {
    // The caller has already validated the group descriptors and bitmap
    // counts during the owner pass on this same, isolated source.
    pub fn scan(
        file: &File,
        fs: &mut Fs,
        h: &Header,
        c: &Candidate,
        full: bool,
        used: u64,
        overlap: u64,
    ) -> Result<Option<Self>> {
        let mut result = Self::default();
        let mut bitmap = [0; 4096];
        let mut buf = vec![[0; 4096]; WINDOW];
        let mut seen = 0;
        let width = u64::from(h.ipg / 16);
        for g in 0..h.groups {
            let d = fs.group(g)?;
            if !fs.bitmap(g, &mut bitmap)? {
                bitmap.fill(0);
            }
            let bits = &bitmap[..h.ipg as usize / 8];
            seen += crate::geometry::count(bits);
            result.group(
                file,
                d.table,
                bits,
                u64::from(g) * width,
                c.limit / 16,
                &mut buf,
            )?;
            if result.undo(c, full, used) >= overlap {
                return Ok(None);
            }
        }
        if seen != used || result.live + result.read != width * u64::from(h.groups) {
            return Err("bootstrap table scan count mismatch".into());
        }
        Ok(Some(result))
    }

    fn group(
        &mut self,
        file: &File,
        start: u64,
        bits: &[u8],
        base: u64,
        limit: u64,
        buf: &mut [[u8; 4096]],
    ) -> Result<()> {
        // Two bitmap bytes describe exactly one 4 KiB table block.
        let occupied = |i: usize| bits[2 * i] | bits[2 * i + 1] != 0;
        let mut i = 0;
        while i < bits.len() / 2 {
            if occupied(i) {
                self.live += 1;
                self.retained += u64::from(base + (i as u64) < limit);
                i += 1;
                continue;
            }
            let first = i;
            while i < bits.len() / 2 && i - first < buf.len() && !occupied(i) {
                i += 1;
            }
            let block = start + first as u64;
            let pages = &mut buf[..i - first];
            file.read_exact_at(pages.as_flattened_mut(), block * BLOCK)
                .map_err(|e| format!("bootstrap read inode table at block {block}: {e}"))?;
            self.read += pages.len() as u64;
            self.stale += pages.iter().filter(|p| **p != [0; 4096]).count() as u64;
        }
        Ok(())
    }

    // For any table placement an overwritten old block must either have
    // possibly nonzero source bytes or receive at least one live inode.
    // Hybrid keeps every number below the limit; aligned groups preserve
    // 16-inode block boundaries even when the group divisor changes.
    pub fn undo(&self, c: &Candidate, full: bool, used: u64) -> u64 {
        self.live + self.stale + if full { used } else { self.retained + c.above }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_runs_cross_windows_and_short_reads_are_fatal() -> Result<()> {
        let dir = crate::ffi::index_dir(&std::env::temp_dir())?;
        let file = crate::ffi::temporary(&dir)?;
        // Physical table at block 5. Logical blocks 8 and 43 are live,
        // but only 8 survives renumbering. The last block is past EOF
        // and must not be read while it has a live inode.
        let mut bits = [0; 72];
        bits[1] = 0x80;
        bits[70] = 1;
        file.set_len(40 * BLOCK).unwrap();
        for offset in [5 * BLOCK, 6 * BLOCK, 38 * BLOCK - 1, 39 * BLOCK + 87] {
            file.write_all_at(&[1], offset).unwrap();
        }
        let mut buf = vec![[0; 4096]; WINDOW];
        let mut s = Survey::default();
        s.group(&file, 5, &bits, 8, 43, &mut buf)?;
        assert_eq!((s.live, s.retained, s.read, s.stale), (2, 1, 34, 3));
        let mut c = Candidate::new(16, 43, 43);
        c.above = 1;
        assert_eq!(s.undo(&c, false, 12), 7);
        assert_eq!(s.undo(&c, true, 12), 17);
        bits[70] = 0;
        assert!(s.group(&file, 5, &bits, 8, 43, &mut buf).is_err());
        Ok(())
    }
}
