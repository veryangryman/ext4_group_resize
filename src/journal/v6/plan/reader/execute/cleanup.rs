// SPDX-License-Identifier: GPL-2.0-only
//! Erase physical addresses, not their replacement translations.
use super::*;
use std::os::unix::fs::OpenOptionsExt;

fn body(h: &Header, fixed: &Fixed) -> Result<Vec<Range<u64>>> {
    fixed.validate(h)?;
    let mut ranges = Vec::new();
    let mut total = 0;
    for run in &fixed.runs {
        let id = if run.stream == 0 {
            0
        } else {
            1 + (run.stream - 1) % 4
        };
        let len = run
            .len
            .min(h.streams[id as usize].high.saturating_sub(run.logical));
        if len > 0 {
            total += len;
            ranges.push(run.physical..run.physical + len);
        }
    }
    ranges.sort_unstable_by_key(|r| r.start);
    require(
        total == h.authorized() && ranges.windows(2).all(|w| w[0].end <= w[1].start),
        "cleanup coverage",
    )?;
    Ok(ranges)
}

// Physical extents sorted by address, with progress measured in pages
// of their concatenation. A checkpoint can split an extent.
struct Cursor<'a> {
    remaining: &'a [Range<u64>],
    skipped: u64,
}

impl Cursor<'_> {
    fn advance(&mut self, erased: u64) -> Result<()> {
        require(erased >= self.skipped, "cleanup cursor moved backwards")?;
        while let Some((r, tail)) = self.remaining.split_first() {
            let len = r.end - r.start;
            if len > erased - self.skipped {
                return Ok(());
            }
            self.skipped += len;
            self.remaining = tail;
        }
        require(erased == self.skipped, "cleanup cursor past end")
    }
}

struct Eraser<'a> {
    image: &'a Image,
    file: &'a File,
    reader: File,
    zero: Vec<Page>,
    readback: Vec<Page>,
}

pub(in crate::journal::v6) fn direct_reader(file: &File) -> Result<File> {
    // A second open, with aligned reads. tmpfs may implement O_DIRECT
    // with the same memory pages. It cannot test device durability.
    File::options()
        .read(true)
        .custom_flags(0o40000)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|e| e.to_string())
}

pub(in crate::journal::v6) fn read_aligned(file: &File, x: u64) -> Result<Page> {
    #[repr(align(4096))]
    struct Aligned(Page);
    let mut page = Aligned([0; 4096]);
    let bytes = file
        .read_at(&mut page.0, x * BLOCK)
        .map_err(|e| e.to_string())?;
    if bytes != 4096 {
        return Err(format!("short cleanup read at {x}"));
    }
    Ok(page.0)
}

impl<'a> Eraser<'a> {
    fn new(image: &'a Image) -> Result<Self> {
        let file = &image.file;
        let reader = direct_reader(file)?;
        Ok(Self {
            image,
            file,
            reader,
            zero: vec![[0; 4096]; 64],
            // Reserve one extra page for alignment of the O_DIRECT buffer.
            readback: vec![[0; 4096]; 65],
        })
    }
    fn check(&mut self, addr: u64, n: usize) -> Result<()> {
        let buf = self.readback.as_flattened_mut();
        let offset = buf.as_ptr().align_offset(BLOCK as usize);
        let bytes = &mut buf[offset..offset + n * BLOCK as usize];
        for file in [self.file, &self.reader] {
            if self.image.reads.inject.is_some() {
                for x in addr..addr + n as u64 {
                    self.image
                        .reads
                        .before(x, 1)
                        .map_err(|e| format!("cleanup held at {x}: {e}"))?;
                }
            }
            let read = file
                .read_at(bytes, addr * BLOCK)
                .map_err(|e| format!("cleanup held at {addr} ({n} blocks): {e}"))?;
            if read != bytes.len() {
                return Err(format!(
                    "short cleanup read at {addr}: {read} of {}",
                    bytes.len()
                ));
            }
            if let Some(i) = bytes
                .chunks_exact(BLOCK as usize)
                .position(|p| p != [0; 4096])
            {
                return Err(format!("erase readback at {}", addr + i as u64));
            }
        }
        Ok(())
    }
    fn range(
        &mut self,
        ranges: &[Range<u64>],
        window: Range<u64>,
        write: bool,
        mut event: impl FnMut(u64) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = 0;
        let mut done = 0;
        for r in ranges {
            let limit = cursor + r.end - r.start;
            let mut pos = cursor.max(window.start);
            let end = limit.min(window.end);
            while pos < end {
                let addr = r.start + (pos - cursor);
                let n = (end - pos).min(self.zero.len() as u64);
                if write {
                    self.file
                        .write_all_at(self.zero[..n as usize].as_flattened(), addr * BLOCK)
                        .map_err(|e| e.to_string())?;
                    event(addr)?;
                } else {
                    self.check(addr, n as usize)?;
                }
                pos += n;
                done += n;
            }
            cursor = limit;
            if cursor >= window.end {
                break;
            }
        }
        require(
            done == window.end - window.start,
            "incomplete cleanup window",
        )
    }
    fn erase(
        &mut self,
        ranges: &[Range<u64>],
        window: Range<u64>,
        event: impl FnMut(u64) -> Result<()>,
    ) -> Result<()> {
        self.range(ranges, window.clone(), true, event)?;
        self.file.sync_data().map_err(|e| e.to_string())?;
        self.range(ranges, window, false, |_| Ok(()))
    }
}

impl<F: FnMut(&Header, Event<'_>) -> Result<()>> Session<'_, F> {
    pub(super) fn cleanup(&mut self, fixed: Option<&Fixed>) -> Result<()> {
        use Phase::*;
        let mut eraser = Eraser::new(self.image)?;
        if matches!(self.h.phase, Committed | RolledBack | Cancelled) {
            self.transition(if self.h.authorized() > 0 {
                EraseBody
            } else {
                EraseFixed
            })?;
        }
        if self.h.phase == EraseBody {
            let ranges = body(&self.h, fixed.ok_or("missing cleanup map")?)?;
            eraser.range(&ranges, 0..self.h.erased, false, |_| Ok(()))?;
            let mut cursor = Cursor {
                remaining: &ranges,
                skipped: 0,
            };
            while self.h.erased < self.h.authorized() {
                let mut next = self.h.successor(EraseBody)?;
                next.erased = (self.h.erased + CHUNK).min(self.h.authorized());
                next.follows(&self.h)?;
                self.fence()?;
                cursor.advance(self.h.erased)?;
                eraser.erase(
                    cursor.remaining,
                    self.h.erased - cursor.skipped..next.erased - cursor.skipped,
                    |x| (self.event)(&self.h, Event::Erasing(x)),
                )?;
                self.publish(next)?;
            }
            self.transition(EraseFixed)?;
        }
        let mut ranges = self.h.fixed.map(|[x, n]| x..x + n);
        ranges.sort_unstable_by_key(|r| r.start);
        let len = self.h.fixed.iter().map(|r| r[1]).sum();
        if self.h.phase == EraseFixed {
            self.fence()?;
            eraser.erase(&ranges, 0..len, |x| {
                (self.event)(&self.h, Event::Erasing(x))
            })?;
            verify_fs(
                &self.image.file,
                &self.h,
                fixed,
                self.h.outcome == Committed.outcome(),
            )?;
            self.transition(Release)?;
        }
        require(self.h.phase == Release, "expected RELEASE")?;
        eraser.range(&ranges, 0..len, false, |_| Ok(()))?;
        let parity = (self.h.seq % 2) as usize;
        for i in [0, 2] {
            self.fence()?;
            self.remove(&mut eraser, i + 1 - parity)?;
        }
        self.image
            .report_release(&self.h, fixed, |r| (self.event)(&self.h, Event::Receipt(r)))?;
        self.fence()?;
        self.remove(&mut eraser, parity)?;
        self.image.check_mirror(&self.h)?;
        let last = self.image.select()?;
        require(
            last.header == self.h && last.missing == Some(parity),
            "last RELEASE changed",
        )?;
        self.remove(&mut eraser, parity + 2)
    }

    fn remove(&mut self, eraser: &mut Eraser<'_>, slot: usize) -> Result<()> {
        self.image.store(slot, &[0; 4096])?;
        eraser.check(self.h.slots[slot / 2] + (slot % 2) as u64, 1)?;
        (self.event)(&self.h, Event::Removed(slot))
    }
}

#[test]
#[ignore = "requires tests/journal-v6.sh --cleanup-scale in tmpfs"]
fn cleanup_scale_reads() -> Result<()> {
    use crate::journal::v6::fixed::{Run, tests::fixture};
    fn syscr() -> u64 {
        std::fs::read_to_string("/proc/thread-self/io")
            .unwrap()
            .lines()
            .find_map(|s| s.strip_prefix("syscr: "))
            .unwrap()
            .parse()
            .unwrap()
    }
    let before = syscr();
    let overhead = syscr() - before;
    let (mut h, mut fixed) = fixture();
    let image = Image::new(&h)?;
    image.file.set_len(65536 * BLOCK).unwrap();
    let mut eraser = Eraser::new(&image)?;
    // Isolate the three body passes, omitting slots and fixed objects.
    h.fixed = [[0, 0]; 5];
    for pages in [4096u64, 16384] {
        for step in [pages, 37, 1] {
            let ranges: Vec<_> = (0..pages)
                .step_by(step as usize)
                .map(|i| 32768 + 2 * i..32768 + 2 * i + step.min(pages - i))
                .collect();
            h.streams[0].high = pages;
            h.streams[0].cap = pages;
            fixed.runs = ranges
                .iter()
                .enumerate()
                .map(|(i, r)| Run {
                    stream: 0,
                    logical: i as u64 * step,
                    physical: r.start,
                    len: r.end - r.start,
                })
                .collect();
            eraser.range(&ranges, 0..pages, true, |_| Ok(()))?;
            image.file.sync_data().unwrap();
            let expected = 3 * if step == pages {
                pages.div_ceil(64)
            } else {
                pages.div_ceil(step)
            };
            let mut times = [0; 5];
            for time in &mut times {
                let start = syscr();
                let t = std::time::Instant::now();
                eraser.range(&ranges, 0..pages, false, |_| Ok(()))?;
                boundary::erased_regions(&image.file, &h, Some(&fixed))?;
                *time = t.elapsed().as_micros();
                assert_eq!(syscr() - start - overhead, expected);
            }
            times.sort_unstable();
            eprintln!(
                "pages={pages} step={step} reads={expected} median_us={}",
                times[2]
            );
        }
    }
    Ok(())
}

#[test]
fn readback_checks_both_descriptors_and_the_whole_batch() -> Result<()> {
    use crate::journal::v6::tests::init;
    let image = Image::new(&init())?;
    let mut eraser = Eraser::new(&image)?;
    // Independent input for the second pass. A correct cached copy cannot
    // mask a nonzero byte or a short read on the direct descriptor.
    let second = Image::blank(164 * BLOCK)?;
    eraser.reader = direct_reader(&second)?;
    for file in [&image.file, &second] {
        for x in [100, 132, 163] {
            let last = (x + 1) * BLOCK - 1;
            file.write_all_at(&[1], last).unwrap();
            assert_eq!(
                eraser.check(100, 64).unwrap_err(),
                format!("erase readback at {x}")
            );
            file.write_all_at(&[0], last).unwrap();
        }
    }
    eraser.check(100, 64)?;
    second.set_len(163 * BLOCK).unwrap();
    assert!(
        eraser
            .check(100, 64)
            .unwrap_err()
            .contains("short cleanup read")
    );
    eraser.check(100, 63)
}

#[test]
fn restart_and_split_windows_skip_gaps_and_checked_prefix() -> Result<()> {
    use crate::journal::v6::tests::init;
    let image = Image::new(&init())?;
    let mut eraser = Eraser::new(&image)?;
    let ranges = [100..103, 108..238, 256..258, 260..330];
    let addresses: Vec<_> = ranges.iter().cloned().flatten().collect();
    let mut cursor = Cursor {
        remaining: &ranges,
        skipped: 0,
    };
    // Resume inside the second extent. Keep sentinels in the prefix and
    // every gap to catch any write beyond the requested window.
    image
        .file
        .write_all_at(&vec![9; 232 * 4096], 99 * BLOCK)
        .unwrap();
    let mut start = 7;
    for end in [72, 133, 136, 205] {
        cursor.advance(start)?;
        eraser.erase(
            cursor.remaining,
            start - cursor.skipped..end - cursor.skipped,
            |_| Ok(()),
        )?;
        let mut bytes = vec![0; 232 * 4096];
        image.file.read_exact_at(&mut bytes, 99 * BLOCK).unwrap();
        for (i, page) in bytes.chunks_exact(4096).enumerate() {
            let cleared = addresses[7..end as usize].contains(&(99 + i as u64));
            assert_eq!(page, &[if cleared { 0 } else { 9 }; 4096]);
        }
        start = end;
    }
    cursor.advance(start)?;
    assert!(cursor.remaining.is_empty());
    assert!(cursor.advance(start + 1).is_err());
    Ok(())
}
