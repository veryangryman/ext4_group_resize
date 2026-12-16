// SPDX-License-Identifier: GPL-2.0-only
//! Stream E4GRMAN1 from the checked, physically sorted owner map. Never
//! materialize all addresses, all hashes or the list of selected ranks.
#[cfg(e4gr_manifest_profile)]
pub(super) mod profile;
mod ranks;
use super::{
    Checked, Kind, Rows,
    links::{Links, State},
};
use crate::{
    Result,
    ffi::{Sha256, block_sha256},
    geometry::BLOCK,
};
use ranks::Ranks;
use std::{fs::File, io::Read, os::unix::fs::FileExt};

const BS: usize = BLOCK as usize;
const CHUNK: u64 = 64;

// A digest can be supplied only for bytes authenticated by the same read.
// Ordinary reads leave the slot empty and are hashed by Stream::emit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockDigest([u8; 32]);

#[cfg(any(test, feature = "converter"))]
impl BlockDigest {
    pub(crate) fn verify(block: &[u8; BS], expected: &[u8; 32]) -> Result<Option<Self>> {
        #[cfg(e4gr_manifest_profile)]
        let start = std::time::Instant::now();
        let digest = block_sha256(block)?;
        #[cfg(e4gr_manifest_profile)]
        profile::journal(start.elapsed());
        Ok((&digest == expected).then_some(Self(digest)))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verify {
    pub(crate) mode: u8,
    pub(crate) argument: u64,
}

impl Verify {
    pub fn new(mode: u8, argument: u64) -> Result<Self> {
        if !match mode {
            0 | 3 => argument == 0,
            1 => argument >= BLOCK,
            2 => (1..=1_000_000).contains(&argument),
            _ => false,
        } {
            return Err("invalid verification mode or sample size".into());
        }
        Ok(Self { mode, argument })
    }
    pub fn parse(name: &str, bytes: Option<u64>, ppm: Option<u64>) -> Result<Self> {
        match (name,bytes,ppm) {
            ("metadata",None,None)=>Self::new(0,0),
            ("blocks",Some(b),None)=>Self::new(1,b),
            ("files",None,Some(p))=>Self::new(2,p),
            ("full",None,None)=>Self::new(3,0),
            _=>Err("expected --verify-data metadata, blocks with --sample-bytes, files with --sample-ppm, or full".into()),
        }
    }
    fn name(self) -> &'static str {
        ["metadata", "blocks", "files", "full"][self.mode as usize]
    }
    pub fn describe(self) -> String {
        format!("verify_mode={} verify_arg={}", self.mode, self.argument)
    }
}

pub fn decode_hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("expected {} hexadecimal digits", N * 2));
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn seed() -> Result<[u8; 16]> {
    let mut seed = [0; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("manifest seed: {e}"))?;
    Ok(seed)
}

pub struct Report {
    pub root: [u8; 32],
    seed: [u8; 16],
    verify: Verify,
    metadata: u64,
    eligible: u64,
    selected: u64,
    files: u64,
    complete: u64,
    partial: u64,
    requests: u64,
}

impl Report {
    pub fn coverage(&self) -> crate::Result<()> {
        reportln!(
            "coverage {} eligible_files={} complete_files={} partial_files={} eligible_blocks={} selected_blocks={} selected_bytes={}",
            self.verify.describe(),
            self.files,
            self.complete,
            self.partial,
            self.eligible,
            self.selected,
            self.selected * BLOCK
        )
    }
    pub fn report(&self, expected: Option<[u8; 32]>) -> Result<()> {
        self.coverage()?;
        let verdict = match expected {
            Some(want) if want != self.root => "mismatch",
            Some(_) => "match",
            None => "computed",
        };
        reportln!(
            "manifest={verdict} view=source scheme=E4GRMAN1 mode={} seed={} root={} metadata_blocks={} manifest_read_bytes={} manifest_read_requests={}",
            self.verify.name(),
            hex(&self.seed),
            hex(&self.root),
            self.metadata,
            (self.metadata + self.selected) * BLOCK,
            self.requests
        )?;
        if verdict == "mismatch" {
            return Err("source manifest mismatch".into());
        }
        Ok(())
    }
}

struct Stream<F> {
    read: F,
    buf: Vec<u8>,
    hash: Sha256,
    requests: u64,
    start: u64,
    len: u64,
    role: u8,
    count: [u64; 3],
}
impl<F: FnMut(u64, &mut [u8], &mut [Option<BlockDigest>]) -> Result<()>> Stream<F> {
    fn new(read: F, verify: Verify, seed: [u8; 16]) -> Result<Self> {
        let mut hash = Sha256::new()?;
        hash.update(b"E4GRMAN1")?;
        hash.update(&seed)?;
        hash.update(&[verify.mode])?;
        hash.update(&verify.argument.to_le_bytes())?;
        Ok(Self {
            read,
            buf: vec![0; CHUNK as usize * BS],
            hash,
            requests: 0,
            start: 0,
            len: 0,
            role: 0,
            count: [0; 3],
        })
    }
    // Combine neighbours only within the same section. Gaps never count
    // towards the data budget and are not read by this pass.
    fn push(&mut self, role: u8, start: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        if self.role != role || self.start + self.len != start {
            self.flush()?;
            self.role = role;
            self.start = start;
        }
        self.len += len;
        self.count[role as usize] += len;
        while self.len >= CHUNK {
            self.emit(CHUNK)?
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if self.len > 0 {
            self.emit(self.len)?
        }
        Ok(())
    }
    fn emit(&mut self, n: u64) -> Result<()> {
        let buf = &mut self.buf[..n as usize * BS];
        let mut digests = [None; CHUNK as usize];
        let digests = &mut digests[..n as usize];
        #[cfg(e4gr_manifest_profile)]
        let start = profile::start_read();
        (self.read)(self.start, buf, digests)?;
        #[cfg(e4gr_manifest_profile)]
        let read_end = profile::end_read(start);
        self.requests += 1;
        let mut record = [0; 41];
        record[0] = self.role;
        for (data, digest) in buf.chunks_exact(BS).zip(digests) {
            record[1..9].copy_from_slice(&self.start.to_le_bytes());
            let hash = match digest {
                Some(verified) => verified.0,
                None => {
                    #[cfg(e4gr_manifest_profile)]
                    let start = std::time::Instant::now();
                    let hash = block_sha256(data)?;
                    #[cfg(e4gr_manifest_profile)]
                    profile::plain(start.elapsed());
                    hash
                }
            };
            record[9..].copy_from_slice(&hash);
            self.hash.update(&record)?;
            self.start += 1;
        }
        #[cfg(e4gr_manifest_profile)]
        profile::records(read_end.elapsed());
        self.len -= n;
        Ok(())
    }
    fn finish(mut self) -> Result<([u8; 32], u64, u64, u64)> {
        self.flush()?;
        self.hash.update(&[255])?;
        self.hash.update(&self.count[1].to_le_bytes())?;
        self.hash.update(&self.count[2].to_le_bytes())?;
        Ok((
            self.hash.finish()?,
            self.count[1],
            self.count[2],
            self.requests,
        ))
    }
}

pub(super) enum Input<'a> {
    All(Rows<'a>),
    #[cfg(any(test, feature = "converter"))]
    Split {
        metadata: Rows<'a>,
        data: Rows<'a>,
        files: u64,
        eligible: u64,
    },
}

pub(super) enum Sampling<'a> {
    Index(&'a mut Links),
    #[cfg(any(test, feature = "converter"))]
    Batch {
        bytes: usize,
        counts: (u64, u64),
    },
}

fn mark(links: &mut Links, ino: u32, part: State) -> Result<()> {
    links
        .file(ino, |state| {
            if state == State::Exact || state == part {
                part
            } else {
                State::Partial
            }
        })
        .map(|_| ())
}

pub(super) struct BlockSample {
    seed: [u8; 16],
    eligible: u64,
    k: u64,
}
impl BlockSample {
    pub(super) fn new(verify: Verify, seed: [u8; 16], eligible: u64) -> Self {
        let k = if verify.mode == 1 {
            verify.argument / BLOCK
        } else {
            0
        };
        Self { seed, eligible, k }
    }
    #[cfg(any(test, feature = "converter"))]
    pub(super) fn active(&self) -> bool {
        self.k != 0 && self.k < self.eligible
    }
    #[cfg(any(test, feature = "converter"))]
    pub(super) fn coverage(
        &self,
        rows: Rows<'_>,
        links: &mut Links,
        range: &std::ops::RangeInclusive<u32>,
    ) -> Result<(u64, u64)> {
        self.visit(
            rows,
            |_| Ok(()),
            |ino, part| {
                if range.contains(&ino) {
                    mark(links, ino, part)?;
                }
                Ok(())
            },
        )?;
        links.coverage()
    }

    fn visit(
        &self,
        rows: Rows<'_>,
        mut push: impl FnMut(u64) -> Result<()>,
        mut record: impl FnMut(u32, State) -> Result<()>,
    ) -> Result<()> {
        let mut ranks = Ranks::new(self.seed, self.eligible, self.k)?;
        let mut next = ranks.take()?;
        let mut base = 0;
        for row in rows.iter() {
            let s = row?;
            if s.kind != Kind::File || s.count == 0 {
                continue;
            }
            let len = u64::from(s.count);
            let mut hits = 0;
            while let Some(rank) = next.filter(|&r| r < base + len) {
                push(s.start + (rank - base))?;
                hits += 1;
                next = ranks.take()?;
            }
            let part = if hits == 0 {
                State::Skipped
            } else if hits == len {
                State::Selected
            } else {
                State::Partial
            };
            record(s.owner, part)?;
            base += len;
        }
        if base != self.eligible || next.is_some() {
            return Err("block sampling count mismatch".into());
        }
        Ok(())
    }
}

// The first logical extent may be last in physical order.
fn file_choices(
    rows: Rows<'_>,
    seed: [u8; 16],
    files: u64,
    k: u64,
    mut record: impl FnMut(u32, State) -> Result<()>,
) -> Result<()> {
    let mut ranks = Ranks::new(seed, files, k)?;
    let mut next = ranks.take()?;
    let mut rank = 0;
    for row in rows.iter() {
        let s = row?;
        if s.kind != Kind::File || !s.first_data || s.count == 0 {
            continue;
        }
        let state = if next == Some(rank) {
            next = ranks.take()?;
            State::Selected
        } else {
            State::Skipped
        };
        record(s.owner, state)?;
        rank += 1;
    }
    if rank != files || next.is_some() {
        return Err("unconsumed file rank".into());
    }
    Ok(())
}

// After the link windows are released we can often afford one inode
// number per eligible file, even when its individual extents do not fit.
// Keep selected and skipped numbers in two sorted slices of one allocation.
// This leaves all 32 bits for the inode number and detects missing keys.
#[cfg(any(test, feature = "converter"))]
fn file_ids(
    rows: Rows<'_>,
    seed: [u8; 16],
    files: u64,
    k: u64,
    bytes: usize,
    mut push: impl FnMut(u64, u64) -> Result<()>,
) -> Result<()> {
    if files > (bytes / size_of::<u32>()) as u64 {
        return file_batches(rows, seed, files, k, bytes, push);
    }
    let mut ids = Vec::<u32>::new();
    ids.try_reserve_exact(files as usize)
        .map_err(|_| "file ID allocation")?;
    if ids.capacity() > bytes / size_of::<u32>() {
        return Err("file IDs exceed budget".into());
    }
    ids.resize(files as usize, 0);
    let (selected, skipped) = ids.split_at_mut(k as usize);
    let mut hits = selected.iter_mut();
    let mut misses = skipped.iter_mut();
    file_choices(rows, seed, files, k, |ino, state| {
        let slot = match state {
            State::Selected => hits.next(),
            State::Skipped => misses.next(),
            _ => None,
        };
        *slot.ok_or("file ID count mismatch")? = ino;
        Ok(())
    })?;
    selected.sort_unstable();
    skipped.sort_unstable();
    if selected.windows(2).any(|w| w[0] == w[1]) || skipped.windows(2).any(|w| w[0] == w[1]) {
        return Err("duplicate file sampling key".into());
    }
    for row in rows.iter() {
        let s = row?;
        if s.kind != Kind::File || s.count == 0 {
            continue;
        }
        match (
            selected.binary_search(&s.owner),
            skipped.binary_search(&s.owner),
        ) {
            (Ok(_), Err(_)) => push(s.start, u64::from(s.count))?,
            (Err(_), Ok(_)) => (),
            (Ok(_), Ok(_)) => return Err("duplicate file sampling key".into()),
            (Err(_), Err(_)) => return Err("file has no sampling key".into()),
        }
    }
    Ok(())
}

#[cfg(any(test, feature = "converter"))]
fn file_batches(
    rows: Rows<'_>,
    seed: [u8; 16],
    files: u64,
    k: u64,
    bytes: usize,
    mut push: impl FnMut(u64, u64) -> Result<()>,
) -> Result<()> {
    struct Part {
        start: u64,
        owner: u32,
        count: u16,
        state: State,
    }
    let limit = rows.len().min(bytes / size_of::<Part>());
    if limit == 0 {
        return Err("file window too small".into());
    }
    let mut parts = Vec::new();
    parts
        .try_reserve_exact(limit)
        .map_err(|_| "file window allocation")?;
    if parts.capacity() > limit {
        return Err("file window exceeds budget".into());
    }
    let mut pos = 0;
    while pos < rows.len() {
        // Resume the physical stream by replaying its prefix after the rank pass.
        parts.clear();
        for (i, row) in rows.iter().enumerate() {
            let s = row?;
            if i < pos {
                continue;
            }
            pos = i + 1;
            if s.kind == Kind::File && s.count != 0 {
                parts.push(Part {
                    start: s.start,
                    owner: s.owner,
                    count: s.count,
                    state: State::Exact,
                });
                if parts.len() == limit {
                    break;
                }
            }
        }
        if parts.is_empty() {
            break;
        }
        parts.sort_unstable_by_key(|s| s.owner);
        file_choices(rows, seed, files, k, |ino, state| {
            let i = parts.partition_point(|p| p.owner < ino);
            for p in parts[i..].iter_mut().take_while(|p| p.owner == ino) {
                p.state = state;
            }
            Ok(())
        })?;
        parts.sort_unstable_by_key(|s| s.start);
        for p in &parts {
            match p.state {
                State::Selected => push(p.start, u64::from(p.count))?,
                State::Skipped => (),
                _ => return Err("file has no sampling key".into()),
            }
        }
    }
    Ok(())
}

impl Checked {
    pub fn source_manifest(
        &mut self,
        file: &File,
        verify: Verify,
        seed: [u8; 16],
    ) -> Result<Report> {
        self.manifest(verify, seed, |start, buf| {
            file.read_exact_at(buf, start * BLOCK)
                .map_err(|e| format!("manifest read at block {start}: {e}"))
        })
    }

    pub(super) fn manifest(
        &mut self,
        verify: Verify,
        seed: [u8; 16],
        mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<Report> {
        let spans = super::Rows::new(&self.map.spans, self.map.runs.as_ref());
        Self::from_rows(
            Input::All(spans),
            Sampling::Index(&mut self.map.links),
            verify,
            seed,
            |start, buf, _| read(start, buf),
        )
    }

    pub(super) fn from_rows(
        input: Input<'_>,
        sampling: Sampling<'_>,
        verify: Verify,
        seed: [u8; 16],
        read: impl FnMut(u64, &mut [u8], &mut [Option<BlockDigest>]) -> Result<()>,
    ) -> Result<Report> {
        let mut stream = Stream::new(read, verify, seed)?;
        let (spans, file_rows, mut files, mut eligible) = match input {
            Input::All(rows) => (rows, rows, 0u64, 0u64),
            #[cfg(any(test, feature = "converter"))]
            Input::Split {
                metadata,
                data,
                files,
                eligible,
            } => (metadata, data, files, eligible),
        };
        let mut previous = None;
        // account() admits shared addresses only for a verified xattr block.
        for row in spans.iter() {
            let s = row?;
            if previous == Some(s.start) {
                continue;
            }
            previous = Some(s.start);
            match s.kind {
                Kind::File => {
                    eligible += u64::from(s.count);
                    files += u64::from(s.first_data);
                }
                Kind::Unwritten => (),
                _ => stream.push(1, s.start, u64::from(s.len))?,
            }
        }
        let data = || {
            file_rows
                .iter()
                .filter(|s| !matches!(s, Ok(s) if s.kind != Kind::File || s.count == 0))
        };
        let (complete, partial) = match verify.mode {
            0 => (0, 0),
            2 => {
                let k =
                    (u128::from(files) * u128::from(verify.argument)).div_ceil(1_000_000) as u64;
                match sampling {
                    Sampling::Index(links) => {
                        links.reset_coverage()?;
                        file_choices(file_rows, seed, files, k, |ino, state| {
                            links.file(ino, |_| state).map(|_| ())
                        })?;
                        links.seal()?;
                        for row in data() {
                            let s = row?;
                            match links.file(s.owner, |state| state)? {
                                State::Selected => stream.push(2, s.start, u64::from(s.count))?,
                                State::Skipped => (),
                                _ => return Err("file has no sampling key".into()),
                            }
                        }
                    }
                    #[cfg(any(test, feature = "converter"))]
                    Sampling::Batch { bytes, .. } => {
                        file_ids(file_rows, seed, files, k, bytes, |start, len| {
                            stream.push(2, start, len)
                        })?;
                    }
                }
                (k, 0)
            }
            1 if verify.argument / BLOCK < eligible => {
                let sample = BlockSample::new(verify, seed, eligible);
                let push = |block| stream.push(2, block, 1);
                let counts = match sampling {
                    Sampling::Index(links) => {
                        links.reset_coverage()?;
                        sample.visit(file_rows, push, |ino, part| mark(links, ino, part))?;
                        links.coverage()?
                    }
                    #[cfg(any(test, feature = "converter"))]
                    Sampling::Batch { counts, .. } => {
                        sample.visit(file_rows, push, |_, _| Ok(()))?;
                        counts
                    }
                };
                if stream.count[2] != sample.k {
                    return Err("block sampling count mismatch".into());
                }
                counts
            }
            1 | 3 => {
                for row in data() {
                    let s = row?;
                    stream.push(2, s.start, u64::from(s.count))?
                }
                (files, 0)
            }
            _ => return Err("unknown verification mode".into()),
        };
        let (root, metadata, selected, requests) = stream.finish()?;
        Ok(Report {
            root,
            seed,
            verify,
            metadata,
            eligible,
            selected,
            files,
            complete,
            partial,
            requests,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{Inventory, Span, Totals};
    fn fixture(spans: Vec<Span>) -> Checked {
        let mut map = Inventory::new(1 << 40, Some(1 << 20));
        for ino in [12, 13] {
            map.links.register(ino, 0x8000, 1, &mut map.budget).unwrap();
        }
        for span in spans {
            map.add(span).unwrap();
        }
        Checked {
            map,
            totals: Totals::default(),
            references: Vec::new(),
        }
    }

    fn extent(ino: u32, start: u64, logical: u32, len: u16) -> Span {
        Span {
            count: len,
            logical,
            first_data: logical == 0,
            ..Span::new(start, len.into(), Kind::File, ino)
        }
    }

    #[test]
    fn authenticated_and_plain_blocks_share_the_same_manifest() {
        let run = |reuse: bool, damage: Option<u64>| {
            let mut stream = Stream::new(
                |start, buf, digests| {
                    assert!(digests.iter().all(Option::is_none));
                    for (i, block) in buf.chunks_exact_mut(BS).enumerate() {
                        let addr = start + i as u64;
                        block.fill(addr as u8);
                        let expected = crate::ffi::try_sha256(block)?;
                        if damage == Some(addr) {
                            block[0] ^= 1;
                        }
                        if reuse && i % 2 == 0 && start == 1 {
                            digests[i] = Some(
                                BlockDigest::verify((&*block).try_into().unwrap(), &expected)?
                                    .ok_or("changed block")?,
                            );
                        }
                    }
                    Ok(())
                },
                Verify::default(),
                [7; 16],
            )?;
            stream.push(1, 1, CHUNK + 1)?;
            stream.finish()
        };
        let plain = run(false, None).unwrap();
        assert_eq!(run(true, None).unwrap(), plain);
        assert_eq!(run(true, Some(1)).unwrap_err(), "changed block");
        // The next chunk reuses buffer slot zero, but has no verified hash.
        assert_ne!(run(true, Some(CHUNK + 1)).unwrap().0, plain.0);
    }

    #[test]
    fn reversed_physical_order_and_partial_coverage() {
        let mut map = fixture(vec![
            extent(12, 5, 1, 1),
            extent(13, 10, 0, 1),
            extent(12, 20, 0, 1),
        ]);
        for seed in [[1; 16], [3; 16], [4; 16], [5; 16]] {
            let mut read = Vec::new();
            let report = map
                .manifest(Verify::new(2, 1).unwrap(), seed, |a, _| {
                    read.push(a);
                    Ok(())
                })
                .unwrap();
            let rank = Ranks::new(seed, 2, 1).unwrap().take().unwrap().unwrap();
            assert_eq!(read, if rank == 0 { vec![10] } else { vec![5, 20] });
            assert_eq!((report.complete, report.partial), (1, 0));
            for bytes in [16, 32, 48] {
                let mut reads = Vec::new();
                let batch = Checked::from_rows(
                    Input::All(Rows::new(&map.map.spans, None)),
                    Sampling::Batch {
                        bytes,
                        counts: (0, 0),
                    },
                    Verify::new(2, 1).unwrap(),
                    seed,
                    |a, _, _| {
                        reads.push(a);
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(batch.root, report.root);
                assert_eq!(reads, read);
            }
            let report = map
                .manifest(Verify::new(1, 2 * BLOCK).unwrap(), seed, |_, _| Ok(()))
                .unwrap();
            assert_eq!((report.selected, report.complete), (2, 1));
            assert!(report.partial <= 1);
        }
    }

    #[test]
    fn sparse_file_ids_and_extent_fallback_agree() {
        let input = [
            extent(u32::MAX, 9, 1, 1),
            extent(20, 10, 0, 1),
            extent(23, 19, 0, 2),
            extent(25, 40, 0, 1),
            extent(u32::MAX, 50, 0, 1),
            extent(26, 70, 0, 1),
            extent(27, 90, 0, 1),
        ];
        let rows = Rows::new(&input, None);
        for k in 0..=6 {
            let mut expected = Vec::new();
            file_batches(rows, [3; 16], 6, k, 32, |a, n| {
                expected.push((a, n));
                Ok(())
            })
            .unwrap();
            for bytes in [16, 23, 24, 32] {
                let mut result = Vec::new();
                file_ids(rows, [3; 16], 6, k, bytes, |a, n| {
                    result.push((a, n));
                    Ok(())
                })
                .unwrap();
                assert_eq!(result, expected);
            }
        }
        for (logical, error) in [
            (0, "duplicate file sampling key"),
            (1, "file has no sampling key"),
        ] {
            let mut broken = input;
            broken[0] = extent(if logical == 0 { 20 } else { 21 }, 9, logical, 1);
            let count = if logical == 0 { 7 } else { 6 };
            assert_eq!(
                file_ids(Rows::new(&broken, None), [3; 16], count, 3, 32, |_, _| Ok(
                    ()
                ))
                .unwrap_err(),
                error
            );
        }
    }

    #[test]
    fn sparse_sample_skips_billions_of_bytes() {
        // 512 GiB of logical content. The map uses only 4096 spans.
        let mut map = fixture(
            (0..4096)
                .map(|i| extent(12, (1u64 << 32) + u64::from(i) * 32768, i * 32768, 32768))
                .collect(),
        );
        let mut blocks = 0;
        let result = map
            .manifest(
                Verify::new(1, 6 * BLOCK + 111).unwrap(),
                [3; 16],
                |addr, buf| {
                    assert!(addr >= 1u64 << 32);
                    assert_eq!(buf.len(), 4096);
                    blocks += 1;
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            (blocks, result.eligible, result.partial, result.complete),
            (6, 1 << 27, 1, 0)
        );
        assert!(
            map.manifest(Verify::new(3, 0).unwrap(), [3; 16], |_, _| Err(
                "read failed".into()
            ))
            .is_err()
        );
    }

    #[test]
    fn shared_metadata_empty_files_and_read_boundaries() {
        let mut map = fixture(vec![
            Span::new(0, 1, Kind::Super, 0),
            Span::new(1, 64, Kind::Table, 0),
            Span::new(68, 1, Kind::Xattr, 12),
            Span::new(68, 1, Kind::Xattr, 13),
            Span::new(69, 2, Kind::Unwritten, 13),
        ]);
        for (mode, arg) in [(0, 0), (1, u64::MAX), (2, 1), (2, 1_000_000), (3, 0)] {
            let mut reads = Vec::new();
            let report = map
                .manifest(Verify::new(mode, arg).unwrap(), [1; 16], |a, buf| {
                    reads.push((a, buf.len() / BS));
                    Ok(())
                })
                .unwrap();
            assert_eq!(reads, [(0, 64), (64, 1), (68, 1)]);
            assert_eq!(
                (
                    report.metadata,
                    report.eligible,
                    report.selected,
                    report.files
                ),
                (66, 0, 0, 0)
            );
        }
    }

    #[test]
    fn checked_arguments() {
        for (mode, arg) in [(0, 1), (1, 4095), (2, 0), (2, 1_000_001), (3, 1), (4, 0)] {
            assert!(Verify::new(mode, arg).is_err());
        }
    }
}
