// SPDX-License-Identifier: GPL-2.0-only
//! Verify a projection or terminal image from an immutable block source.
//! Expose the same physical order to accounting, bitmaps, directories and
//! E4GRMAN1, but refill a bounded window by scanning the source again.
use super::*;
use std::{cell::RefCell, cmp::Ordering, collections::BinaryHeap};

type Key = (u64, Kind, u32);
#[derive(Clone, Copy)]
struct Claim(Span);

impl Ord for Claim {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.key().cmp(&other.0.key())
    }
}
impl PartialOrd for Claim {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Claim {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Claim {}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct Counts {
    all: usize,
    dirs: usize,
    data: usize,
    metadata: usize,
    files: u64,
    reserves: usize,
    eligible: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Directories,
    Metadata,
    Data,
    Both,
    Reserves,
}

impl Filter {
    fn len(self, counts: Counts) -> usize {
        match self {
            Self::All => counts.all,
            Self::Directories => counts.dirs,
            Self::Metadata => counts.metadata,
            Self::Data => counts.data,
            Self::Both => counts.dirs + counts.data,
            Self::Reserves => counts.reserves,
        }
    }
}

// Most scans fit in one window. Pay for a max-heap only when we actually
// need to discard a claim, reusing the same allocation in both directions.
enum Claims {
    Collect(Vec<Claim>),
    Smallest(BinaryHeap<Claim>),
}

pub(super) struct Window {
    pub(super) collect_links: bool,
    after: Option<Key>,
    limit: usize,
    claims: Claims,
    omitted: Option<Key>,
    seen: Counts,
    filter: Filter,
}
impl Window {
    fn first(bytes: usize) -> Result<Self> {
        let limit = bytes / size_of::<Claim>();
        if limit == 0 {
            return Err("owner window too small".into());
        }
        Ok(Self {
            collect_links: false,
            after: None,
            limit,
            claims: Claims::Collect(Vec::new()),
            omitted: None,
            seen: Counts::default(),
            filter: Filter::All,
        })
    }

    pub(super) fn push(&mut self, s: Span) -> Result<()> {
        self.seen.all = self.seen.all.checked_add(1).ok_or("owner count overflow")?;
        let metadata = !matches!(s.kind, Kind::File | Kind::Unwritten);
        self.seen.metadata += usize::from(metadata);
        let keep = match s.kind {
            Kind::File if s.count != 0 => {
                self.seen.data += 1;
                self.seen.files += u64::from(s.first_data);
                self.seen.eligible = self
                    .seen
                    .eligible
                    .checked_add(u64::from(s.count))
                    .ok_or("data count overflow")?;
                matches!(self.filter, Filter::Data | Filter::Both)
            }
            Kind::Directory => {
                self.seen.dirs += 1;
                matches!(self.filter, Filter::Directories | Filter::Both)
            }
            Kind::ReservedGdt => {
                self.seen.reserves += 1;
                self.filter == Filter::Reserves
            }
            _ => false,
        };
        let keep =
            keep || self.filter == Filter::All || (metadata && self.filter == Filter::Metadata);
        if !keep {
            return Ok(());
        }
        if self.after.is_some_and(|key| s.key() <= key) {
            return Ok(());
        }
        let mut row = Claim(s);
        if let Claims::Collect(rows) = &mut self.claims {
            // Grow with the census, not the host's RAM. Refills reuse this allocation.
            let n = rows.len();
            if n == rows.capacity() && n < self.limit {
                let extra = n.clamp(16, 1 << 20).min(self.limit - n);
                rows.try_reserve_exact(extra)
                    .map_err(|_| "owner window allocation")?;
                if rows.capacity() > self.limit {
                    return Err("owner window exceeds budget".into());
                }
            }
            if n < self.limit {
                rows.push(row);
                return Ok(());
            }
            self.claims = Claims::Smallest(BinaryHeap::from(std::mem::take(rows)));
        }
        let Claims::Smallest(heap) = &mut self.claims else {
            unreachable!()
        };
        if row < *heap.peek().unwrap() {
            std::mem::swap(&mut *heap.peek_mut().unwrap(), &mut row);
        }
        let key = row.0.key();
        self.omitted = Some(self.omitted.map_or(key, |old| old.min(key)));
        Ok(())
    }
}

struct Cache<F> {
    scan: F,
    counts: Counts,
    filter: Filter,
    start: usize,
    rows: Vec<Claim>,
    scans: usize,
}

impl<F: FnMut(Window) -> Result<Window>> Cache<F> {
    fn new(first: Window, scan: F) -> Result<Self> {
        let mut cache = Self {
            scan,
            counts: first.seen,
            filter: Filter::All,
            start: 0,
            rows: Vec::new(),
            scans: 0,
        };
        cache.install(first, 0)?;
        // Give unused capacity back before allocating link indexes.
        cache.rows.shrink_to_fit();
        Ok(cache)
    }

    fn install(&mut self, w: Window, i: usize) -> Result<()> {
        let total = self.filter.len(self.counts);
        let mut rows = match w.claims {
            Claims::Collect(rows) => rows,
            Claims::Smallest(heap) => heap.into_vec(),
        };
        let end = i + rows.len();
        if w.seen != self.counts
            || rows.is_empty()
            || end > total
            || w.omitted.is_some() != (end < total)
        {
            return Err("owner scan count mismatch".into());
        }
        rows.sort_unstable();
        // Multiple claims for a shared xattr differ by inode. A repeated
        // full key on the boundary would be lost by the next strict cut.
        if let Some(key) = w.omitted
            && rows.last().unwrap().0.key() >= key
        {
            return Err("duplicate owner at window boundary".into());
        }
        self.start = i;
        self.rows = rows;
        Ok(())
    }

    fn get(&mut self, filter: Filter, i: usize) -> Result<Span> {
        if i >= filter.len(self.counts) {
            return Err("owner window bounds".into());
        }
        if i == 0 && (self.start != 0 || self.filter != filter) {
            self.rows.clear();
            self.start = 0;
            self.filter = filter;
        }
        if filter != self.filter {
            return Err("nonsequential owner projection".into());
        }
        if i == self.start + self.rows.len() {
            let after = self.rows.last().map(|c| c.0.key());
            self.rows.clear();
            let w = (self.scan)(Window {
                collect_links: false,
                after,
                limit: self.rows.capacity(),
                claims: Claims::Collect(std::mem::take(&mut self.rows)),
                omitted: None,
                seen: Counts::default(),
                filter,
            })?;
            self.scans += 1;
            self.install(w, i)?;
        }
        i.checked_sub(self.start)
            .and_then(|j| self.rows.get(j))
            .map(|c| c.0)
            .ok_or_else(|| "nonsequential owner access".into())
    }
}

// Delivered once per distinct allocated range in physical order, even
// when several inodes share an xattr block or the scan refills a window.
// A successful return from actual() also proves agreement with all bitmaps.
pub(crate) struct Allocated {
    pub blocks: std::ops::Range<u64>,
    pub file_data: bool,
    // In this profile neither external xattrs nor long symlinks contain
    // inode references that could require a rewrite.
    pub immutable: bool,
}

pub(crate) struct Phases {
    sort: &'static str,
    owners: &'static str,
    links: &'static str,
    manifest: &'static str,
}

macro_rules! phases {
    ($prefix:literal) => {
        Phases {
            sort: concat!($prefix, "_sort"),
            owners: concat!($prefix, "_owners"),
            links: concat!($prefix, "_links"),
            manifest: concat!($prefix, "_manifest"),
        }
    };
}

pub(crate) const ACTUAL: Phases = phases!("verify_fs");
pub(crate) const VIEWS: [Phases; 2] = [
    phases!("verify_views_source"),
    phases!("verify_views_target"),
];

pub(crate) struct Observe<'a> {
    pub inodes: Option<&'a mut [u8]>,
    pub allocated: &'a mut dyn FnMut(Allocated) -> Result<()>,
    pub phases: Option<&'static Phases>,
}

pub(crate) struct Census {
    pub root: [u8; 32],
    #[cfg(e4gr_v6)]
    pub counts: WindowCounts,
}

// Count claims before shared xattrs are coalesced by the physical walk.
#[cfg(e4gr_v6)]
pub(crate) struct WindowCounts {
    pub owners: usize,
    pub targets: usize,
    pub dirs: usize,
}

#[cfg(e4gr_v6)]
pub(crate) struct Windows {
    pub capacity: usize,
    pub owner_passes: usize,
    pub link_passes: usize,
}

#[cfg(e4gr_v6)]
impl WindowCounts {
    pub fn forecast(&self, limit: usize) -> Result<Windows> {
        let capacity = Window::first(super::estimate::owner_budget(limit))?.limit;
        // Cache::new shrinks a partially filled first window before sizing links.
        let occupied = self.owners.min(capacity) * size_of::<Claim>();
        let links = links::Layout::new(self.targets, self.dirs, limit - occupied)?;
        Ok(Windows {
            capacity,
            owner_passes: self.owners.div_ceil(capacity),
            link_passes: self.targets.div_ceil(links.width),
        })
    }

    pub fn minimum_bytes() -> u128 {
        Self {
            owners: 1,
            targets: 1,
            dirs: 1,
        }
        .single_pass_bytes()
    }

    pub fn single_pass_bytes(&self) -> u128 {
        let owners = self.owners as u128 * size_of::<Claim>() as u128;
        let links = self.targets as u128 * size_of::<links::Target>() as u128
            + self.dirs as u128 * size_of::<links::Directory>() as u128;
        // Half must fit all claims. Links may reuse any unused capacity.
        owners + owners.max(links)
    }
}

pub(crate) fn actual(
    (fs, scan): (&mut Fs, &mut Fs),
    h: &Header,
    limit: usize,
    mut observe: Observe<'_>,
    verify: manifest::Verify,
    seed: [u8; 16],
    read: impl FnMut(u64, &mut [u8], &mut [Option<manifest::BlockDigest>]) -> Result<()>,
) -> Result<Census> {
    #[cfg(not(test))]
    let bytes = limit.min(super::estimate::owner_budget(limit));
    #[cfg(test)]
    let bytes = std::env::var("E4GR_TEST_OWNER_BYTES")
        .ok()
        .map(|s| s.parse::<usize>().map_err(|_| "invalid owner budget"))
        .transpose()?
        .unwrap_or(limit)
        .min(super::estimate::owner_budget(limit));
    // Link registration may fill preallocated slots but must never grow
    // either vector on an inconsistent image.
    let mut inventory = Inventory::new(h.blocks, Some(0));
    let mut window = Window::first(bytes)?;
    if let Some(links) = links::Layout::for_census(fs, h, limit - bytes)? {
        inventory.links = links;
        window.collect_links = true;
    }
    inventory.capture = Some(window);
    // Capture once in group order. Subsequent refills only replay owners.
    crate::scan::scan_with_bitmaps(fs, h, &mut [], Some(&mut inventory), |g, bits| {
        if let Some(out) = &mut observe.inodes {
            let start = g as usize * bits.len();
            out.get_mut(start..start + bits.len())
                .ok_or("inode bitmap bounds")?
                .copy_from_slice(bits);
        }
        Ok(())
    })?;
    let resize = inventory.resize_root(fs, h)?;
    if let Some(p) = observe.phases {
        crate::output::meter::phase(p.sort)?;
    }
    let first = inventory.capture.take().ok_or("missing owner census")?;
    let preloaded = first.collect_links;
    let counts = first.seen;
    let total = counts.all;
    // object() also visits the hidden journal and optional orphan file.
    let targets = usize::try_from(inventory.objects - 1 - u64::from(h.orphan != 0))
        .map_err(|_| "link census overflow")?;
    let cache = RefCell::new(Cache::new(first, |w| {
        let mut pass = Inventory::new(h.blocks, Some(0));
        pass.capture = Some(w);
        crate::scan::scan(scan, h, &mut [], Some(&mut pass))?;
        pass.resize_root(scan, h)?;
        pass.capture.ok_or_else(|| "missing owner window".into())
    })?);
    let width = cache.borrow().rows.capacity();
    let owner_bytes = width * size_of::<Claim>();
    // Never filter the ownership proof. Only verified, immutable ranges
    // can feed narrower passes. Reuse the full array whenever it fits.
    let get = |i| cache.borrow_mut().get(Filter::All, i);
    let rows = Rows::replay(total, &get);
    if let Some(p) = observe.phases {
        crate::output::meter::phase(p.owners)?;
    }
    let totals = Inventory::verify(rows, fs, h, None, |s| {
        (observe.allocated)(Allocated {
            blocks: s.start..s.end(),
            file_data: matches!(s.kind, Kind::File | Kind::Unwritten),
            immutable: matches!(s.kind, Kind::Xattr | Kind::Symlink),
        })
    })?;
    if let Some(inode) = resize {
        let reserve = |i| cache.borrow_mut().get(Filter::Reserves, i);
        let ranges = if total <= width {
            rows
        } else {
            Rows::replay(counts.reserves, &reserve)
        };
        Inventory::resize(ranges, fs, inode)?;
    }
    let physical_scans = cache.borrow().scans;
    if let Some(p) = observe.phases {
        crate::output::meter::phase(p.links)?;
    }
    let layout = links::Layout::new(targets, inventory.dirs as usize, limit - owner_bytes)?;
    let mut links = if preloaded {
        inventory.links
    } else {
        layout.open()?
    };
    let sample = manifest::BlockSample::new(verify, seed, counts.eligible);
    let (dirs, data) = if total <= width {
        (Filter::All, Filter::All)
    } else if counts.data != 0 && counts.dirs + counts.data <= width {
        (Filter::Both, Filter::Both)
    } else {
        (Filter::Directories, Filter::Data)
    };
    let directory_row = |i| cache.borrow_mut().get(dirs, i);
    let data_row = |i| cache.borrow_mut().get(data, i);
    let directories = Rows::replay(dirs.len(counts), &directory_row);
    let files = Rows::replay(data.len(counts), &data_row);
    let sampling = links::windows::verify(
        fs,
        h,
        (directories, files),
        targets,
        &layout,
        &mut links,
        sample,
    )?;
    let link_scans = cache.borrow().scans - physical_scans;
    let metadata_row = |i| cache.borrow_mut().get(Filter::Metadata, i);
    let input = if total <= width {
        manifest::Input::All(rows)
    } else {
        manifest::Input::Split {
            metadata: Rows::replay(counts.metadata, &metadata_row),
            data: files,
            files: counts.files,
            eligible: counts.eligible,
        }
    };
    if let Some(p) = observe.phases {
        crate::output::meter::phase(p.manifest)?;
    }
    #[cfg(e4gr_manifest_profile)]
    manifest::profile::reset();
    let report = Checked::from_rows(input, sampling, verify, seed, read)?;
    #[cfg(e4gr_manifest_profile)]
    if let Some(p) = observe.phases {
        manifest::profile::report(p.manifest, &report)?;
    }
    report.coverage()?;
    let scans = cache.into_inner().scans;
    let manifest_scans = scans - link_scans - physical_scans;
    let io = fs
        .bytes_read()
        .zip(scan.bytes_read())
        .map(|(a, b)| a + b)
        .unwrap_or_default();
    println!(
        "actual_owners rows={total} window_bytes={owner_bytes} link_bytes={} scans={} shared={} targets={targets} lib_bytes={io} directories={} data_spans={} directory_spans={} metadata_spans={} physical_scans={physical_scans} link_scans={link_scans} manifest_scans={manifest_scans} links_preloaded={} index_limit={limit} link_passes={}",
        layout.bytes,
        scans,
        totals.shared,
        inventory.dirs,
        counts.data,
        counts.dirs,
        counts.metadata,
        u8::from(preloaded),
        targets.div_ceil(layout.width)
    );
    Ok(Census {
        root: report.root,
        #[cfg(e4gr_v6)]
        counts: WindowCounts {
            owners: total,
            targets,
            dirs: inventory.dirs as usize,
        },
    })
}

#[test]
#[cfg(e4gr_v6)]
fn recovery_forecast_matches_owner_refills_and_link_windows() -> Result<()> {
    let counts = WindowCounts {
        owners: 17,
        targets: 100,
        dirs: 10,
    };
    // Optimistically giving all spare memory back to links must still
    // account for the directory entries alongside their target records.
    assert_eq!(counts.single_pass_bytes(), 17 * 24 + 100 * 8 + 10 * 16);
    assert_eq!(WindowCounts::minimum_bytes(), 48);
    assert!(counts.forecast(47).is_err());
    for limit in [48, 144, 816, 1367, 1368] {
        let predicted = counts.forecast(limit)?;
        let scan = |mut w: Window| {
            for n in (0..17).rev() {
                w.push(Span::new(n, 1, Kind::File, 12))?;
            }
            Ok(w)
        };
        let mut cache = Cache::new(scan(Window::first(limit / 2)?)?, scan)?;
        for i in 0..17 {
            assert_eq!(cache.get(Filter::All, i)?.start, i as u64);
        }
        assert_eq!(predicted.owner_passes, cache.scans + 1);
        let width =
            links::Layout::new(100, 10, limit - cache.rows.capacity() * size_of::<Claim>())?.width;
        assert_eq!(predicted.link_passes, 100usize.div_ceil(width));
        assert_eq!(predicted.link_passes == 1, limit >= 1368);
    }
    Ok(())
}

#[test]
fn owner_order_is_independent_of_the_window_limit() {
    // Equal physical addresses for shared xattrs must still sort by inode.
    let input = [
        Span::new(30, 1, Kind::File, 12),
        Span::new(20, 1, Kind::Xattr, 14),
        Span::new(20, 1, Kind::Xattr, 13),
        Span::new(10, 1, Kind::Directory, 2),
    ];
    let mut expected = input.map(|s| s.key());
    expected.sort_unstable();
    for limit in 1..=input.len() + 1 {
        let scan = |mut window: Window| {
            for s in input {
                window.push(s)?;
            }
            Ok(window)
        };
        let first = scan(Window::first(limit * size_of::<Claim>()).unwrap()).unwrap();
        assert_eq!(
            matches!(first.claims, Claims::Collect(_)),
            limit >= input.len()
        );
        let mut cache = Cache::new(first, scan).unwrap();
        for (i, key) in expected.iter().enumerate() {
            assert_eq!(cache.get(Filter::All, i).unwrap().key(), *key);
        }
        assert_eq!(cache.scans, input.len().div_ceil(limit) - 1);
    }
}

#[test]
fn order_and_conflicts_across_windows() {
    let start = 1_u64 << 40;
    let a = Span::new(start, 2, Kind::File, 12);
    let b = Span::new(start + 2, 1, Kind::File, 13);
    let check = |input: &[Span]| {
        let mut first = Window::first(size_of::<Claim>())?;
        for &s in input {
            first.push(s)?;
        }
        let cache = RefCell::new(Cache::new(first, |mut w| {
            for &s in input {
                w.push(s)?;
            }
            Ok(w)
        })?);
        let get = |i| cache.borrow_mut().get(Filter::All, i);
        let rows = Rows::replay(input.len(), &get);
        let used = account_rows(rows, start + 3)?.used;
        assert_eq!(rows.get(0)?.key(), a.key());
        Ok::<_, String>(used)
    };
    assert_eq!(check(&[b, a]).unwrap(), 3);
    assert!(
        check(&[b, Span { len: 3, ..a }])
            .unwrap_err()
            .contains("overlapping owners")
    );
    assert_eq!(
        check(&[a, b, a]).unwrap_err(),
        "duplicate owner at window boundary"
    );
}

#[test]
fn narrow_windows_reuse_and_recheck_census() {
    let input = [
        Span::new(50, 1, Kind::Directory, 2),
        Span::new(30, 1, Kind::File, 12),
        Span {
            count: 0,
            ..Span::new(20, 1, Kind::File, 13)
        },
        Span::new(40, 1, Kind::Unwritten, 12),
        Span::new(10, 1, Kind::ReservedGdt, 0),
    ];
    let mut first = Window::first(2 * size_of::<Claim>()).unwrap();
    for &s in &input {
        first.push(s).unwrap();
    }
    let mut cache = Cache::new(first, |mut w| {
        for &s in &input {
            w.push(s)?;
        }
        Ok(w)
    })
    .unwrap();
    for (filter, expected, scans) in [
        (Filter::All, vec![10, 20, 30, 40, 50], 2),
        (Filter::Both, vec![30, 50], 3),
        (Filter::Both, vec![30, 50], 3),
        (Filter::Directories, vec![50], 4),
        (Filter::Data, vec![30], 5),
        (Filter::Metadata, vec![10, 50], 6),
        (Filter::Reserves, vec![10], 7),
    ] {
        let got: Vec<_> = (0..filter.len(cache.counts))
            .map(|i| cache.get(filter, i).unwrap().start)
            .collect();
        assert_eq!(got, expected);
        assert_eq!(cache.scans, scans);
    }
    for replacement in [
        None,
        Some(Span::new(30, 1, Kind::Unwritten, 12)),
        Some(Span {
            count: 2,
            ..Span::new(30, 2, Kind::File, 12)
        }),
    ] {
        let mut first = Window::first(size_of::<Claim>()).unwrap();
        for &s in &input {
            first.push(s).unwrap();
        }
        let mut cache = Cache::new(first, |mut w| {
            for &s in &input {
                if s.start != 30 {
                    w.push(s)?;
                } else if let Some(r) = replacement {
                    w.push(r)?;
                }
            }
            Ok(w)
        })
        .unwrap();
        assert_eq!(
            cache.get(Filter::Directories, 0).unwrap_err(),
            "owner scan count mismatch"
        );
    }
}

#[test]
#[ignore = "invoked in isolation by tests/owner-window.py"]
fn file_profile() {
    use std::{fs::File, os::unix::fs::FileExt};
    let file = File::open(std::env::var_os("E4GR_TEST_OWNER_IMAGE").unwrap()).unwrap();
    let h = Header::read(&file, file.metadata().unwrap().len()).unwrap();
    let open = || Fs::open(&file, h.blocks, h.groups, h.ipg).unwrap();
    let verify = std::env::var("E4GR_TEST_OWNER_VERIFY").unwrap_or_else(|_| "2:500000".into());
    let (mode, arg) = verify.split_once(':').unwrap();
    let mut direct = 0u64;
    let result = actual(
        (&mut open(), &mut open()),
        &h,
        proof::index_limit().unwrap(),
        Observe {
            phases: None,
            inodes: None,
            allocated: &mut |_| Ok(()),
        },
        manifest::Verify::new(mode.parse().unwrap(), arg.parse().unwrap()).unwrap(),
        [7; 16],
        |start, buf, _| {
            direct += buf.len() as u64;
            file.read_exact_at(buf, start * BLOCK)
                .map_err(|e| e.to_string())
        },
    );
    match result {
        Ok(census) => {
            println!("owner_direct_bytes={direct}");
            print!("owner_root=");
            for b in census.root {
                print!("{b:02x}");
            }
            println!();
        }
        Err(e) => println!("owner_failure={e}"),
    }
}
