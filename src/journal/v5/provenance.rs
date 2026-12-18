// SPDX-License-Identifier: GPL-2.0-only
//! Optional v5 publication metadata. Clocks are diagnostic only. Neither
//! decoding nor predicting the next transition consults the current clock.
use super::*;
use std::{
    fs::File,
    io::Read,
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};

const SCHEME: usize = 2412;
pub(super) const START: usize = 3936;
const VERSION: &str = env!("CARGO_PKG_VERSION");

// Hash the executable behind the running process even if its pathname
// has since been replaced. Cache once per process, never once per batch.
static BUILD: LazyLock<Result<Hash>> = LazyLock::new(|| {
    let mut exe = File::open("/proc/self/exe").map_err(|e| format!("build ID: {e}"))?;
    let mut hash = crate::ffi::Sha256::new()?;
    let mut buf = [0; 32768];
    loop {
        let n = exe.read(&mut buf).map_err(|e| format!("build ID: {e}"))?;
        if n == 0 {
            return hash.finish();
        }
        hash.update(&buf[..n])?;
    }
});

pub(in crate::journal) fn writer() -> Result<(&'static str, Hash)> {
    Ok((version(VERSION.as_bytes())?, BUILD.clone()?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Time {
    seconds: i64,
    nanos: u32,
}

impl Time {
    fn now() -> Result<Self> {
        let ns = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as i128,
            Err(e) => -(e.duration().as_nanos() as i128),
        };
        Ok(Self {
            seconds: ns
                .div_euclid(1_000_000_000)
                .try_into()
                .map_err(|_| "clock out of range")?,
            nanos: ns.rem_euclid(1_000_000_000) as u32,
        })
    }

    fn encode(self, b: &mut Block, off: usize) {
        b[off..off + 8].copy_from_slice(&self.seconds.to_le_bytes());
        put32(b, off + 8, self.nanos);
    }

    fn decode(b: &Block, off: usize) -> Result<Self> {
        let nanos = word(b, off + 8);
        require(nanos < 1_000_000_000, "invalid journal nanoseconds")?;
        Ok(Self {
            seconds: i64::from_le_bytes(get(b, off)),
            nanos,
        })
    }
}

impl std::fmt::Display for Time {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ns = self.seconds as i128 * 1_000_000_000 + self.nanos as i128;
        let sign = if ns < 0 { "-" } else { "" };
        let n = ns.unsigned_abs();
        write!(f, "{sign}{}.{:09}", n / 1_000_000_000, n % 1_000_000_000)
    }
}

fn version(bytes: &[u8]) -> Result<&str> {
    let len = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    let value = &bytes[..len];
    require(
        (1..=32).contains(&len)
            && value
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || b".-+".contains(&c)),
        "invalid journal writer version",
    )?;
    std::str::from_utf8(value).map_err(|_| "invalid journal version".into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Provenance {
    created_at: Time,
    updated_at: Time,
    creator_version: String,
    writer_version: String,
    build_id: Hash,
}

impl Provenance {
    pub(super) fn new(recipe: &Recipe) -> Result<Box<Self>> {
        require(recipe.end() <= START, "no room for publication metadata")?;
        let (v, build_id) = writer()?;
        let now = Time::now()?;
        Ok(Box::new(Self {
            created_at: now,
            updated_at: now,
            creator_version: v.into(),
            writer_version: v.into(),
            build_id,
        }))
    }

    pub(super) fn update(&mut self) -> Result<()> {
        let (v, build_id) = writer()?;
        self.writer_version = v.into();
        self.build_id = build_id;
        self.updated_at = Time::now()?;
        Ok(())
    }

    pub(super) fn encode(&self, b: &mut Block) {
        put32(b, SCHEME, 1);
        self.created_at.encode(b, START);
        self.updated_at.encode(b, START + 16);
        for (off, v) in [(3968, &self.creator_version), (4000, &self.writer_version)] {
            b[off..off + v.len()].copy_from_slice(v.as_bytes());
        }
        b[4032..4064].copy_from_slice(&self.build_id);
    }

    pub(super) fn decode(b: &Block, recipe: Option<&Recipe>) -> Result<Option<Box<Self>>> {
        match word(b, SCHEME) {
            0 => return Ok(None), // legacy exclusions may occupy the whole tail
            1 => require(
                recipe.is_some_and(|r| r.end() <= START),
                "overlapping publication metadata",
            )?,
            _ => return Err("unknown publication metadata".into()),
        }
        let p = Self {
            created_at: Time::decode(b, START)?,
            updated_at: Time::decode(b, START + 16)?,
            creator_version: version(&b[3968..4000])?.into(),
            writer_version: version(&b[4000..4032])?.into(),
            build_id: get(b, 4032),
        };
        require(
            !zero(&p.build_id)
                && (number(b, 24) != 1
                    || (p.created_at == p.updated_at && p.creator_version == p.writer_version)),
            "invalid publication metadata",
        )?;
        // Header::decode checks all padding by canonical re-encoding.
        Ok(Some(Box::new(p)))
    }
}

impl Header {
    pub(super) fn same_origin(&self, other: &Self) -> bool {
        match (&self.provenance, &other.provenance) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.created_at == b.created_at && a.creator_version == b.creator_version
            }
            _ => false,
        }
    }

    pub(super) fn publication(&self) -> String {
        match &self.provenance {
            Some(p) => format!("created_at={} updated_at={} creator_version={} writer_version={} build_id={}",
                p.created_at,p.updated_at,p.creator_version,p.writer_version,binding::hex(&p.build_id)),
            None => "created_at=unknown updated_at=unknown creator_version=unknown writer_version=unknown build_id=unknown".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initial() -> Header {
        let mut h = test_header();
        let recipe = Recipe::new(h.ipg, [3, 0, 8, 52, 20, 3]).unwrap();
        h.provenance = Some(Provenance::new(&recipe).unwrap());
        h.recipe = Some(recipe);
        h.params = h.parameters([3; 32]);
        h
    }

    #[test]
    fn writer_changes_and_clock_rollback_do_not_order_generations() {
        let h = initial();
        let mut next = h.next(PLANNING, 1);
        next.root = [7; 32];
        next.root_len = 1;
        let p = next.provenance.as_mut().unwrap();
        p.updated_at = Time {
            seconds: -1,
            nanos: 999_999_999,
        };
        p.writer_version = "1.0.0-rc.7+test".into();
        p.build_id = [0x77; 32];
        assert_eq!(p.updated_at.to_string(), "-0.000000001");
        assert!(next.follows(&h));
        assert_eq!(
            Header::decode(&next.encode(), h.blocks, h.slots, 0).unwrap(),
            next
        );
        assert_eq!(next.parameters([3; 32]), h.params);
        let mut changed = next.clone();
        changed
            .provenance
            .as_mut()
            .unwrap()
            .creator_version
            .push('1');
        assert!(!changed.follows(&h));
        changed = next.clone();
        changed.provenance.as_mut().unwrap().created_at.seconds += 1;
        assert!(!changed.follows(&h));
        changed.provenance = None;
        assert!(!changed.follows(&h));
        let mut disk = vec![[0; BS]; h.blocks];
        for address in h.positions() {
            disk[address] = h.encode();
        }
        for address in next.positions() {
            disk[address] = next.encode();
        }
        assert_eq!(history(&disk).unwrap().last(), Some(&next));
        // A second timestamp for one seq must still be a conflict.
        let mut other = next.clone();
        other.provenance.as_mut().unwrap().updated_at.seconds += 1;
        disk[next.positions()[0]] = other.encode();
        assert_eq!(history(&disk).unwrap_err(), "conflicting slots");
    }

    #[test]
    fn metadata_has_canonical_encoding_and_shares_space_with_exclusions() {
        let h = initial();
        let decode = |b: &Block| Header::decode(b, h.blocks, h.slots, 1);
        assert_eq!(decode(&h.encode()).unwrap(), h);
        for (off, value) in [
            (SCHEME, 0),
            (SCHEME, 2),
            (3944, 1_000_000_000),
            (3960, 1_000_000_000),
            (3948, 1),
            (3952, 0),
            (3968, 0),
            (4000, 0x20),
            (4031, 0xff),
        ] {
            let mut b = h.encode();
            put32(&mut b, off, value);
            let digest = sha256(&b[..4064]);
            b[4064..].copy_from_slice(&digest);
            assert!(decode(&b).is_err(), "offset {off}");
        }
        let mut r = h.staged().unwrap().clone();
        r.excluded = (0..82).map(|i| 500 + i * 2..501 + i * 2).collect();
        assert_eq!(r.end(), START);
        assert!(Provenance::new(&r).is_ok());
        r.excluded.push(800..801);
        assert!(Provenance::new(&r).is_err());
        assert!(Provenance::decode(&h.encode(), Some(&r)).is_err());
    }
}
