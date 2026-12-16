// SPDX-License-Identifier: GPL-2.0-only
//! E4GRSEL1 in increasing rank order with constant auxiliary space.
use crate::{Result, ffi::try_sha256};

fn reduce(raw: [u8; 32], m: u64) -> Option<u64> {
    // Reject the last 2^256 mod m values. Only the low limb can differ
    // from all ones in that short tail, since m fits in u64.
    let modulus = u128::from(m);
    let half = (u128::MAX % modulus + 1) % modulus;
    let tail = (half * half % modulus) as u64;
    let low = u64::from_le_bytes(raw[..8].try_into().unwrap());
    if raw[8..].iter().all(|&b| b == 255) && u64::MAX - low < tail {
        return None;
    }
    Some(
        raw.iter()
            .rev()
            .fold(0u128, |r, &b| (r * 256 + u128::from(b)) % modulus) as u64,
    )
}

fn uniform(seed: [u8; 16], m: u64, tag: u8, j: u64) -> Result<u64> {
    if m == 0 {
        return Err("empty sampling interval".into());
    }
    if m == 1 {
        return Ok(0);
    }
    let mut bytes = [0; 45];
    bytes[..8].copy_from_slice(b"E4GRSEL1");
    bytes[8..24].copy_from_slice(&seed);
    bytes[24] = tag;
    bytes[25..33].copy_from_slice(&m.to_le_bytes());
    bytes[33..41].copy_from_slice(&j.to_le_bytes());
    for attempt in 0..=u32::MAX {
        bytes[41..].copy_from_slice(&attempt.to_le_bytes());
        if let Some(value) = reduce(try_sha256(&bytes)?, m) {
            return Ok(value);
        }
    }
    Err("sampling attempts exhausted".into())
}

fn mul_div(a: u64, b: u64, c: u64) -> u64 {
    (u128::from(a) * u128::from(b) / u128::from(c)) as u64
}

pub(super) struct Ranks {
    seed: [u8; 16],
    n: u64,
    k: u64,
    offset: u64,
    j: u64,
    left: u64,
}
impl Ranks {
    pub fn new(seed: [u8; 16], n: u64, k: u64) -> Result<Self> {
        if k > n {
            return Err("sample exceeds population".into());
        }
        let mut r = Self {
            seed,
            n,
            k,
            offset: 0,
            j: 0,
            left: k,
        };
        if k == 0 || k == n {
            return Ok(r);
        }
        r.offset = uniform(seed, n, 0, 0)?;
        if r.offset != 0 {
            // The stratum containing the first rank that wraps may select
            // either side of the cut. Visit wrapped points first.
            let cut = n - r.offset;
            r.j = mul_div(cut, k, n);
            if r.point()? < cut {
                r.advance();
            }
        }
        Ok(r)
    }
    fn advance(&mut self) {
        self.j += 1;
        if self.j == self.k {
            self.j = 0
        }
    }
    fn point(&self) -> Result<u64> {
        let a = mul_div(self.j, self.n, self.k);
        let b = mul_div(self.j + 1, self.n, self.k);
        Ok(a + uniform(self.seed, b - a, 1, self.j)?)
    }
    pub fn take(&mut self) -> Result<Option<u64>> {
        if self.left == 0 {
            return Ok(None);
        }
        let rank = if self.k == self.n {
            self.j
        } else {
            let p = self.point()?;
            let cut = self.n - self.offset;
            if p >= cut { p - cut } else { p + self.offset }
        };
        self.advance();
        self.left -= 1;
        Ok(Some(rank))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejection_tail() {
        assert_eq!(reduce([255; 32], 3), None);
        let mut last = [255; 32];
        last[0] -= 1;
        assert_eq!(reduce(last, 3), Some(2));
        assert_eq!(reduce([255; 32], 16), Some(15));
        assert_eq!(reduce([255; 32], u64::MAX), None);
    }

    #[test]
    fn rotated_stream_matches_sorted_strata() {
        for n in 0..=32 {
            for k in 0..=n {
                for seed in [[1; 16], [13; 16], [248; 16]] {
                    let mut r = Ranks::new(seed, n, k).unwrap();
                    let mut expected = Vec::new();
                    for j in 0..k {
                        let a = j * n / k;
                        let b = (j + 1) * n / k;
                        expected.push(
                            (uniform(seed, n, 0, 0).unwrap()
                                + a
                                + uniform(seed, b - a, 1, j).unwrap())
                                % n,
                        );
                    }
                    expected.sort_unstable();
                    for point in expected {
                        assert_eq!(r.take().unwrap(), Some(point));
                    }
                    assert_eq!(r.take().unwrap(), None);
                }
            }
        }
        assert!(Ranks::new([1; 16], 3, 4).is_err());
    }

    #[test]
    fn huge_sample_can_be_consumed_lazily() {
        let mut r = Ranks::new([0xab; 16], u64::MAX, u64::MAX - 17).unwrap();
        for i in 0..1000 {
            let rank = r.take().unwrap().unwrap();
            assert!((i..=i + 17).contains(&rank));
        }
    }
}
