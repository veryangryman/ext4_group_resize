// SPDX-License-Identifier: GPL-2.0-only
//! Inode numbers are one-based. Products use widened operands throughout.
#![forbid(unsafe_code)]
use crate::Result;

pub const BLOCK: u64 = 4096;
pub const MAX: u64 = u32::MAX as u64;

pub fn groups(blocks: u64, bpg: u32) -> u64 {
    blocks.div_ceil(u64::from(bpg))
}

pub fn check_ipg(p: u32) -> Result<()> {
    if !(16..=32768).contains(&p) || !p.is_multiple_of(16) {
        return Err(format!(
            "invalid ipg {p}, expected a multiple of 16 in 16..32768"
        ));
    }
    Ok(())
}

pub fn count(bytes: &[u8]) -> u64 {
    bytes.iter().map(|b| u64::from(b.count_ones())).sum()
}

#[derive(Debug)]
pub struct Candidate {
    pub p: u32,
    pub limit: u64,
    pub future: u128,
    pub above: u64,
    pub same: u64,
    pub crowded: u32,
}

impl Candidate {
    pub fn new(p: u32, n: u32, m: u64) -> Self {
        Self {
            p,
            limit: u64::from(n) * u64::from(p),
            future: u128::from(m) * u128::from(p),
            above: 0,
            same: 0,
            crowded: 0,
        }
    }

    pub fn add(&mut self, group: u32, bitmap: &[u8], used: u64) {
        if used == 0 {
            return;
        }
        let old = bitmap.len() as u64 * 8;
        let base = u64::from(group) * old;
        // The capacity and both group sizes are byte aligned.
        let keep = self.limit.saturating_sub(base).min(old);
        if keep < old {
            self.above += count(&bitmap[(keep / 8) as usize..]);
        }
        // With different divisors, identical quotient and remainder imply
        // quotient zero. Only the common prefix of group zero is unchanged.
        if old == u64::from(self.p) {
            self.same += used;
        } else if group == 0 {
            self.same = count(&bitmap[..bitmap.len().min(self.p as usize / 8)]);
        }
        self.crowded += u32::from(used > u64::from(self.p));
    }
    pub fn fits(&self, used: u64, q: u64) -> bool {
        self.limit <= MAX && self.limit.checked_sub(used).is_some_and(|n| n >= q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn historical() {
        let n = groups(64_455_865_210, 32768);
        let m = groups(75_198_509_434, 32768);
        let double = groups(150_397_018_868, 32768);
        assert_eq!((n, m, double), (1_967_037, 2_294_877, 4_589_753));
        for (p, now, then) in [
            (2048, 4028491776, 4699908096),
            (1872, 3682293264, 4296009744),
            (1856, 3650820672, 4259291712),
            (1792, 3524930304, 4112419584),
            (1024, 2014245888, 2349954048),
        ] {
            let c = Candidate::new(p, n as u32, m);
            assert_eq!((c.limit, c.future), (now, then));
        }
        for p in [512, 768, 896, 928, 944, 1024] {
            let c = Candidate::new(p, n as u32, double);
            assert_eq!(c.future <= u128::from(MAX), p <= 928);
        }
        assert!(check_ipg(1871).is_err());
        assert!(check_ipg(0).is_err());
        for inc in [0, 1] {
            let c = Candidate::new(2048, 8, groups(68_719_443_968 + inc, 32768));
            assert_eq!(c.future <= u128::from(MAX), inc == 0);
        }
        assert!(!Candidate::new(512, 8, m).fits(12, u64::MAX));
        assert!(Candidate::new(896, 8, m).fits(4096, 3072));
        assert!(!Candidate::new(880, 8, m).fits(4096, 3072));
    }

    #[test]
    fn compare_to_individual_inode_coordinates() {
        for old in [16u32, 48, 512, 2048] {
            let mut maps = vec![vec![0u8; old as usize / 8]; 8];
            for i in 0..old * 8 {
                if i % 7 < 3 || i == old * 8 - 1 {
                    maps[(i / old) as usize][(i % old / 8) as usize] |= 1 << (i % 8);
                }
            }
            for p in [16, 32, 48, 512, 896, 1024, 2048, 32768] {
                let mut c = Candidate::new(p, 8, 72);
                let (mut above, mut same, mut crowded) = (0, 0, 0);
                for (g, map) in maps.iter().enumerate() {
                    c.add(g as u32, map, count(map));
                    let mut used = 0;
                    for pos in 0..old {
                        if map[(pos / 8) as usize] & (1 << (pos % 8)) == 0 {
                            continue;
                        }
                        let i = old * g as u32 + pos;
                        used += 1;
                        if i >= 8 * p {
                            above += 1;
                        } else if (i / p, i % p) == (g as u32, pos) {
                            same += 1;
                        }
                    }
                    if used > p {
                        crowded += 1;
                    }
                }
                assert_eq!((c.above, c.same, c.crowded), (above, same, crowded));
            }
        }
    }
}
