// SPDX-License-Identifier: GPL-2.0-only
use super::{Entry, Reference, Span};

// Fixed point distances in blocks. Keep twice S, so C and F have equal
// weight even for files with many hard links. Only presentation uses floats.
const SCALE: u128 = 1 << 32;

#[derive(Clone, Copy, Default)]
pub(super) struct Cost {
    pub c: u128,
    pub f: Option<u128>,
}
impl Cost {
    pub fn from_sums(c: u128, f: u128, names: u64, blocks: u64) -> Self {
        Self {
            c: c * SCALE / u128::from(names),
            f: (blocks != 0).then(|| f * SCALE / u128::from(blocks)),
        }
    }

    pub fn score(self) -> u128 {
        self.c + self.f.unwrap_or(self.c)
    }
}

pub(super) struct Sample<'a> {
    pub links: &'a [Reference],
    pub data: &'a [&'a Span],
    pub names: u64,
    pub blocks: u64,
}

fn triangle(n: u64) -> u128 {
    u128::from(n) * u128::from(n + 1) / 2
}

pub(super) fn distance(x: u64, start: u64, end: u64) -> u128 {
    let n = end - start;
    if x <= start {
        u128::from(n) * u128::from(start - x) + triangle(n - 1)
    } else if x >= end {
        u128::from(n) * u128::from(x - end + 1) + triangle(n - 1)
    } else {
        triangle(x - start) + triangle(end - 1 - x)
    }
}

impl Sample<'_> {
    fn names(&self) -> impl DoubleEndedIterator<Item = u64> + '_ {
        self.links
            .iter()
            .filter(|r| r.kind == Entry::Name)
            .map(|r| r.block)
    }

    pub fn cost(&self, x: u64) -> Cost {
        let c = self
            .names()
            .map(|b| u128::from(b.abs_diff(x)))
            .sum::<u128>();
        let f = self
            .data
            .iter()
            .map(|s| distance(x, s.start, s.end()))
            .sum::<u128>();
        Cost::from_sums(c, f, self.names, self.blocks)
    }

    // Leftmost weighted median. At x the forward difference of S changes
    // sign when names and data to the left (inclusive) reach half the weight.
    pub fn median(&self) -> u64 {
        let mut names = self.names();
        let mut lo = names.next().expect("checked external name");
        let mut hi = names.next_back().unwrap_or(lo);
        if self.blocks == 0 {
            return self.names().nth(((self.names - 1) / 2) as usize).unwrap();
        }
        lo = lo.min(self.data[0].start);
        hi = hi.max(self.data.last().unwrap().end() - 1);
        while lo < hi {
            let x = lo + (hi - lo) / 2;
            let a = self.names().take_while(|&b| b <= x).count() as u128;
            let b = self
                .data
                .iter()
                .take_while(|s| s.start <= x)
                .map(|s| u128::from((x + 1).min(s.end()) - s.start))
                .sum::<u128>();
            if a * u128::from(self.blocks) + b * u128::from(self.names)
                >= u128::from(self.names) * u128::from(self.blocks)
            {
                hi = x;
            } else {
                lo = x + 1;
            }
        }
        lo
    }
}

#[derive(Debug, Default)]
pub(crate) struct Metrics {
    count: u64,
    data_count: u64,
    c: u128,
    f: u128,
    pub score: u128,
    c_better: u64,
    c_worse: u64,
    f_better: u64,
    f_worse: u64,
    tradeoffs: u64,
}
impl Metrics {
    pub(super) fn add(&mut self, old: Cost, new: Cost) {
        self.count += 1;
        self.c += new.c;
        self.c_better += u64::from(new.c < old.c);
        self.c_worse += u64::from(new.c > old.c);
        if let (Some(a), Some(b)) = (old.f, new.f) {
            self.data_count += 1;
            self.f += b;
            self.f_better += u64::from(b < a);
            self.f_worse += u64::from(b > a);
            self.tradeoffs += u64::from((new.c < old.c && b > a) || (new.c > old.c && b < a));
        }
        self.score += new.score();
    }
    pub fn objects(&self) -> u64 {
        self.count
    }
    pub fn delta_mean_s(&self, base: &Self) -> String {
        if self.count == 0 {
            return "n/a".to_owned();
        }
        // Subtract the exact totals before rounding, including for very
        // large filesystems with nearly identical average distances.
        let d = self.score.abs_diff(base.score) as f64 / SCALE as f64 / (2 * self.count) as f64;
        format!("{:.6}", if self.score < base.score { -d } else { d })
    }
    pub fn means(&self) -> String {
        let mean = |total: u128, n: u64| {
            if n == 0 {
                "n/a".to_owned()
            } else {
                format!("{:.6}", total as f64 / SCALE as f64 / n as f64)
            }
        };
        format!(
            "mean_c={} mean_f={} mean_s={}",
            mean(self.c, self.count),
            mean(self.f, self.data_count),
            mean(self.score, 2 * self.count)
        )
    }
    pub fn report(&self, key: &str) -> crate::Result<()> {
        reportln!(
            "locality {key} objects={} data_objects={} {} c_better={} c_worse={} f_better={} f_worse={} tradeoffs={}",
            self.count,
            self.data_count,
            self.means(),
            self.c_better,
            self.c_worse,
            self.f_better,
            self.f_worse,
            self.tradeoffs
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Kind;
    #[test]
    fn compare_before_rounding() {
        let mut a = Metrics::default();
        let mut b = Metrics::default();
        assert_eq!(a.delta_mean_s(&b), "n/a");
        for v in [&mut a, &mut b] {
            v.count = 1;
            v.score = 1 << 87;
        }
        b.score += SCALE;
        assert_eq!(a.means(), b.means());
        assert_eq!(a.delta_mean_s(&b), "-0.500000");
        assert_eq!(b.delta_mean_s(&a), "0.500000");
    }

    #[test]
    fn distances_and_balanced_median() {
        for x in 0..30 {
            for a in 0..20 {
                for n in 1..16 {
                    assert_eq!(
                        distance(x, a, a + n),
                        (a..a + n).map(|b| u128::from(x.abs_diff(b))).sum::<u128>()
                    );
                }
            }
        }
        let links = [1, 1, 3, 5].map(|block| Reference {
            block,
            kind: Entry::Name,
            file_type: 1,
            dir: 2,
            target: 15,
            offset: 24,
        });
        let content = Span::new(8, 9, Kind::File, 15);
        let sample = Sample {
            links: &links,
            data: &[&content],
            names: 4,
            blocks: 9,
        };
        assert_eq!(sample.median(), 5);
        assert_eq!(sample.cost(6).score(), sample.cost(8).score());
        assert_eq!(sample.cost(6).c, 7 * SCALE / 2);
        assert_eq!(sample.cost(6).f, Some(6 * SCALE));
    }
}
