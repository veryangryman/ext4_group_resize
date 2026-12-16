// SPDX-License-Identifier: GPL-2.0-only
//! Ordered free space, grid positions and interval subtraction. The caller
//! must propagate page errors even when the next cut is in a later gap.
use super::{Area, Grid, Result, size};
use crate::inventory::external::{Index, Record, Workspace};

#[derive(Clone, Copy)]
pub(super) struct Gap {
    pub start: u64,
    pub end: u64,
}
impl From<Area> for Gap {
    fn from(r: Area) -> Self {
        Self {
            start: r.start,
            end: r.end,
        }
    }
}
impl Gap {
    pub fn area(self) -> Area {
        self.start..self.end
    }
}
impl Record for Gap {
    const TAG: [u8; 4] = *b"JGAP";
    const SIZE: usize = 16;
    fn encode(self, b: &mut [u8]) {
        b[..8].copy_from_slice(&self.start.to_le_bytes());
        b[8..].copy_from_slice(&self.end.to_le_bytes());
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let start = u64::from_le_bytes(b[..8].try_into().unwrap());
        let end = u64::from_le_bytes(b[8..].try_into().unwrap());
        if start >= end {
            return Err("invalid journal gap".into());
        }
        Ok(Self { start, end })
    }
}

#[derive(Default)]
pub(super) struct Pool {
    pub rows: Index<Gap>,
    pub blocks: u64,
}
impl Pool {
    pub fn collect(
        w: Option<&Workspace>,
        areas: impl Iterator<Item = Result<Area>>,
    ) -> Result<Self> {
        let mut rows = Index::temporary(w, 1)?;
        let mut last = 0;
        let mut blocks = 0;
        for r in areas {
            let r = r?;
            if r.is_empty() || r.start < last {
                return Err("unordered journal pool".into());
            }
            last = r.end;
            blocks += size(&r);
            rows.append(r.into())?;
        }
        rows.seal()?;
        Ok(Self { rows, blocks })
    }
    pub fn iter(&self) -> impl Iterator<Item = Result<Area>> + '_ {
        (0..self.rows.len()).map(|i| self.rows.get(i).map(Gap::area))
    }
    pub fn eligible(&self, grid: Grid, volume: u64) -> impl Iterator<Item = Result<u64>> + '_ {
        let mut gaps = self.iter();
        let mut current = 0..0;
        grid.positions(volume).filter_map(move |x| {
            while current.end <= x {
                match gaps.next()? {
                    Ok(gap) => current = gap,
                    Err(e) => return Some(Err(e)),
                }
            }
            (current.start <= x && current.end >= x + 2).then_some(Ok(x))
        })
    }
}

pub(crate) fn difference(
    mut areas: impl Iterator<Item = Result<Area>>,
    cuts: impl Iterator<Item = Result<Area>>,
) -> impl Iterator<Item = Result<Area>> {
    let mut cuts = cuts.peekable();
    let mut r = 0..0;
    std::iter::from_fn(move || {
        loop {
            if r.is_empty() {
                match areas.next()? {
                    Ok(next) => r = next,
                    Err(e) => return Some(Err(e)),
                }
                if r.is_empty() {
                    continue;
                }
            }
            match cuts.peek() {
                Some(Err(_)) => return cuts.next(),
                Some(Ok(c)) if c.start < r.end => {
                    let before = r.start..c.start;
                    r.start = r.start.max(c.end);
                    if c.end <= r.end {
                        cuts.next();
                    }
                    if !before.is_empty() {
                        return Some(Ok(before));
                    }
                }
                _ => return Some(Ok(std::mem::take(&mut r))),
            }
        }
    })
}

#[derive(Clone, Copy)]
pub(crate) struct Probes {
    pub(super) volume: u64,
    pub(super) choice: Option<Grid>,
}
// Merge comparison grids in physical order. Equal starts in a short
// leading window must only be read and accounted for once.
fn union(a: impl Iterator<Item = u64>, b: impl Iterator<Item = u64>) -> impl Iterator<Item = u64> {
    let mut a = a.peekable();
    let mut b = b.peekable();
    std::iter::from_fn(move || match (a.peek(), b.peek()) {
        (Some(x), Some(y)) if x == y => {
            b.next();
            a.next()
        }
        (Some(x), Some(y)) if x > y => b.next(),
        (Some(_), _) => a.next(),
        _ => b.next(),
    })
}
impl Probes {
    pub fn new(volume: u64, choice: Option<Grid>) -> Self {
        Self { volume, choice }
    }

    pub fn includes(self, grid: Grid) -> bool {
        grid == Grid::V5 || self.choice.is_none_or(|choice| choice == grid)
    }

    pub fn positions(self) -> impl Iterator<Item = u64> {
        let extra = |grid: Grid| grid.positions(if self.includes(grid) { self.volume } else { 0 });
        union(
            Grid::V5.positions(self.volume),
            union(extra(Grid::Quarters), extra(Grid::Thirds)),
        )
    }

    pub fn contains(self, block: u64) -> bool {
        if block >= self.volume {
            return false;
        }
        // Reproduce the grid in just the end-anchored window of this block.
        let step = crate::image::GRID_STEP;
        let end = self.volume - ((self.volume - 1 - block) / step) * step;
        let start = end.saturating_sub(step);
        Self {
            volume: end - start,
            ..self
        }
        .positions()
        .any(|x| block - start == x || block - start == x + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_slots_match_probe_union() {
        for n in (0..128).chain(2 * crate::image::GRID_STEP..2 * crate::image::GRID_STEP + 128) {
            for choice in [
                None,
                Some(Grid::Fifths),
                Some(Grid::Quarters),
                Some(Grid::Thirds),
            ] {
                let probes = Probes::new(n, choice);
                let mut expected: Vec<_> = Grid::Fifths.positions(n).collect();
                for grid in [Grid::Quarters, Grid::Thirds] {
                    if choice.is_none() || choice == Some(grid) {
                        expected.extend(grid.positions(n));
                    }
                }
                expected.sort_unstable();
                expected.dedup();
                assert!(probes.positions().eq(expected.iter().copied()));
                for b in (0..128).chain(expected.iter().flat_map(|&x| x - 1..=x + 2)) {
                    assert_eq!(
                        probes.contains(b),
                        expected.iter().any(|&x| x == b || x + 1 == b)
                    );
                }
            }
        }
    }

    #[test]
    fn shared_claims_and_propagated_errors() {
        let source = [1..10, 11..20, 23..24, 29..32];
        let cuts = [0..2, 3..5, 3..5, 7..12, 12..13, 14..30];
        let actual = difference(
            source.clone().into_iter().map(Ok),
            cuts.clone().into_iter().map(Ok),
        )
        .collect::<Result<Vec<_>>>()
        .unwrap();
        assert_eq!(actual, super::super::subtract(source, cuts));
        for (areas, cuts) in [
            (vec![Ok(0..100)], vec![Ok(1..2), Err("cut".into())]),
            (vec![Ok(1..2), Err("source".into())], vec![Ok(0..100)]),
        ] {
            assert!(
                difference(areas.into_iter(), cuts.into_iter())
                    .collect::<Result<Vec<_>>>()
                    .is_err()
            );
        }
    }
}
