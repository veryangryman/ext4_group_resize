// SPDX-License-Identifier: GPL-2.0-only
//! Only for unpublished plan pages in S, D0 or D1. The previous checkpoint
//! is independent of every destination. Never buffer the checkpoint itself.
use super::*;

const PAGES: usize = 256;

pub(in crate::journal::v5) struct PlanBatch {
    pending: Vec<(u64, Block)>,
    remaining: usize,
}

impl PlanBatch {
    pub fn new(length: usize) -> Result<Self> {
        let mut pending = Vec::new();
        pending
            .try_reserve_exact(length.min(PAGES))
            .map_err(|_| "plan batch allocation")?;
        Ok(Self {
            pending,
            remaining: length,
        })
    }

    pub fn push(&mut self, io: &mut impl BlockIo, addr: usize, data: &Block) -> Result<()> {
        require(self.remaining != 0, "excess plan page")?;
        self.pending.push((addr as u64, *data));
        self.remaining -= 1;
        if self.pending.len() == PAGES || self.remaining == 0 {
            // Logical pages can cross fragmented runs. Never write the gaps.
            for (addr, page) in &self.pending {
                io.write_block(*addr, page)?;
            }
            io.sync()?;
            let mut actual = [0; BS];
            for (addr, page) in &self.pending {
                io.read_block(*addr, &mut actual)?;
                require(&actual == page, "block readback mismatch")?;
            }
            meter::advance(self.pending.len())?;
            self.pending.clear();
        }
        Ok(())
    }

    pub fn finish(self) -> Result<()> {
        require(
            self.remaining == 0 && self.pending.is_empty(),
            "short plan stream",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[derive(Default)]
    struct Probe {
        writes: Vec<u64>,
        barriers: Vec<usize>,
        reads: Cell<usize>,
        corrupt: Option<usize>,
    }

    impl BlockIo for Probe {
        fn blocks(&self) -> u64 {
            1 << 40
        }

        fn write_block(&mut self, addr: u64, data: &Block) -> Result<()> {
            assert_eq!(self.reads.get(), self.barriers.last().copied().unwrap_or(0));
            assert_eq!(addr, address(self.writes.len()) as u64);
            assert_eq!(data, &[self.writes.len() as u8; BS]);
            self.writes.push(addr);
            Ok(())
        }

        fn sync(&mut self) -> Result<()> {
            self.barriers.push(self.writes.len());
            Ok(())
        }

        fn read_block(&self, addr: u64, data: &mut Block) -> Result<()> {
            let i = self.reads.get();
            assert!(i < *self.barriers.last().unwrap());
            assert_eq!(addr, self.writes[i]);
            data.fill(i as u8);
            if self.corrupt == Some(i) {
                data[BS - 1] ^= 1;
            }
            self.reads.set(i + 1);
            Ok(())
        }
    }

    fn address(i: usize) -> usize {
        (1 << 34) - 7 * i
    }

    fn stream(io: &mut Probe, length: usize) -> Result<()> {
        let mut batch = PlanBatch::new(length)?;
        for i in 0..length {
            batch.push(io, address(i), &[i as u8; BS])?;
        }
        batch.finish()
    }

    #[test]
    fn fragmented_streams_flush_and_verify_before_reuse() {
        for n in [1, 255, 256, 257, 512, 513] {
            let mut io = Probe::default();
            stream(&mut io, n).unwrap();
            let ends: Vec<_> = (256..n).step_by(256).chain([n]).collect();
            assert_eq!(io.barriers, ends);
            assert_eq!(io.reads.get(), n);
        }
    }

    #[test]
    fn mismatch_stops_before_next_batch_or_publication() {
        for i in [0, 255, 256, 512] {
            let mut io = Probe {
                corrupt: Some(i),
                ..Default::default()
            };
            assert_eq!(stream(&mut io, 513).unwrap_err(), "block readback mismatch");
            assert_eq!(io.reads.get(), i + 1);
            assert_eq!(io.writes.len(), (256 * (1 + i / 256)).min(513));
        }
        assert!(PlanBatch::new(1).unwrap().finish().is_err());
    }
}
