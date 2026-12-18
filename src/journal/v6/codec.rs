// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::ffi::Sha256;

pub(super) fn digest(page: &Page) -> Result<Hash> {
    let mut h = Sha256::new()?;
    h.update(b"E4GR/v6/control\0")?;
    h.update(&page[..END])?;
    h.finish()
}

fn put(page: &mut Page, start: usize, words: &[u64]) {
    for (out, word) in page[start..].chunks_exact_mut(8).zip(words) {
        out.copy_from_slice(&word.to_le_bytes());
    }
}

impl Header {
    pub(super) fn encode(&self) -> Result<Page> {
        self.validate()?;
        let mut p = [0; BLOCK as usize];
        p[..8].copy_from_slice(MAGIC);
        p[8..12].copy_from_slice(&6u32.to_le_bytes()); // u16 major and minor
        p[12..16].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        put(&mut p, 16, &[self.seq]);
        p[24..28].copy_from_slice(&(self.phase as u32).to_le_bytes());
        p[28..32].copy_from_slice(&self.outcome.to_le_bytes());
        p[32..48].copy_from_slice(&self.operation);
        p[48..64].copy_from_slice(&self.command);
        p[64..80].copy_from_slice(&self.uuid);
        put(&mut p, 80, &[self.offset, self.bytes, self.blocks]);
        put(&mut p, 104, &self.slots);
        put(&mut p, 120, &self.ipg);
        put(&mut p, 136, &[self.batch]);
        for (i, pair) in self.fixed.iter().enumerate() {
            put(&mut p, 144 + 16 * i, pair);
        }
        for (dst, hash) in p[224..480].chunks_exact_mut(32).zip([
            self.binding,
            self.map,
            self.params,
            self.source,
            self.target,
            self.plan,
            self.previous,
            self.checkpoint,
        ]) {
            dst.copy_from_slice(&hash);
        }
        for (i, s) in self.streams.iter().enumerate() {
            put(&mut p, 480 + 24 * i, &[s.cap, s.high, s.sealed]);
        }
        put(
            &mut p,
            600,
            &[
                self.writes,
                self.undo,
                self.moves,
                self.packets,
                self.applied,
                self.restored,
                self.frontier,
                self.phase.stage(),
                self.erased,
                self.epoch,
                self.replacements.len() as u64,
                self.built,
                self.started,
                self.published,
            ],
        );
        put(&mut p, 712, &self.creator);
        put(&mut p, 736, &self.writer);
        p[760..792].copy_from_slice(&self.creator_hash);
        p[792..824].copy_from_slice(&self.writer_hash);
        put(&mut p, 824, &self.replacements);
        put(&mut p, 2872, &[self.binding_seq, self.binding_kind]);
        p[2888..2920].copy_from_slice(&self.parent);
        put(
            &mut p,
            2920,
            &[self.verify.mode as u64, self.verify.argument],
        );
        p[2936..2952].copy_from_slice(&self.seed);
        let hash = digest(&p)?;
        p[END..].copy_from_slice(&hash);
        Ok(p)
    }

    pub(super) fn decode(p: &Page) -> Result<Self> {
        use Phase::*;
        let d = |i: usize| u32::from_le_bytes(p[i..i + 4].try_into().unwrap());
        let q = |i: usize| u64::from_le_bytes(p[i..i + 8].try_into().unwrap());
        let hash = |i: usize| -> Hash { p[i..i + 32].try_into().unwrap() };
        require(
            p[..8] == *MAGIC && d(8) == 6 && d(12) == BLOCK as u32,
            "unknown header format",
        )?;
        require(hash(END) == digest(p)?, "control checksum")?;
        let phase = match d(24) {
            1 => Init,
            2 => Planning,
            3 => Prepared,
            4 => Applying,
            5 => Verified,
            6 => Rollback,
            7 => Committed,
            8 => RolledBack,
            9 => Cancelled,
            10 => EraseBody,
            11 => EraseFixed,
            12 => Release,
            _ => return Err("unknown phase".into()),
        };
        require(q(656) == phase.stage(), "erase stage")?;
        let n = q(680);
        require(n <= 256, "too many replacements")?;
        let end = 824 + 8 * n as usize;
        require(
            p[end..2872].iter().chain(&p[2952..END]).all(|&b| b == 0),
            "nonzero padding",
        )?;
        let h = Self {
            seq: q(16),
            phase,
            outcome: d(28),
            operation: p[32..48].try_into().unwrap(),
            command: p[48..64].try_into().unwrap(),
            uuid: p[64..80].try_into().unwrap(),
            offset: q(80),
            bytes: q(88),
            blocks: q(96),
            slots: [q(104), q(112)],
            ipg: [q(120), q(128)],
            batch: q(136),
            fixed: std::array::from_fn(|i| [q(144 + 16 * i), q(152 + 16 * i)]),
            binding: hash(224),
            map: hash(256),
            params: hash(288),
            source: hash(320),
            target: hash(352),
            plan: hash(384),
            previous: hash(416),
            checkpoint: hash(448),
            streams: std::array::from_fn(|i| Stream {
                cap: q(480 + 24 * i),
                high: q(488 + 24 * i),
                sealed: q(496 + 24 * i),
            }),
            writes: q(600),
            undo: q(608),
            moves: q(616),
            packets: q(624),
            applied: q(632),
            restored: q(640),
            frontier: q(648),
            erased: q(664),
            epoch: q(672),
            built: q(688),
            started: q(696),
            published: q(704),
            creator: [q(712), q(720), q(728)],
            writer: [q(736), q(744), q(752)],
            creator_hash: hash(760),
            writer_hash: hash(792),
            replacements: (824..end).step_by(8).map(q).collect(),
            binding_seq: q(2872),
            binding_kind: q(2880),
            parent: hash(2888),
            verify: crate::inventory::manifest::Verify::new(
                q(2920).try_into().map_err(|_| "verify mode")?,
                q(2928),
            )?,
            seed: p[2936..2952].try_into().unwrap(),
        };
        h.validate()?;
        Ok(h)
    }
}
