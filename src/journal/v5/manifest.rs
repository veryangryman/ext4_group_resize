// SPDX-License-Identifier: GPL-2.0-only
//! Wire encoding for the journal simulator. Both the public analyzer and
//! the virtual source and target use the same streaming manifest engine.
use super::*;

impl Verify {
    pub(super) fn decode(b: &Block) -> Result<Self> {
        Self::new(b[2474], u64::from_le_bytes(get(b, 2480)))
    }
    pub(super) fn encode(self, b: &mut Block) {
        b[2474] = self.mode;
        b[2480..2488].copy_from_slice(&self.argument.to_le_bytes());
    }
    pub(super) fn profile(self) -> Vec<u8> {
        let mut bytes = PROFILE.to_vec();
        if self.mode != 0 {
            bytes.extend(b":verify-v1:");
            bytes.push(self.mode);
            bytes.extend(self.argument.to_le_bytes());
        }
        bytes
    }
}
