// SPDX-License-Identifier: GPL-2.0-only
//! Bind an isolated, explicitly selected range. The observed ID
//! is supplied separately from the journal and the caller's expectations.
use super::*;
use std::{fs::File, io::Read};

type Id = [u8; 16];

pub(in crate::journal) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fingerprint(scheme: u16, namespace: &[u8], id: &[u8]) -> Result<Hash> {
    require(
        matches!(scheme, 1 | 2)
            && (1..=64).contains(&namespace.len())
            && namespace
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_".contains(b))
            && (1..=1024).contains(&id.len()),
        "invalid identity",
    )?;
    let mut bytes = b"E4GRVID1".to_vec();
    bytes.extend(scheme.to_le_bytes());
    for part in [namespace, id] {
        bytes.extend((part.len() as u16).to_le_bytes());
        bytes.extend(part);
    }
    Ok(sha256(&bytes))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Target {
    offset: usize,
    scheme: u16,
    hash: Hash,
    // None for older records and non-Linux providers. Some(0) is
    // positive evidence that the device ends on a page boundary.
    tail: Option<usize>,
}

impl Target {
    fn matches(&self, observed: &Self) -> bool {
        self.hash == observed.hash
            && self.scheme == observed.scheme
            && self.offset == observed.offset
            && (self.tail.is_none() || self.tail == observed.tail)
    }

    #[cfg(e4gr_qemu)]
    fn virtio(serial: &[u8], offset: usize) -> Result<Self> {
        Ok(Self {
            scheme: 1,
            hash: fingerprint(1, b"qemu.virtio-blk-v1", serial)?,
            tail: None,
            offset,
        })
    }

    pub fn manual(offset: usize) -> Self {
        Self {
            scheme: 3,
            hash: [0; 32],
            tail: None,
            offset,
        }
    }
    fn observed(token: &str, offset: usize) -> Result<Self> {
        if token == "missing" {
            return Ok(Self::manual(offset));
        }
        let (kind, id) = token.split_once(':').ok_or("unknown provider")?;
        let (scheme, ns): (_, &[u8]) = match kind {
            "volume" => (1, b"test.volume-v1"),
            "image" => (2, b"test.image-v1"),
            // Snapshot oracle only. The guest never reads the simulated ID.
            #[cfg(e4gr_qemu)]
            "virtio" => return Self::virtio(id.as_bytes(), offset),
            _ => return Err("unknown provider".into()),
        };
        Ok(Self {
            scheme,
            hash: fingerprint(scheme, ns, id.as_bytes())?,
            tail: None,
            offset,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Binding {
    kind: u16,
    pub seq: usize,
    pub(super) command: Id,
    parent: Hash,
    target: Target,
}

impl Binding {
    pub fn initial(op: Id, target: Target) -> Self {
        Self {
            kind: 0,
            seq: 1,
            command: op,
            parent: [0; 32],
            target,
        }
    }
    pub fn encode(&self, b: &mut Block) {
        put(b, 72, self.target.offset);
        b[240..272].copy_from_slice(&self.target.hash);
        put32(
            b,
            2408,
            self.kind as u32 | ((self.target.scheme as u32) << 16),
        );
        put(b, 2416, self.seq);
        b[2424..2440].copy_from_slice(&self.command);
        b[2440..2472].copy_from_slice(&self.parent);
        if let Some(tail) = self.target.tail {
            put32(b, 2476, (tail + 1) as u32);
        }
    }
    pub fn decode(b: &Block) -> Result<Self> {
        let target = Target {
            offset: number(b, 72),
            hash: get(b, 240),
            scheme: u16::from_le_bytes(get(b, 2410)),
            tail: (word(b, 2476) as usize).checked_sub(1),
        };
        require(
            matches!(target.scheme, 1..=3)
                && (target.scheme == 3) == zero(&target.hash)
                && target
                    .tail
                    .is_none_or(|n| target.scheme == 1 && n < BS && n.is_multiple_of(512))
                && target.offset.is_multiple_of(BS)
                && target
                    .offset
                    .checked_add(number(b, 80))
                    .and_then(|end| end.checked_add(target.tail.unwrap_or(0)))
                    .is_some(),
            "invalid target",
        )?;
        let op: Id = get(b, 40);
        let x = Self {
            kind: u16::from_le_bytes(get(b, 2408)),
            seq: number(b, 2416),
            command: get(b, 2424),
            parent: get(b, 2440),
            target,
        };
        require(
            match x.kind {
                0 => x.seq == 1 && x.command == op && zero(&x.parent),
                1 | 2 => {
                    (2..=number(b, 24)).contains(&x.seq)
                        && !zero(&x.command)
                        && x.command != op
                        && !zero(&x.parent)
                }
                _ => false,
            } && x.seq <= number(b, 24),
            "invalid binding",
        )?;
        Ok(x)
    }
    pub fn transition(&self, prev: &Header) -> bool {
        self.seq == prev.seq + 1
            && (prev.binding.target.tail.is_none() || prev.binding.target.tail == self.target.tail)
            && self.parent == sha256(&prev.encode())
            && self.command != prev.binding.command
            && self.command != prev.op
            && !zero(&self.command)
            && (self.kind == 2
                || (self.kind == 1 && self.target.offset == prev.binding.target.offset))
    }
    fn pending(&self, h: &Header, copies: usize) -> bool {
        self.seq > 1 && self.seq == h.seq && copies < 2
    }
}

// A path is never a provider ID. Access also records explicit confirmations.
pub(super) struct Access {
    observed: Target,
    length: usize,
    isolated: bool,
    proof: String,
    mode: String,
    op: String,
    command: String,
}

impl Access {
    #[cfg(e4gr_device)]
    pub(super) fn device(
        claim: &crate::device::Claim,
        isolated: bool,
        proof: &str,
        op: String,
        command: String,
    ) -> Result<Self> {
        let (offset, id) = claim.binding()?;
        let bytes = usize::try_from(claim.len()).map_err(|_| "device too large")?;
        Ok(Self {
            observed: Target {
                scheme: 1,
                hash: fingerprint(1, b"linux.wwid-ext4-v1", &id)?,
                offset,
                tail: Some(bytes % BS),
            },
            length: bytes / BS * BS,
            isolated,
            proof: proof.into(),
            mode: "stable".into(),
            op,
            command,
        })
    }

    #[cfg(feature = "converter")]
    pub(super) fn local(
        file: &File,
        isolated: bool,
        proof: &str,
        op: String,
        command: String,
    ) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata().map_err(|e| e.to_string())?;
        let id = [m.dev().to_le_bytes(), m.ino().to_le_bytes()].concat();
        Ok(Self {
            observed: Target {
                scheme: 2,
                hash: fingerprint(2, b"linux.file-dev-ino-v1", &id)?,
                tail: None,
                offset: 0,
            },
            length: usize::try_from(m.len()).map_err(|_| "image too large")?,
            isolated,
            proof: proof.into(),
            mode: "stable".into(),
            op,
            command,
        })
    }

    #[cfg(e4gr_qemu)]
    pub fn guest(
        serial: &[u8],
        offset: usize,
        length: usize,
        isolated: bool,
        proof: &str,
        op: &str,
        command: &str,
    ) -> Result<Self> {
        let observed = Target::virtio(serial, offset)?;
        println!(
            "guest identity scheme=1 observed={} offset={offset} length={length}",
            hex(&observed.hash)
        );
        Ok(Self {
            observed,
            length,
            isolated,
            proof: proof.into(),
            mode: "stable".into(),
            op: op.into(),
            command: command.into(),
        })
    }

    #[cfg(test)]
    pub fn read() -> Result<Self> {
        let input = std::env::var("E4GR_TEST_ACCESS").map_err(|_| "missing access request")?;
        let fields: Vec<_> = input.split_whitespace().collect();
        let [id, offset, length, isolation, proof, mode, op, command] = fields.as_slice() else {
            return Err("invalid request".into());
        };
        Ok(Self {
            observed: Target::observed(id, offset.parse().map_err(|_| "invalid offset")?)?,
            length: length.parse().map_err(|_| "invalid length")?,
            isolated: *isolation == "isolated",
            proof: proof.to_string(),
            mode: mode.to_string(),
            op: op.to_string(),
            command: command.to_string(),
        })
    }

    fn observed_length(&self) -> usize {
        self.length + self.observed.tail.unwrap_or(0)
    }

    fn selected(&self, blocks: usize, proof: &str) -> Result<Target> {
        require(
            self.isolated && self.proof == proof,
            "selection not confirmed",
        )?;
        require(
            self.length == blocks * BS
                && self.observed.offset.is_multiple_of(BS)
                && self
                    .observed
                    .offset
                    .checked_add(self.observed_length())
                    .is_some(),
            "target range mismatch",
        )?;
        match self.mode.as_str() {
            "manual" => Ok(Target::manual(self.observed.offset)),
            "stable" if self.observed.scheme != 3 => Ok(self.observed.clone()),
            _ => Err("identity unavailable".into()),
        }
    }

    pub fn initial(&self, blocks: usize) -> Result<Target> {
        self.selected(blocks, "selected")
    }

    fn ids(&self, h: &Header) -> Result<()> {
        #[cfg(not(test))]
        require(
            h.staged()?.max_levels.is_some(),
            "unsupported legacy journal",
        )?;
        require(self.op == hex(&h.op), "wrong operation ID")?;
        require(self.command == hex(&h.binding.command), "stale command ID")
    }

    pub fn ordinary(&self, disk: &[Block]) -> Result<()> {
        let h = scan(disk)?;
        self.authorize(&h, copies(disk, &h))
    }

    pub(super) fn authorize(&self, h: &Header, n: usize) -> Result<()> {
        self.ids(h)?;
        require(!h.binding.pending(h, n), "binding incomplete")?;
        self.match_target(h)
    }

    #[cfg(feature = "converter")]
    pub(super) fn check_reference(&self, h: &Header) -> Result<()> {
        self.ids(h)?;
        self.match_target(h)
    }

    fn match_target(&self, h: &Header) -> Result<()> {
        require(
            h.binding.target.matches(&self.initial(h.volume_blocks)?),
            "target mismatch",
        )
    }

    #[cfg(e4gr_device)]
    pub(super) fn check_device(&self, h: &Header, claim: &crate::device::Claim) -> Result<()> {
        require(h.uuid == claim.expected_uuid(), "journal UUID mismatch")?;
        let saved = &h.binding.target;
        require(
            self.observed.scheme == 1 && saved.scheme == 1 && self.length == h.volume_blocks * BS,
            "target mismatch",
        )?;
        require(
            saved.tail.is_none() || saved.tail == self.observed.tail,
            "device tail mismatch",
        )?;
        match self.proof.as_str() {
            "inspect" => Ok(()),
            "same" | "copy" => {
                // For legacy bindings, recompute the old digest with the
                // entire candidate size, including its inaccessible tail.
                if let Some(id) = claim.previous_identity()? {
                    require(
                        fingerprint(1, b"linux.wwid-ext4-v1", &id)? == saved.hash,
                        "previous device identity or length mismatch",
                    )
                } else {
                    require(
                        saved.tail.is_some(),
                        "legacy device binding requires --previous-wwid and previous PARTUUID for a partition",
                    )
                }
            }
            _ => require(saved.matches(&self.observed), "target mismatch"),
        }
    }

    pub fn status(&self, disk: &[Block]) -> Result<()> {
        let h = history(disk)?.pop().unwrap();
        self.report(
            &h,
            copies(disk, &h),
            sha256(&disk[h.control]) == h.control_hash,
        )
    }

    pub(super) fn report(&self, h: &Header, n: usize, control_ok: bool) -> Result<()> {
        let b = &h.binding;
        if let Some(tail) = self.observed.tail {
            reportln!(
                "device_binding={} saved_tail_bytes={} observed_tail_bytes={tail} freshness=unproven",
                if b.target.matches(&self.observed) {
                    "matched"
                } else {
                    "different"
                },
                b.target
                    .tail
                    .map_or_else(|| "unknown".into(), |v| v.to_string()),
            )?;
        }
        reportln!(
            "policy pause_prepared={} pause_verified={} actions={} ext4_blocks={}",
            h.pause_prepared(),
            h.pause_verified(),
            h.commands().join(","),
            h.blocks
        )?;
        for row in h.replacement_rows() {
            reportln!("{row}")?;
        }
        if let Some(r) = &h.recipe {
            for range in &r.excluded {
                reportln!("reserve_range={}..{}", range.start, range.end)?;
            }
        }
        let parameters = match &h.recipe {
            Some(r) if r.max_levels.is_some() => format!(
                "parameters={} ipg={} strategy={} policy={} counts={} batches={} memory_mib={} sort_limit={} run_limit={} exclusions={} merge_limit={} merge_points={} saved_limit={} merge_count_bits={}",
                r.version(),
                h.ipg[1],
                r.strategy(),
                r.policy(),
                if r.pending() { "pending" } else { "sealed" },
                if r.pending() {
                    "unknown".into()
                } else {
                    h.batches().to_string()
                },
                r.memory_mib,
                r.pages,
                r.run_limit,
                r.excluded.len(),
                r.max_levels.unwrap(),
                if r.pending() {
                    "unknown".into()
                } else {
                    r.levels.to_string()
                },
                r.saved_pages,
                if r.wide_merges { 64 } else { 32 }
            ),
            Some(r) => format!(
                "parameters={} ipg={} strategy={} policy={} batches={} scratch_blocks={} memory_mib={} sort_pages={} run_limit={} exclusions={} merge_points={} saved_pages={}",
                r.version(),
                h.ipg[1],
                r.strategy(),
                r.policy(),
                h.batches(),
                r.scratch(),
                r.memory_mib,
                r.pages,
                r.run_limit,
                r.excluded.len(),
                r.levels,
                r.saved_pages
            ),
            None => "parameters=absent".into(),
        };
        reportln!(
            "status op={} command={} seq={} hash={} phase={} progress={} cleanup={} copies={} kind={} binding_seq={} pending={} scheme={} target={} offset={} length={} observed_scheme={} observed={} observed_offset={} observed_length={} control_ok={} isolated={} deep_check=not_run spare_used={} spare_capacity={} {} {parameters} {}",
            hex(&h.op),
            hex(&b.command),
            h.seq,
            hex(&sha256(&h.encode())),
            h.phase,
            h.progress,
            h.cleanup,
            n,
            b.kind,
            b.seq,
            b.pending(h, n),
            b.target.scheme,
            hex(&b.target.hash),
            b.target.offset,
            h.volume_blocks * BS,
            self.observed.scheme,
            hex(&self.observed.hash),
            self.observed.offset,
            self.observed_length(),
            control_ok,
            self.isolated,
            h.original.len(),
            h.capacity,
            h.verify.describe(),
            h.publication()
        )?;
        Ok(())
    }

    // None means that a previously published singleton already owns
    // this request. Its command ID and bytes must be reused verbatim.
    pub(super) fn transition(
        &self,
        h: &Header,
        copies: usize,
        copy: bool,
        args: &[&str],
    ) -> Result<Option<Header>> {
        let [seq, hash, expected, offset, length] = args else {
            return Err("invalid binding request".into());
        };
        self.ids(h)?;
        require(
            *seq == h.seq.to_string() && *hash == hex(&sha256(&h.encode())),
            "stale header",
        )?;
        let target = self.selected(h.volume_blocks, if copy { "copy" } else { "same" })?;
        // The file provider has no way to prove the original device's
        // exact length, especially for a legacy header with no tail field.
        #[cfg(all(feature = "converter", not(test)))]
        require(
            target.scheme != 2 || h.binding.target.scheme == 2,
            "image transfer requires an image binding",
        )?;
        require(
            *expected == hex(&target.hash)
                && *offset == target.offset.to_string()
                && *length == self.observed_length().to_string(),
            "unexpected target",
        )?;
        let kind = if copy { 2 } else { 1 };
        let pending = h.binding.pending(h, copies);
        if pending {
            require(
                kind == h.binding.kind && target == h.binding.target,
                "different pending binding",
            )?;
            return Ok(None);
        }
        require(
            copy || target.offset == h.binding.target.offset,
            "rebind changes offset",
        )?;
        require(
            target.hash != h.binding.target.hash || target.scheme == 3,
            "unchanged identity",
        )?;
        let mut command = [0; 16];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut command))
            .map_err(|e| e.to_string())?;
        let next = Header {
            seq: h.seq + 1,
            binding: Binding {
                kind,
                seq: h.seq + 1,
                command,
                parent: sha256(&h.encode()),
                target,
            },
            ..h.clone()
        };
        require(next.follows(h), "invalid binding transition")?;
        Header::decode(&next.encode(), next.volume_blocks, next.slots, next.seq % 2)?;
        Ok(Some(next))
    }

    pub fn change(&self, disk: &mut [Block], io: &mut Io, copy: bool, args: &[&str]) -> Result<()> {
        let [limit, fields @ ..] = args else {
            return Err("invalid binding request".into());
        };
        let mut left = limit.parse::<usize>().map_err(|_| "invalid cut")?;
        let h = scan(disk)?;
        let next = self.transition(&h, copies(disk, &h), copy, fields)?;
        deep(disk, &h, io)?;
        if !h.publish_until(disk, &mut left, io)? {
            return Ok(());
        }
        let result = if let Some(next) = next {
            if !next.publish_until(disk, &mut left, io)? {
                return Ok(());
            }
            next
        } else {
            h
        };
        require(
            scan(disk)? == result && copies(disk, &result) == 2,
            "unconfirmed binding",
        )?;
        Self::stopped(&result);
        Ok(())
    }

    pub(super) fn stopped(result: &Header) {
        let actions = result.commands().join(",");
        println!(
            "bound op={} command={} seq={} kind={} phase={} progress={} cleanup={} stopped=true freshness=unproven next={actions}",
            hex(&result.op),
            hex(&result.binding.command),
            result.seq,
            result.binding.kind,
            result.phase,
            result.progress,
            result.cleanup
        );
    }
}

fn copies(disk: &[Block], h: &Header) -> usize {
    let b = h.encode();
    h.positions().into_iter().filter(|&x| disk[x] == b).count()
}

fn deep(disk: &[Block], h: &Header, io: &mut Io) -> Result<()> {
    io.opened(h)?;
    let map = if h.cleanup == 2 {
        Map::fixed(h)?
    } else {
        Map::read(disk, h, io)?
    };
    if h.phase == PLANNING {
        planning::layout(h, &map)?;
        planning::check_source(disk, h, &map)?;
        if h.progress > 0 {
            require(
                planning::restore(disk, h, &map)?.is_some(),
                "damaged checkpoint",
            )?;
        }
    } else if h.terminal() {
        plan::check_actual(disk, h, &map, usize::from(h.phase == COMMITTED))?;
    } else {
        reader::Reader::open(disk, h, &map, io)?;
        if matches!(h.phase, PREPARED | VERIFIED) {
            plan::check_actual(disk, h, &map, usize::from(h.phase == VERIFIED))?;
        }
    }
    require(!io.needs_repair(), "binding requires separate repair")?;
    if !matches!(h.phase, APPLYING | ROLLBACK) {
        completion::fsck(disk, "binding.img")?;
    }
    println!("binding checked bad_copies={}", io.warnings);
    Ok(())
}

#[test]
fn identity_boundaries_and_binary_encoding() {
    for ns in [b"".as_slice(), b"Upper", b"bad/name", &[b'x'; 65]] {
        assert!(fingerprint(1, ns, b"id").is_err());
    }
    assert!(fingerprint(2, b"vol", &[]).is_err());
    assert!(fingerprint(1, b"vol", &[0; 1025]).is_err());
    assert!(fingerprint(3, b"vol", b"id").is_err());
    assert!(fingerprint(1, &[b'x'; 64], &[0; 1024]).is_ok());
    let f = |scheme, ns: &[u8], id: &[u8]| fingerprint(scheme, ns, id).unwrap();
    let reference = f(1, b"ab", b"c\0");
    assert_ne!(reference, f(1, b"a", b"bc\0"));
    assert_ne!(reference, f(1, b"ab", b"c"));
    assert_ne!(reference, f(2, b"ab", b"c\0"));
}

#[test]
fn linux_binding_tail_encoding_and_length_invariant() {
    let mut prev = test_header();
    prev.binding.target = Target::observed("volume:old", 0).unwrap();
    let old = prev.encode();
    assert_eq!(word(&old, 2476), 0);
    let mut next = Header {
        seq: 2,
        binding: Binding {
            kind: 1,
            seq: 2,
            command: [3; 16],
            parent: sha256(&old),
            target: Target::observed("volume:new", 0).unwrap(),
        },
        ..prev.clone()
    };
    for bytes in (0..BS).step_by(512) {
        next.binding.target.tail = Some(bytes);
        let b = next.encode();
        assert_eq!(word(&b, 2476) as usize, bytes + 1);
        assert_eq!(
            Header::decode(&b, next.blocks, next.slots, 0).unwrap(),
            next
        );
        assert!(next.follows(&prev));
        let mut tagged = prev.clone();
        tagged.binding.target.tail = Some(bytes);
        let mut changed = next.clone();
        changed.binding.parent = sha256(&tagged.encode());
        assert!(changed.follows(&tagged));
        for other in [None, Some((bytes + 512) % BS)] {
            changed.binding.target.tail = other;
            assert!(!changed.follows(&tagged));
        }
    }
    for invalid in [1, 511, BS, usize::from(u16::MAX)] {
        next.binding.target.tail = Some(invalid);
        assert!(Binding::decode(&next.encode()).is_err());
    }
    next.binding.target = Target::observed("image:file", 0).unwrap();
    next.binding.target.tail = Some(0);
    assert!(Binding::decode(&next.encode()).is_err());
}

#[test]
fn binding_preserves_every_other_field() {
    let prev = test_header();
    let h = Header {
        seq: 2,
        binding: Binding {
            kind: 1,
            seq: 2,
            command: [9; 16],
            parent: sha256(&prev.encode()),
            target: Target::observed("volume:abc", 0).unwrap(),
        },
        ..prev.clone()
    };
    assert!(h.follows(&prev));
    let decode = |x: &Header| Header::decode(&x.encode(), x.blocks, x.slots, x.seq % 2);
    assert_eq!(decode(&h).unwrap(), h);
    for field in [
        16, 20, 32, 40, 56, 72, 80, 112, 176, 208, 280, 312, 356, 2412, 2416, 2440, 2472, 2488,
    ] {
        let mut b = h.encode();
        b[field] ^= 1;
        if let Ok(bad) = Header::decode(&b, h.blocks, h.slots, 0) {
            assert!(!bad.follows(&prev), "field={field}");
        }
    }
    for field in [2408, 2410, 2416, 2424, 2440] {
        let mut b = h.encode();
        let size = match field {
            2424 => 16,
            2440 => 32,
            _ => 2,
        };
        b[field..field + size].fill(0);
        assert!(
            Header::decode(&b, h.blocks, h.slots, 0).is_err(),
            "field={field}"
        );
    }
}
