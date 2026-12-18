// SPDX-License-Identifier: GPL-2.0-only
//! Drive a complete operation on one locked descriptor, including restarts.
use super::*;
use block_io::{BlockIo, FileBlocks};
use std::{fs::File, io::Read, ops::Range};

// Only new operations use this default. Restarts use the width sealed in J.
const REPLAY_BATCH: usize = 64;

// Callers already checked the entire grid on this descriptor.
pub(super) fn select(
    file: &File,
    blocks: usize,
    ipg: u32,
    recipe: &Recipe,
    run_limit: usize,
) -> Result<crate::journal::bootstrap::Reservation> {
    use crate::journal::bootstrap;
    let len = (blocks * BS) as u64;
    let header = crate::image::Header::read(file, len)?;
    bootstrap::select(
        file,
        len,
        &header,
        bootstrap::Request::Auto {
            ipg,
            run_limit,
            full: recipe.policy() == "full",
        },
        recipe.memory_mib << 20,
        recipe
            .excluded
            .iter()
            .map(|r| r.start as u64..r.end as u64)
            .collect(),
    )
}

pub(super) struct Locations {
    pub(super) control: usize,
    pub(super) maps: [usize; 2],
    pub(super) spare: usize,
    pub(super) capacity: u32,
    pub(super) rows: Vec<[usize; 4]>,
}

impl Locations {
    #[cfg(test)]
    pub(super) fn read(blocks: usize, input: &mut impl FnMut() -> usize) -> Result<Self> {
        let control = input();
        let maps = [input(), input()];
        let spare = input();
        let capacity = input().try_into().map_err(|_| "invalid spare capacity")?;
        let n = input();
        require(
            control < blocks && (2..=blocks).contains(&n),
            "invalid map length",
        )?;
        Ok(Self {
            control,
            maps,
            spare,
            capacity,
            rows: (0..n).map(|_| std::array::from_fn(|_| input())).collect(),
        })
    }

    // Only geometry, policy, sort limits and user exclusions are inputs.
    pub(super) fn bootstrap(
        file: &File,
        blocks: usize,
        ipg: [u32; 2],
        mut recipe: Recipe,
    ) -> Result<(Self, Recipe, [usize; 2])> {
        let selected = select(file, blocks, ipg[1], &recipe, recipe.run_limit)?;
        let slots = selected.slots.map(|p| p as usize);
        let (t, q, z, wide) = selected.sort_limits();
        recipe.wide_merges = wide;
        recipe.pages = t;
        let recipe = recipe.bounded_for(q, q, z, blocks)?;
        let layout = selected.layout;
        let loc = Self {
            control: selected.control as usize,
            maps: [
                layout.fixed[0].start as usize,
                layout.fixed[1].start as usize,
            ],
            spare: layout.fixed[2].start as usize,
            capacity: (layout.fixed[2].end - layout.fixed[2].start) as u32,
            rows: layout
                .rows
                .iter()
                .map(|r| {
                    [
                        r.stream,
                        r.offset as usize,
                        r.area.start as usize,
                        (r.area.end - r.area.start) as usize,
                    ]
                })
                .collect(),
        };
        println!(
            "bootstrap_initial copy={} scratch={} sort_limit={t} merge_limit={q} saved_limit={z} map_memory_mib={} merge_count_bits={}",
            layout.lengths[0],
            layout.lengths[2],
            recipe.memory_mib,
            if wide { 64 } else { 32 }
        );
        Ok((loc, recipe, slots))
    }

    pub(super) fn page(&self, i: usize) -> Block {
        let mut raw = [0; BS];
        for (r, row) in raw.chunks_exact_mut(32).zip(&self.rows[i * 128..]) {
            for (j, &v) in row.iter().enumerate() {
                put(r, j * 8, v);
            }
        }
        raw
    }

    pub(super) fn header(
        &self,
        io: &(impl BlockIo + ?Sized),
        identity: binding::Target,
        ipg: [u32; 2],
        slots: [usize; 2],
        verify: Verify,
    ) -> Result<Header> {
        let blocks = io.blocks() as usize;
        let control = self.control;
        require(
            (2..=blocks).contains(&self.rows.len()),
            "invalid map length",
        )?;
        let mut first = [0; BS];
        let mut anchor = [0; BS];
        io.read_block(0, &mut first)?;
        io.read_block(control as u64, &mut anchor)?;
        let mut op = [0; 16];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut op))
            .map_err(|e| e.to_string())?;
        let mut h = Header {
            seq: 1,
            provenance: None,
            phase: PLANNING,
            cleanup: 0,
            progress: 0,
            op,
            binding: Binding::initial(op, identity),
            verify,
            uuid: get(&first, 1128),
            volume_blocks: blocks,
            blocks,
            slots,
            maps: self.maps,
            spare: self.spare,
            capacity: self.capacity,
            original: Vec::new(),
            rows: self.rows.len(),
            root_start: 0,
            root_len: 0,
            ipg,
            control,
            control_hash: crate::ffi::try_sha256(&anchor)?,
            params: sha256(&verify.profile()),
            recipe: None,
            root: [0; 32],
            map_hash: [0; 32],
            manifests: [[0; 32]; 2],
        };
        let mut digest = crate::ffi::Sha256::new()?;
        for i in 0..h.map_len() {
            digest.update(&self.page(i))?;
        }
        h.map_hash = digest.finish()?;
        Ok(h)
    }
}

// The two odd slots are the only visibility point. Reject an unmarked
// but checksummed even slot that would make discovery ambiguous later.
fn empty_slots(io: &impl BlockIo, h: &Header) -> Result<()> {
    let mut page = [0; BS];
    for a in h.slots {
        io.read_block(a as u64, &mut page)?;
        require(
            crate::ffi::try_sha256(&page[..4064])? != page[4064..],
            "conflicting initial slot",
        )?;
    }
    Ok(())
}

// Both front ends use the same canonical request. Resolve an omitted IPG
// only after opening the selected source under the exclusive lock.
#[cfg(feature = "converter")]
pub(super) fn inode_request(ipg: Option<&str>, policy: Option<&str>) -> Result<String> {
    let policy = policy.unwrap_or("hybrid");
    require(
        matches!(policy, "hybrid" | "full"),
        "invalid --inode-policy",
    )?;
    match ipg {
        Some(n) => {
            let ipg = n.parse::<u32>().map_err(|_| "invalid --ipg")?;
            crate::geometry::check_ipg(ipg)?;
            Ok(format!("{ipg} {policy}"))
        }
        None if policy == "full" => Ok("full".into()),
        None => Err("missing --ipg".into()),
    }
}

#[cfg(all(test, feature = "converter"))]
#[test]
fn inode_requests_resolve_against_the_locked_source() -> Result<()> {
    assert_eq!(inode_request(Some("64"), None)?, "64 hybrid");
    assert_eq!(inode_request(Some("64"), Some("hybrid"))?, "64 hybrid");
    assert!(inode_request(None, None).is_err());
    assert!(inode_request(None, Some("hybrid")).is_err());
    assert!(inode_request(Some("64"), Some("unknown")).is_err());
    assert!(inode_request(Some("63"), Some("full")).is_err());
    let keep = inode_request(None, Some("full"))?;
    let numeric = inode_request(Some("512"), Some("full"))?;
    for source in [64, 512] {
        let resolve = |value| start_recipe(source, value, 7936, Vec::new(), 1);
        let (ipg, recipe) = resolve(&keep)?;
        assert_eq!(ipg, [source, source]);
        assert!(recipe.full);
        assert_eq!(recipe.strategy(), "identity");
        let (ipg, recipe) = resolve(&numeric)?;
        assert_eq!(ipg, [source, 512]);
        assert!(recipe.full);
        let strategy = if source == 512 { "identity" } else { "anchor" };
        assert_eq!(recipe.strategy(), strategy);
    }
    Ok(())
}

// A standalone full pass takes the density from
// the locked source. Only the resolved policy and geometry go on disk.
pub(super) fn start_recipe(
    source: u32,
    value: &str,
    blocks: usize,
    excluded: Vec<Range<usize>>,
    map_memory_mib: usize,
) -> Result<([u32; 2], Recipe)> {
    let fields: Vec<_> = value.split_ascii_whitespace().collect();
    let density = |s: &str| s.parse::<u32>().map_err(|_| "invalid density");
    let (target, full) = match fields.as_slice() {
        ["full"] => (source, true),
        [ipg] | [ipg, "hybrid"] => (density(ipg)?, false),
        [ipg, "full"] => (density(ipg)?, true),
        _ => return Err("expected start <ipg> [hybrid|full] or start full".into()),
    };
    require(
        full || source != target,
        "bootstrap at current density requires full",
    )?;
    let ipg = [source, target];
    // Identity preserves table locations. Anchor is the existing default
    // when changing density. Bootstrap replaces the provisional page count.
    let strategy = usize::from(source != target);
    let recipe = Recipe::pending_inputs(ipg, [strategy, usize::from(full), REPLAY_BATCH])?
        .configure_for([map_memory_mib, 1, u32::MAX as usize], blocks, excluded)?;
    if recipe.excluded.len() > parameters::LIVE_MAX_RANGES {
        return Err(format!(
            "too many exclusions (maximum {} after merging adjacent ranges)",
            parameters::LIVE_MAX_RANGES
        ));
    }
    Ok((ipg, recipe))
}

pub(super) struct StartOptions {
    pub verify: Verify,
    pub excluded: Vec<Range<usize>>,
    pub map_memory_mib: usize,
}

fn start(
    mut file: FileBlocks,
    access: &binding::Access,
    command: &str,
    value: &str,
    options: StartOptions,
    pause: Option<usize>,
) -> Result<()> {
    let (loc, h) = file.stable(|| {
        require(file.discover()?.is_none(), "existing journal")?;

        let blocks = file.blocks() as usize;
        let target = access.initial(blocks)?;
        let first = file.start_block()?;
        let request = value.strip_suffix(" --pause-before-commit");
        let geo = crate::image::Header::snapshot(&first, (blocks * BS) as u64)?;
        let (ipg, mut recipe) = start_recipe(
            word(&first, 1064),
            request.unwrap_or(value),
            geo.blocks as usize,
            options.excluded,
            options.map_memory_mib,
        )?;
        recipe.pause_prepared = command == "prepare";
        recipe.pause_verified = request.is_some();
        recipe.generic_geometry = geo.blocks == 7936 && geo.bpg != 1024;
        crate::Memory::automatic()?.check_map_budget(recipe.memory_mib)?;
        #[cfg(not(test))]
        completion::check(&file.descriptor_path())?;
        meter::phase("reserve")?;
        let (loc, recipe, slots) = Locations::bootstrap(file.source(), blocks, ipg, recipe)?;
        let mut h = loc.header(&file, target, ipg, slots, options.verify)?;
        h.blocks = geo.blocks as usize;
        h.recipe = Some(recipe);
        Map::check_header(&h)?;
        discovery::check_slots(blocks, slots)?;
        discovery::check_grid(&h)?;
        empty_slots(&file, &h)?;
        meter::phase("source_manifest")?;
        let root = map::direct::initial_root(&h, &file, |i| loc.page(i))?;
        h.params = h.parameters(root);
        // The deterministic snapshot and guest fixtures retain legacy v5.
        #[cfg(not(test))]
        {
            h.provenance = Some(provenance::Provenance::new(h.staged()?)?);
        }
        require(
            Header::decode(&h.encode(), blocks, slots, 1)? == h,
            "invalid initial header",
        )?;
        file.persist()?;
        Ok((loc, h))
    })?;
    reportln!(
        "operation op={} volume_blocks={} ext4_blocks={} pause_prepared={} pause_verified={}",
        binding::hex(&h.op),
        h.volume_blocks,
        h.blocks,
        h.pause_prepared(),
        h.pause_verified()
    )?;
    #[cfg(feature = "converter")]
    file.with_mirror(|m, _| m.create(&h, |i| loc.page(i)))?;
    #[cfg(all(feature = "converter", not(e4gr_qemu)))]
    boundary::emit(&h)?;
    file.arm(pause)?;
    meter::blocks("write_maps", 0, 2 * h.map_len())?;
    for base in h.maps {
        for i in 0..h.map_len() {
            file.store((base + i) as u64, &loc.page(i))?;
            meter::advance(1)?;
        }
    }
    drop(loc);
    // Reopen both maps on disk and recompute the physical manifest before
    // either slot can authorize recovery. No degraded start is allowed.
    file.stable(|| {
        let proof = file.preflight(&h, Check::Actual)?;
        require(proof.intact_maps(&h), "initial map verification")?;
        require(file.discover()?.is_none(), "journal appeared during start")?;
        empty_slots(&file, &h)?;
        file.persist()
    })?;
    let encoded = h.encode();
    for addr in h.positions() {
        file.store(addr as u64, &encoded)?;
    }
    let found = file.stable(|| {
        let found = file.discover()?.ok_or("missing initial header")?;
        require(
            found.copies == 2 && found.header == h,
            "unconfirmed initial publication",
        )?;
        Ok(found)
    })?;
    file.confirmed(&h)?;
    let recipe = h.staged()?;
    println!(
        "started op={} seq=1 direct=true ipg={} strategy={} policy={}",
        binding::hex(&h.op),
        h.ipg[1],
        recipe.strategy(),
        recipe.policy()
    );
    if command == "start" {
        return Ok(());
    }
    let restart = file.stable(|| {
        let proof = file.preflight(&h, Check::Recovery(None))?;
        completion::direct::prepare::inspect_checkpoint(&file, &h, &proof)
    })?;
    completion::direct::prepare::advance(file, &found, restart, true)
}

pub(super) fn execute(
    file: FileBlocks,
    access: binding::Access,
    action: &str,
    options: StartOptions,
    pause: Option<usize>,
) -> Result<()> {
    meter::phase("discover")?;
    if let Some((command @ ("start" | "prepare" | "convert"), value)) = action.split_once(' ') {
        return start(file, &access, command, value, options, pause);
    }
    require(
        options.excluded.is_empty(),
        "cannot change saved exclusions",
    )?;
    let mut words = action.split_ascii_whitespace();
    if let Some(kind @ ("rebind" | "adopt-copy")) = words.next() {
        return completion::direct::bind(
            file,
            &access,
            kind == "adopt-copy",
            &words.collect::<Vec<_>>(),
            pause,
        );
    }
    let io = Io::default();
    use completion::direct::prepare::{self, Restart};
    enum Opened {
        Planning(Box<discovery::Found>, Restart),
        Completion(Box<discovery::Found>),
    }
    #[cfg(all(e4gr_qemu, not(test)))]
    let mut action = action;
    let opened = file.stable(|| {
        let found = file.selected_journal(&access, false)?;
        let selected = found.ok_or("no verified header")?;
        let h = &selected.header;
        access.authorize(h, selected.copies)?;
        #[cfg(all(e4gr_qemu, not(test)))]
        {
            // Recheck the controller's choice against both saved pauses on
            // every boot, before repairing even a single journal slot.
            FileBlocks::check_guest_pauses(h)?;
            action = match (action, h.phase) {
                ("resume", PLANNING | PREPARED) => action,
                ("apply", PREPARED) if !h.pause_prepared() => {
                    return Err("guest apply requires PREPARED pause".into());
                }
                // Only an explicit commit may leave VERIFIED in the forward
                // direction. Even a single COMMITTED copy binds recovery.
                ("apply", PREPARED)
                | ("resume" | "rollback", APPLYING | VERIFIED)
                | ("commit", VERIFIED)
                | ("resume", COMMITTED) => {
                    require(h.pause_verified(), "guest replay requires VERIFIED pause")?;
                    action
                }
                (_, COMMITTED) => return Err("already COMMITTED: resume cleanup".into()),
                ("cancel", PLANNING) | ("rollback", PREPARED | ROLLBACK) => action,
                ("cancel", CANCELLED) | ("rollback", ROLLED_BACK) => "resume",
                _ => return Err("guest command not allowed in current phase".into()),
            };
        }
        // Validate PLANNING before diagnosing premature recovery requests.
        let planning = (h.phase == PLANNING)
            .then(|| file.preflight(h, Check::Recovery(selected.rollback_start)))
            .transpose()?;
        // The two legacy test commands stop the current invocation only.
        let test_step = cfg!(test)
            && ((action == "plan" && h.phase == PLANNING)
                || (action == "verify"
                    && (h.phase == VERIFIED
                        || h.phase == APPLYING
                        || (h.phase == PREPARED && !h.pause_prepared()))));
        require(
            test_step || h.commands().contains(&action),
            if h.terminal() {
                "terminal decision prevents rollback or planning"
            } else if action == "verify" {
                "verify requires PREPARED, APPLYING or VERIFIED"
            } else if h.phase == PLANNING {
                "no prepared plan"
            } else if matches!(action, "apply" | "commit") {
                "command not allowed in current phase"
            } else {
                "active decision requires resume or rollback"
            },
        )?;
        let Some(verified) = planning else {
            return Ok(Opened::Completion(Box::new(selected)));
        };
        let restart = match action {
            "plan" | "resume" => prepare::inspect_checkpoint(&file, h, &verified)?,
            "cancel" => {
                h.staged()?;
                require(
                    verified.missing.is_empty(),
                    "unreadable journal outside recovery",
                )?;
                Restart::Cancel("requested")
            }
            _ => return Err("unsupported file action".into()),
        };
        file.persist()?;
        Ok(Opened::Planning(Box::new(selected), restart))
    })?;
    match opened {
        Opened::Planning(found, restart) => {
            io.opened(&found.header)?;
            let mut file = file;
            file.arm(pause)?;
            let continue_after_plan = action == "resume";
            prepare::advance(file, &found, restart, continue_after_plan)
        }
        Opened::Completion(found) => {
            // A previous process may have died before reporting a
            // published relocation. Include all original addresses.
            io.opened(&found.header)?;
            completion::direct::resume(file, &found, pause, action)
        }
    }
}
