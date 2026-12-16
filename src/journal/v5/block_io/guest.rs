// SPDX-License-Identifier: GPL-2.0-only
//! Deliberately limited to one selected virtio disk or partition in tests/qemu-power.py.
//! Standalone journal preparation requires a matching controller request.
use super::*;
use crate::device::range as linux_range;
use std::{
    fs::{self, Metadata},
    io::{Seek, SeekFrom},
    os::unix::fs::OpenOptionsExt,
};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("the QEMU device fixture requires Linux x86-64");

const LENGTHS: [u64; 2] = [31 << 20, 288 << 20];
const O_EXCL: i32 = 0o200;
const O_NOFOLLOW: i32 = 0o400000;

fn read(path: &str) -> Result<String> {
    fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

// Explicit selection from the controller. Never search for a disk by UUID
// or infer an expected identity from the journal being recovered.
struct Selection<'a> {
    slot: &'a str,
    node: &'a str,
    offset: u64,
    expected: &'a str,
    length: u64,
    mirror: bool,
}

fn option<'a>(cmd: &'a str, key: &str) -> Result<&'a str> {
    let mut args = cmd
        .split_ascii_whitespace()
        .filter_map(|word| word.strip_prefix(key));
    let value = args.next().ok_or_else(|| format!("missing guest {key}"))?;
    require(
        !value.is_empty() && args.next().is_none(),
        "invalid guest option",
    )?;
    Ok(value)
}

fn mirror_mode(cmd: &str) -> Result<Option<&str>> {
    if cmd
        .split_ascii_whitespace()
        .any(|s| s.starts_with("guest_mirror="))
    {
        Ok(Some(option(cmd, "guest_mirror=")?))
    } else {
        Ok(None)
    }
}

fn check_mirror(cmd: &str, action: &str, requested: bool) -> Result<()> {
    let mode = match action {
        "repair-journal --dry-run" => "dry",
        "repair-journal" => "repair",
        "status" => "status",
        _ => "update",
    };
    require(
        mirror_mode(cmd)? == requested.then_some(mode)
            && (requested || !matches!(mode, "dry" | "repair")),
        "guest mirror selection mismatch",
    )
}

#[test]
fn mirror_permission_is_explicit_and_dry_run_cannot_write() {
    for (action, mode) in [
        ("status", "status"),
        ("prepare 64 hybrid", "update"),
        ("repair-journal", "repair"),
        ("repair-journal --dry-run", "dry"),
    ] {
        let cmd = format!("guest_mirror={mode}");
        assert!(check_mirror(&cmd, action, true).is_ok());
        assert!(check_mirror(&cmd, action, false).is_err());
        assert!(check_mirror("", action, true).is_err());
        assert!(check_mirror(&format!("{cmd} {cmd}"), action, true).is_err());
    }
    assert!(check_mirror("guest_mirror=dry", "repair-journal", true).is_err());
    assert!(check_mirror("", "repair-journal", false).is_err());
    assert!(check_mirror("", "resume", false).is_ok());
}

impl<'a> Selection<'a> {
    fn parse(cmd: &'a str) -> Result<Self> {
        require(
            ["rdinit=/init", "e4gr_guest=1", "device=1"]
                .iter()
                .all(|arg| cmd.split_whitespace().any(|s| s == *arg)),
            "not the disposable guest",
        )?;
        let slot = option(cmd, "slot=")?;
        let control = match slot {
            "vda" => "vdb",
            "vdb" => "vda",
            _ => return Err("invalid guest slot".into()),
        };
        require(serial(control)? == "e4gr-v5-control", "wrong guest control")?;
        let expected = option(cmd, "selected_serial=")?;
        require(
            matches!(expected, "e4gr-v5-target" | "e4gr-v5-copy"),
            "invalid guest selection",
        )?;
        let length = option(cmd, "length=")?
            .parse()
            .map_err(|_| "invalid guest length")?;
        let node = option(cmd, "selected_node=")?;
        require(
            matches!(node.strip_prefix(slot), Some("" | "1" | "2")),
            "invalid guest node",
        )?;
        // Additional GPT fixtures only. Never extend the whole-disk list.
        let partition_sizes = [
            (31 << 20) + BS as u64,
            32 << 20,
            (32 << 20) + BS as u64,
            2 << 30,
        ];
        require(
            LENGTHS.contains(&length) || (node != slot && partition_sizes.contains(&length)),
            "invalid guest length",
        )?;
        let offset = option(cmd, "selected_offset=")?
            .parse()
            .map_err(|_| "invalid guest offset")?;
        Ok(Self {
            slot,
            node,
            offset,
            expected,
            length,
            mirror: cfg!(all(feature = "converter", not(test))) && mirror_mode(cmd)?.is_some(),
        })
    }

    fn path(&self) -> String {
        format!("/dev/{}", self.node)
    }

    fn identity(&self, meta: &Metadata) -> Result<(String, u64)> {
        let extent = linux_range::inspect(meta, true)?;
        require(
            extent
                .node
                .file_name()
                .is_some_and(|name| name == self.node)
                && extent
                    .parent
                    .file_name()
                    .is_some_and(|name| name == self.slot),
            "guest device node changed",
        )?;
        let observed = serial(self.slot)?;
        require(
            observed == self.expected && extent.bytes.end - extent.bytes.start == self.length,
            "wrong guest disk",
        )?;
        require(extent.bytes.start == self.offset, "wrong guest offset")?;
        let swaps = read("/proc/swaps")?;
        require(
            swaps.starts_with("Filename") && swaps.lines().count() == 1,
            "guest swap active",
        )?;
        // Only the dedicated whole disk may back the mounted mirror.
        if self.mirror {
            let dir = symlink_metadata("/mirror").map_err(|e| e.to_string())?;
            require(
                dir.is_dir()
                    && serial("vdc")? == "e4gr-v5-mirror"
                    && read("/sys/class/block/vdc/size")?.trim() == "65536"
                    && linux_range::dev_id(dir.dev()) == read("/sys/class/block/vdc/dev")?.trim(),
                "wrong guest mirror disk",
            )?;
        }
        // Reject even a read-only extra copy with the same serial.
        for entry in fs::read_dir("/sys/class/block").map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            require(
                !name.as_encoded_bytes().starts_with(b"vd")
                    || name == "vda"
                    || name == "vdb"
                    || (self.mirror && name == "vdc")
                    || (entry
                        .path()
                        .join("partition")
                        .try_exists()
                        .map_err(|e| e.to_string())?
                        && fs::canonicalize(entry.path())
                            .map_err(|e| e.to_string())?
                            .parent()
                            == Some(&extent.parent)),
                "unexpected additional guest disk",
            )?;
        }
        Ok((observed, extent.bytes.start))
    }

    fn recheck(&self, file: &File) -> Result<(String, u64)> {
        let meta = file.metadata().map_err(|e| e.to_string())?;
        let path = symlink_metadata(self.path()).map_err(|e| e.to_string())?;
        require(
            (path.dev(), path.ino(), path.rdev()) == (meta.dev(), meta.ino(), meta.rdev()),
            "guest device path changed",
        )?;
        self.identity(&meta)
    }
}

// Only remove the optional sysfs line terminator. Spaces and case are significant.
fn serial(slot: &str) -> Result<String> {
    let mut value = read(&format!("/sys/class/block/{slot}/serial"))?;
    if value.ends_with('\n') {
        value.pop();
    }
    Ok(value)
}

pub(super) fn recheck(file: &File, length: u64) -> Result<()> {
    let cmd = read("/proc/cmdline")?;
    let choice = Selection::parse(&cmd)?;
    require(choice.length == length, "guest device capacity changed")?;
    choice.recheck(file)?;
    Ok(())
}

// A controller that authorized a separate apply must never implicitly
// authorize replay during planning. Automatic commit is not a guest mode.
fn check_pauses(cmd: &str, prepared: bool, verified: bool) -> Result<()> {
    let selected = if cmd
        .split_ascii_whitespace()
        .any(|s| s.starts_with("guest_replay="))
    {
        match option(cmd, "guest_replay=")? {
            "1" => (true, true),
            "convert" => (false, true),
            _ => return Err("invalid guest replay selection".into()),
        }
    } else {
        (true, false)
    };
    require(
        (prepared, verified) == selected,
        "guest replay selection mismatch",
    )
}

#[test]
fn controller_selects_exactly_one_pause_policy() {
    for (cmd, allowed) in [
        ("", Some((true, false))),
        ("guest_replay=1", Some((true, true))),
        ("guest_replay=convert", Some((false, true))),
        ("guest_replay=0", None),
        ("guest_replay=", None),
        ("guest_replay=1 guest_replay=convert", None),
    ] {
        for prepared in [false, true] {
            for verified in [false, true] {
                assert_eq!(
                    check_pauses(cmd, prepared, verified).is_ok(),
                    allowed == Some((prepared, verified))
                );
            }
        }
    }
}

// Compare the controller request before opening the device. Sorting, merging
// and checking ownership belong to the same start path as for image files.
fn check_ranges(cmd: &str, start: bool, ranges: &[std::ops::Range<usize>]) -> Result<()> {
    let key = "guest_ranges=";
    let mismatch = "guest reserve range selection mismatch";
    if !cmd.split_ascii_whitespace().any(|s| s.starts_with(key)) {
        return require(ranges.is_empty(), mismatch);
    }
    require(start, "cannot change saved exclusions")?;
    let selected = option(cmd, key)?;
    let mut values = selected.split(',');
    for range in ranges {
        let value = values.next().ok_or(mismatch)?;
        require(crate::block_range(key, value)? == *range, mismatch)?;
    }
    require(values.next().is_none(), mismatch)
}

#[test]
fn controller_checks_every_start_range() {
    let cmd = "guest_ranges=4..6,2..4";
    let ranges = [4..6, 2..4];
    assert!(check_ranges(cmd, true, &ranges).is_ok());
    assert!(check_ranges(cmd, false, &ranges).is_err());
    assert!(check_ranges(cmd, true, &ranges[..1]).is_err());
    assert!(check_ranges(cmd, true, &[4..6, 2..3]).is_err());
    assert!(check_ranges(cmd, true, &[2..4, 4..6]).is_err());
    assert!(check_ranges("", true, &ranges).is_err());
    assert!(check_ranges("guest_ranges= guest_ranges=4..6,2..4", true, &ranges).is_err());
    assert!(check_ranges("", false, &[]).is_ok());
}

// A missing controller selection retains the original full check on start.
// On restart only the authenticated journal parameters determine the sample.
fn check_verify(cmd: &str, start: bool, verify: Verify) -> Result<()> {
    let key = "guest_verify=";
    let selected = if cmd.split_ascii_whitespace().any(|s| s.starts_with(key)) {
        require(start, "cannot change saved verification")?;
        option(cmd, key)?
    } else if start {
        "3:0"
    } else {
        return Ok(());
    };
    require(
        selected == format!("{}:{}", verify.mode, verify.argument),
        "guest verification selection mismatch",
    )
}

#[test]
fn controller_selects_verification_only_at_start() {
    let full = Verify::new(3, 0).unwrap();
    let blocks = Verify::new(1, 4096).unwrap();
    assert!(check_verify("", true, full).is_ok());
    assert!(check_verify("", true, blocks).is_err());
    assert!(check_verify("", true, Verify::default()).is_err());
    assert!(check_verify("guest_verify=1:4096", true, blocks).is_ok());
    assert!(check_verify("guest_verify=1:4096", true, Verify::new(2, 4096).unwrap()).is_err());
    assert!(check_verify("guest_verify=1:8192", true, blocks).is_err());
    assert!(check_verify("guest_verify=3:0 guest_verify=3:0", true, full).is_err());
    assert!(check_verify("guest_verify=", true, full).is_err());
    assert!(check_verify("guest_verify=3:0", false, full).is_err());
    assert!(check_verify("", false, Verify::default()).is_ok());
}

// "current" authorizes keeping the locked source density, never a particular
// numeric target. An older controller can only authorize hybrid.
fn check_inodes(cmd: &str, request: Option<&str>) -> Result<()> {
    let has = |key: &str| cmd.split_ascii_whitespace().any(|s| s.starts_with(key));
    let Some(request) = request else {
        return require(
            !has("guest_policy=") && !has("target_ipg="),
            "cannot change saved inode request",
        );
    };
    let policy = if has("guest_policy=") {
        option(cmd, "guest_policy=")?
    } else {
        "hybrid"
    };
    let (density, requested) = match request {
        "full" => ("current", "full"),
        _ => request.split_once(' ').ok_or("missing guest policy")?,
    };
    require(
        requested == policy && matches!(policy, "hybrid" | "full"),
        "guest inode policy mismatch",
    )?;
    require(
        option(cmd, "target_ipg=")? == density,
        "wrong guest density",
    )
}

#[test]
fn controller_distinguishes_explicit_density_from_current() {
    let keep = "target_ipg=current guest_policy=full";
    let explicit = "target_ipg=512 guest_policy=full";
    assert!(check_inodes(keep, Some("full")).is_ok());
    assert!(check_inodes(explicit, Some("512 full")).is_ok());
    assert!(check_inodes(keep, Some("512 full")).is_err());
    assert!(check_inodes(explicit, Some("full")).is_err());
    assert!(check_inodes(explicit, Some("512 hybrid")).is_err());
    assert!(check_inodes("target_ipg=64", Some("64 hybrid")).is_ok());
    assert!(check_inodes("target_ipg=64", Some("64 full")).is_err());
    assert!(check_inodes("target_ipg=current", Some("full")).is_err());
    assert!(check_inodes("guest_policy=full", Some("full")).is_err());
    assert!(check_inodes(&format!("{keep} guest_policy=full"), Some("full")).is_err());
    assert!(check_inodes(&format!("{keep} target_ipg=current"), Some("full")).is_err());
    assert!(check_inodes("guest_policy=hybrid", None).is_err());
    assert!(check_inodes("target_ipg=64", None).is_err());
    assert!(check_inodes("", None).is_ok());
}

// The boot selection must independently authorize the exact snapshot,
// provenance and destination requested by the standalone CLI.
fn check_binding(cmd: &str, action: &str) -> Result<()> {
    let mut words = action.split_ascii_whitespace();
    let origin = match words.next() {
        Some("rebind") => "same",
        Some("adopt-copy") => "copy",
        _ => return Ok(()),
    };
    let expected = [
        option(cmd, "expected_seq=")?,
        option(cmd, "expected_header=")?,
        option(cmd, "expected_target=")?,
        option(cmd, "selected_offset=")?,
        option(cmd, "length=")?,
    ];
    require(
        option(cmd, "origin=")? == origin && words.eq(expected),
        "guest binding selection mismatch",
    )
}

#[test]
fn binding_selection_matches_every_field() {
    let cmd = "origin=same expected_seq=4 expected_header=h expected_target=t selected_offset=4096 length=8192";
    let action = "rebind 4 h t 4096 8192";
    assert!(check_binding(cmd, action).is_ok());
    for key in cmd.split_whitespace() {
        assert!(check_binding(&cmd.replace(key, ""), action).is_err());
        assert!(check_binding(&format!("{cmd} {key}"), action).is_err());
        assert!(check_binding(&cmd.replace(key, &format!("{key}0")), action).is_err());
    }
    let copy = "adopt-copy 4 h t 4096 8192";
    assert!(check_binding(cmd, copy).is_err());
    assert!(check_binding(&cmd.replace("same", "copy"), copy).is_ok());
    assert!(check_binding(cmd, &format!("{action} 1")).is_err());
}

impl FileBlocks {
    #[cfg(not(test))]
    pub fn check_guest_pauses(h: &Header) -> Result<()> {
        check_pauses(
            &read("/proc/cmdline")?,
            h.pause_prepared(),
            h.pause_verified(),
        )
    }

    #[cfg(test)]
    pub fn guest_device(action: &str) -> Result<(Self, binding::Access)> {
        let cmd = read("/proc/cmdline")?;
        Self::open_guest(&cmd, action)
    }

    #[cfg(not(test))]
    pub fn guest_command(
        action: &str,
        op: &str,
        cid: &str,
        excluded: &[std::ops::Range<usize>],
        verify: Verify,
        mirror: bool,
    ) -> Result<(Self, binding::Access, Option<usize>)> {
        let cmd = read("/proc/cmdline")?;
        check_mirror(&cmd, action, mirror)?;
        let cut = if action == "status" {
            check_inodes(&cmd, None)?;
            check_ranges(&cmd, false, excluded)?;
            check_verify(&cmd, false, verify)?;
            None
        } else {
            let verb = action
                .split_ascii_whitespace()
                .next()
                .ok_or("missing action")?;
            require(
                matches!(
                    verb,
                    "prepare"
                        | "convert"
                        | "apply"
                        | "resume"
                        | "commit"
                        | "cancel"
                        | "rollback"
                        | "rebind"
                        | "adopt-copy"
                        | "repair-journal"
                ) && option(&cmd, "guest_prepare=")? == "1"
                    && option(&cmd, "action=")? == verb
                    && option(&cmd, "op=")? == op
                    && option(&cmd, "cid=")? == cid,
                "guest command not selected",
            )?;
            let start = matches!(verb, "prepare" | "convert");
            check_binding(&cmd, action)?;
            check_ranges(&cmd, start, excluded)?;
            check_verify(&cmd, start, verify)?;
            if start {
                let (_, request) = action.split_once(' ').ok_or("missing inode request")?;
                let unpaused = request.strip_suffix(" --pause-before-commit");
                check_pauses(&cmd, verb == "prepare", unpaused.is_some())?;
                check_inodes(&cmd, Some(unpaused.unwrap_or(request)))?;
            } else {
                check_inodes(&cmd, None)?;
            }
            // Only the QEMU controller can stop the process at a durable barrier.
            let n = option(&cmd, "cut=")?.parse().map_err(|_| "invalid cut")?;
            (n != 0).then_some(n)
        };
        let (file, access) = Self::open_guest(&cmd, action)?;
        Ok((file, access, cut))
    }

    fn open_guest(cmd: &str, action: &str) -> Result<(Self, binding::Access)> {
        let choice = Selection::parse(cmd)?;
        let length = choice.length;
        let read_only = matches!(action, "status" | "repair-journal --dry-run");
        let start = matches!(
            action.split_once(' '),
            Some(("start" | "prepare" | "convert", _))
        );
        let proof = option(cmd, "isolation=")?;
        let confirmed = proof == if start { "maintenance" } else { "continuous" };
        println!(
            "guest isolation={proof} confirmed={confirmed} source=controller read_only={read_only}"
        );
        require(
            action == "status" || confirmed,
            "guest isolation not confirmed",
        )?;
        let op = option(cmd, "op=")?;
        let command = option(cmd, "cid=")?;
        require(
            !start || (op == "-" && command == "-"),
            "unexpected start IDs",
        )?;
        let before = symlink_metadata(choice.path()).map_err(|e| e.to_string())?;
        choice.identity(&before)?;
        // Rust opens this descriptor with close-on-exec. Never retry without EXCL.
        let mut file = File::options()
            .read(true)
            .write(!read_only)
            .custom_flags(O_EXCL | O_NOFOLLOW)
            .open(choice.path())
            .map_err(|e| format!("guest exclusive open: {e}"))?;
        file.try_lock().map_err(|e| format!("guest flock: {e}"))?;
        let now = file.metadata().map_err(|e| e.to_string())?;
        require(
            (before.dev(), before.ino(), before.rdev()) == (now.dev(), now.ino(), now.rdev()),
            "guest device changed during open",
        )?;
        let (observed, offset) = choice.recheck(&file)?;
        let len = file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
        require(len == length, "guest device capacity changed")?;
        let origin = match action.split_ascii_whitespace().next() {
            Some("rebind" | "adopt-copy") => option(cmd, "origin=")?,
            _ => "selected",
        };
        let access = binding::Access::guest(
            observed.as_bytes(),
            offset as usize,
            len as usize,
            confirmed,
            origin,
            op,
            command,
        )?;
        println!(
            "guest claimed {} bytes={len} exclusive=true flock=true",
            choice.node
        );
        Ok((
            Self {
                file,
                blocks: len / BS as u64,
                pause_after: None,
                before_sync: false,
                #[cfg(feature = "converter")]
                mirror: None,
            },
            access,
        ))
    }
}
