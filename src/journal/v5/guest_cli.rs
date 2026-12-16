// SPDX-License-Identifier: GPL-2.0-only
//! Commands for the disposable QEMU guest. The controller,
//! never an argument to this command, selects the exact block node.
use super::{Result, Verify, block_io::FileBlocks, live, meter, mirror, provenance};
use std::{
    env, fs,
    io::Write,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    process::ExitCode,
};

const MIRROR: &str = "/mirror/journal";

const USAGE: &str = "ext4-group-convert status --guest-device
ext4-group-convert prepare --guest-device --isolated [--ipg N] [--pause-before-commit] [OPTIONS]
ext4-group-convert convert --guest-device --isolated [--ipg N] --pause-before-commit [OPTIONS]
ext4-group-convert apply|resume|commit|cancel|rollback --guest-device --isolated --op HEX32 [--command-id HEX32]
ext4-group-convert rebind|adopt-copy --guest-device --isolated --op HEX32 [--command-id HEX32]
    --seq N --hash HEX64 --observed HEX64 --offset BYTES --length BYTES --confirm-same|--confirm-copy
Rebind requires --confirm-same and the original offset. Adopt-copy requires --confirm-copy.
Use the latest status and the selected device range. Both commands stop after binding.
ext4-group-convert repair-journal --guest-device --isolated --op HEX32 [--command-id HEX32]
    --journal-mirror /mirror/journal [--dry-run]
All commands accept --journal-mirror /mirror/journal on a controller-selected mirror disk.
Repair requires an exact confirmed mirror header and always stops before replay.
Progress on writing commands: --progress auto|plain|json|off (default auto)
Start options: [--inode-policy hybrid|full] [--reserve-range START..END]...
               hybrid (default) requires a new --ipg. full without --ipg keeps the current density.
               [--verify-data metadata|full|blocks|files]
               blocks requires --sample-bytes N >= 4096, files requires --sample-ppm N (1..1000000).
Guest defaults: --inode-policy hybrid and --verify-data full. Restarts use saved settings.
QEMU fixture only. Apply requires --pause-before-commit at preparation and stops at VERIFIED.
Convert requires separate controller authorization and stops at VERIFIED.
An empty reorganization cleans up without reaching PREPARED or VERIFIED.
Reserve free ext4 blocks [START, END) at start only. Restarts use the saved ranges.
Commit only from VERIFIED. After COMMITTED use resume to finish cleanup.";

fn run(args: &[String], progress: &mut meter::Mode) -> Result<()> {
    let mut fields: Vec<_> = args.iter().map(String::as_str).collect();
    let mirror = if let Some(i) = fields
        .iter()
        .position(|a| *a == "--journal-mirror" || a.starts_with("--journal-mirror="))
    {
        if i < 2 {
            return Err(USAGE.into());
        }
        let key = fields.remove(i);
        let path = match key.strip_prefix("--journal-mirror=") {
            Some(value) => value,
            None if i < fields.len() => fields.remove(i),
            None => return Err(USAGE.into()),
        };
        if path != MIRROR {
            return Err(USAGE.into());
        }
        Some(Path::new(MIRROR))
    } else {
        None
    };
    if let Some(i) = fields
        .iter()
        .position(|arg| *arg == "--progress" || arg.starts_with("--progress="))
    {
        if i < 3 || fields[0] == "status" {
            return Err(USAGE.into());
        }
        let key = fields.remove(i);
        let value = match key.strip_prefix("--progress=") {
            Some(value) => value,
            None if i < fields.len() => fields.remove(i),
            None => return Err(USAGE.into()),
        };
        *progress = meter::Mode::parse(value).map_err(|_| USAGE)?;
    }
    let mut excluded = Vec::new();
    let mut verify = Verify::default();
    let (action, op, command) = match fields.as_slice() {
        ["status", "--guest-device"] => ("status".to_owned(), "-", "-"),
        [
            verb @ ("prepare" | "convert"),
            "--guest-device",
            "--isolated",
            rest @ ..,
        ] => {
            let mut pause = "";
            let (mut ipg, mut policy) = (None, None);
            let (mut mode, mut bytes, mut ppm) = (None, None, None);
            let mut options = rest.iter().copied();
            while let Some(key) = options.next() {
                if key == "--pause-before-commit" && pause.is_empty() {
                    pause = " --pause-before-commit";
                    continue;
                }
                let (key, value) = match key.split_once('=') {
                    Some(pair) => pair,
                    None => (key, options.next().ok_or(USAGE)?),
                };
                let count = || value.parse().map_err(|_| "invalid sample count");
                match key {
                    "--ipg" if ipg.is_none() => ipg = Some(value),
                    "--inode-policy" if policy.is_none() => policy = Some(value),
                    "--reserve-range" => excluded.push(crate::block_range(key, value)?),
                    "--verify-data" if mode.is_none() => mode = Some(value),
                    "--sample-bytes" if bytes.is_none() => bytes = Some(count()?),
                    "--sample-ppm" if ppm.is_none() => ppm = Some(count()?),
                    _ => return Err(USAGE.into()),
                }
            }
            verify = Verify::parse(mode.unwrap_or("full"), bytes, ppm)?;
            if *verb == "convert" && pause.is_empty() {
                return Err(USAGE.into());
            }
            let request = live::inode_request(ipg, policy)?;
            (format!("{verb} {request}{pause}"), "-", "-")
        }
        [
            verb @ ("apply" | "resume" | "commit" | "cancel" | "rollback" | "rebind" | "adopt-copy"
            | "repair-journal"),
            "--guest-device",
            "--isolated",
            "--op",
            op,
            rest @ ..,
        ] => {
            let (cid, rest) = match rest {
                ["--command-id", id, rest @ ..] => (*id, rest),
                _ => (*op, rest),
            };
            crate::manifest::decode_hex::<16>(op)?;
            crate::manifest::decode_hex::<16>(cid)?;
            let action = if *verb == "repair-journal" {
                match rest {
                    [] if mirror.is_some() => verb.to_string(),
                    ["--dry-run"] if mirror.is_some() => "repair-journal --dry-run".into(),
                    _ => return Err(USAGE.into()),
                }
            } else if matches!(*verb, "rebind" | "adopt-copy") {
                let [
                    "--seq",
                    seq,
                    "--hash",
                    hash,
                    "--observed",
                    target,
                    "--offset",
                    offset,
                    "--length",
                    length,
                    proof,
                ] = rest
                else {
                    return Err(USAGE.into());
                };
                if !matches!(
                    (*verb, *proof),
                    ("rebind", "--confirm-same") | ("adopt-copy", "--confirm-copy")
                ) {
                    return Err("missing origin confirmation".into());
                }
                crate::manifest::decode_hex::<32>(hash)?;
                crate::manifest::decode_hex::<32>(target)?;
                for value in [seq, offset, length] {
                    if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
                        return Err("invalid binding number".into());
                    }
                }
                format!("{verb} {seq} {hash} {target} {offset} {length}")
            } else if rest.is_empty() {
                verb.to_string()
            } else {
                return Err(USAGE.into());
            };
            (action, *op, cid)
        }
        _ => return Err(USAGE.into()),
    };
    let (mut file, access, cut) =
        FileBlocks::guest_command(&action, op, command, &excluded, verify, mirror.is_some())?;
    if let Some(path) = mirror {
        if matches!(
            action.as_str(),
            "repair-journal" | "repair-journal --dry-run"
        ) {
            let dry = action.ends_with("--dry-run");
            file.arm(cut)?;
            return meter::run(*progress, || {
                mirror::repair_journal(&mut file, &access, path, dry)?;
                crate::output::check_progress()
            });
        }
        file.mirror = Some(Box::new(mirror::Mirror::pending(path.to_owned())));
    }
    if action == "status" {
        return file.status(&access, "status");
    }
    provenance::writer()?;
    meter::run(*progress, || {
        // The guest boot controller authorizes the fixed 1 MiB test profile.
        let options = live::StartOptions {
            verify,
            excluded,
            map_memory_mib: 1,
        };
        live::execute(file, access, &action, options, cut)?;
        crate::output::check_progress()
    })
}

pub fn converter_main() -> ExitCode {
    let Ok(args) = env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<std::result::Result<Vec<_>, _>>()
    else {
        return ExitCode::from(2);
    };
    // Even help or a failed invocation must not write through a redirected
    // descriptor to the disk, its parent or another block device.
    let mirror = if args
        .iter()
        .any(|a| a == "--journal-mirror" || a.starts_with("--journal-mirror="))
    {
        fs::symlink_metadata(MIRROR).ok()
    } else {
        None
    };
    for fd in [1, 2] {
        let Ok(meta) = fs::metadata(format!("/proc/self/fd/{fd}")) else {
            return ExitCode::FAILURE;
        };
        if meta.file_type().is_block_device()
            || mirror
                .as_ref()
                .is_some_and(|m| (m.dev(), m.ino()) == (meta.dev(), meta.ino()))
        {
            return ExitCode::FAILURE;
        }
    }
    if args == ["--help"] {
        return match reportln!("{USAGE}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let mut progress = meter::Mode::auto();
    let result = run(&args, &mut progress);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e == USAGE => {
            let _ = writeln!(std::io::stderr().lock(), "{USAGE}");
            ExitCode::from(2)
        }
        Err(e) => {
            progress.error(&format!("guest command stopped: {e}"));
            ExitCode::FAILURE
        }
    }
}
