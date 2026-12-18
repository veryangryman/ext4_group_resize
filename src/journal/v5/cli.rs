// SPDX-License-Identifier: GPL-2.0-only
//! Experimental offline front end. Device writes require a separate build.
use super::*;
use crate::journal::bootstrap::{DEFAULT_MAP_MIB, MAX_MAP_MIB};
use std::{env, fs, io::Write, os::unix::fs::MetadataExt, path::PathBuf, process::ExitCode};

#[cfg(e4gr_device)]
const DEVICE_USAGE: &str = "ext4-group-convert COMMAND --device NODE --expect-uuid UUID [OPTIONS]
  Add --expect-partuuid PARTUUID for partitions. Requires a sysfs WWID.
  Disposable offline devices only. Use status --inspect-binding before a transfer.
  Device rebind/adopt-copy also require --offset BYTES and exact --length BYTES.
  Legacy transfers require --previous-wwid ID [--previous-partuuid PARTUUID].
";
#[cfg(not(e4gr_device))]
const DEVICE_USAGE: &str = "";

const USAGE: &str = "ext4-group-convert COMMAND --image FILE [OPTIONS]
  --version                        Print converter version and executable SHA-256.
Experimental. Use --image only on an offline, isolated, disposable regular file.
  status                           Read only. No journal does not prove cleanup.
  check-boundary                   --isolated --op HEX32 [--command-id HEX32]
                                   --receipt TOKEN and/or --journal-mirror FILE
                                   Read only. Check a missing first or last header.
  prepare | convert                --ipg N [--inode-policy hybrid|full]
                                   [--map-memory-mib N] 1..64 MiB (default 64).
                                   Restarts use the saved map budget.
                                   [--reserve-range START..END]...
                                   [--pause-before-commit] [--verify-data metadata|full|blocks|files]
                                   [--sample-bytes N | --sample-ppm N]
                                   full without --ipg keeps the current density.
  resume | apply | commit | rollback | cancel
                                   --op HEX32 [--command-id HEX32]
  repair-journal                   --journal-mirror FILE --op HEX32 [--command-id HEX32]
                                   [--dry-run] Check or repair the journal and stop.
                                   Requires --isolated and an exact mirror header.
  rebind | adopt-copy              Same IDs plus --seq N --hash HEX64 --observed HEX64
                                   --length BYTES and --confirm-same or --confirm-copy.
Every writing command requires --isolated. Keep the target isolated across restarts.
  --progress auto|plain|json|off   Progress on stderr (default auto). Status stays quiet.
Optional --journal-mirror FILE on each command. New file on prepare/convert,
existing file on restart. Status and repair-journal only read the mirror.
Mirror errors stop execution.
Reserve free ext4 blocks [START, END) for this operation only. Adjacent ranges merge.
At most 81 disjoint ranges. Restarts use the saved ranges automatically.
Use --memory-gib N to override half of MemTotal. Never mount an active target.";

#[cfg(e4gr_v6)]
use crate::journal::v6::device as v6;

struct Request {
    #[cfg(e4gr_device)]
    device: Option<crate::device::Selection>,
    progress: meter::Mode,
    path: PathBuf,
    mirror: Option<PathBuf>,
    receipt: Option<String>,
    receipt_file: Option<PathBuf>,
    action: String,
    op: String,
    command: String,
    proof: &'static str,
    start: live::StartOptions,
    memory: Option<crate::Memory>,
    dry_run: bool,
}

fn parse(mut args: impl Iterator<Item = std::ffi::OsString>, v6: bool) -> Result<Request> {
    let cmd = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or("missing command")?;
    let mut path = None;
    let mut mirror = None;
    let mut receipt_file = None;
    require(cmd != "dry-run" || v6, "dry-run requires v6")?;
    let erase_boundary = matches!(cmd.as_str(), "finish-boundary" | "cancel-boundary");
    require(!erase_boundary || v6, "boundary cleanup requires v6")?;
    let boundary = cmd == "check-boundary" || erase_boundary;
    let preview = cmd == "dry-run";
    let mut opts = BTreeMap::new();
    let mut excluded = Vec::new();
    while let Some(arg) = args.next() {
        let key = arg.into_string().map_err(|_| "expected option")?;
        let flag = key.split('=').next().unwrap();
        if matches!(flag, "--image" | "--journal-mirror" | "--receipt-file") {
            let target = match flag {
                "--image" => &mut path,
                "--journal-mirror" => &mut mirror,
                _ => {
                    require(
                        v6 && boundary,
                        "--receipt-file requires a v6 boundary command",
                    )?;
                    &mut receipt_file
                }
            };
            if target.is_some() {
                return Err(format!("duplicate {flag}"));
            }
            let value = match key.split_once('=') {
                Some((_, v)) => PathBuf::from(v),
                None => {
                    let value = args.next().ok_or("missing file")?;
                    require(!value.as_encoded_bytes().starts_with(b"--"), "missing file")?;
                    PathBuf::from(value)
                }
            };
            require(!value.as_os_str().is_empty(), "empty file name")?;
            *target = Some(value);
            continue;
        }
        if let Some((flag, _)) = key.split_once('=') {
            require(
                !matches!(
                    flag,
                    "--dry-run"
                        | "--inspect-binding"
                        | "--isolated"
                        | "--confirm-copy"
                        | "--confirm-same"
                        | "--pause-before-commit"
                ),
                "flag takes no value",
            )?;
        }
        let (key, value) = match key.as_str() {
            "--dry-run"
            | "--inspect-binding"
            | "--isolated"
            | "--confirm-copy"
            | "--confirm-same"
            | "--pause-before-commit" => (key, String::new()),
            _ => match key.split_once('=') {
                Some((k, v)) => (k.to_owned(), v.to_owned()),
                None => (
                    key,
                    args.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("missing option value")?,
                ),
            },
        };
        require(
            key.starts_with("--") && (value.is_empty() || !value.contains(char::is_whitespace)),
            "invalid argument",
        )?;
        if key == "--reserve-range" {
            require(
                preview || matches!(cmd.as_str(), "prepare" | "convert"),
                "--reserve-range requires prepare, convert or v6 dry-run",
            )?;
            excluded.push(crate::block_range(&key, &value)?);
        } else {
            require(opts.insert(key, value).is_none(), "duplicate option")?;
        }
    }
    let mut proof = "selected";
    #[cfg(e4gr_device)]
    let device = if let Some(node) = opts.remove("--device") {
        require(
            path.is_none() && !node.is_empty() && !node.starts_with("--"),
            "choose one --device or --image",
        )?;
        path = Some(node.into());
        let mut selected = crate::device::Selection::new(
            &opts
                .remove("--expect-uuid")
                .ok_or("--device requires --expect-uuid")?,
            opts.remove("--expect-partuuid"),
        )?;
        if cmd == "status" && opts.remove("--inspect-binding").is_some() {
            proof = "inspect";
        }
        if matches!(cmd.as_str(), "rebind" | "adopt-copy")
            && let Some(old) = opts.remove("--previous-wwid")
        {
            selected = selected.with_previous(old, opts.remove("--previous-partuuid"))?;
        }
        Some(selected)
    } else {
        None
    };
    let path = path.ok_or("missing --image FILE")?;
    let progress = meter::Mode::parse(opts.remove("--progress").as_deref().unwrap_or("auto"))?;
    let memory = opts
        .remove("--memory-gib")
        .map(|v| crate::Memory::gib(&v))
        .transpose()?;
    if cmd != "status" {
        require(
            opts.remove("--isolated").as_deref() == Some(""),
            "confirm offline isolation with --isolated",
        )?;
    }
    let dry_run = cmd == "repair-journal" && opts.remove("--dry-run").is_some();
    require(
        !preview || mirror.is_none(),
        "v6 dry-run cannot use a mirror",
    )?;
    require(
        cmd != "repair-journal" || mirror.is_some(),
        "repair-journal requires --journal-mirror FILE",
    )?;
    let receipt = if boundary {
        let value = opts.remove("--receipt");
        require(
            value.is_none() || receipt_file.is_none(),
            "choose --receipt or --receipt-file",
        )?;
        require(
            value.is_some() || receipt_file.is_some() || mirror.is_some(),
            if v6 {
                "boundary command requires --receipt, --receipt-file or --journal-mirror"
            } else {
                "check-boundary requires --receipt or --journal-mirror"
            },
        )?;
        value
    } else {
        None
    };
    let mut op = String::new();
    let mut command = String::new();
    let mut start = live::StartOptions {
        verify: Verify::default(),
        excluded,
        map_memory_mib: DEFAULT_MAP_MIB,
    };
    let action = match cmd.as_str() {
        "status" => cmd,
        "prepare" | "convert" | "dry-run" => {
            if let Some(value) = opts.remove("--map-memory-mib") {
                start.map_memory_mib = value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=MAX_MAP_MIB).contains(n))
                    .ok_or("--map-memory-mib must be in 1..64")?;
            }
            let request = live::inode_request(
                opts.remove("--ipg").as_deref(),
                opts.remove("--inode-policy").as_deref(),
            )?;
            let mut action = format!("{cmd} {request}");
            if opts.remove("--pause-before-commit").is_some() {
                action.push_str(" --pause-before-commit");
            }
            let number = |v: String| v.parse().map_err(|_| "invalid sample count");
            start.verify = Verify::parse(
                opts.remove("--verify-data")
                    .as_deref()
                    .unwrap_or("metadata"),
                opts.remove("--sample-bytes").map(number).transpose()?,
                opts.remove("--sample-ppm").map(number).transpose()?,
            )?;
            action
        }
        "check-boundary" | "finish-boundary" | "cancel-boundary" | "repair-journal" | "resume"
        | "apply" | "commit" | "rollback" | "cancel" | "rebind" | "adopt-copy" => {
            op = opts.remove("--op").ok_or("missing --op")?;
            command = opts.remove("--command-id").unwrap_or_else(|| op.clone());
            crate::manifest::decode_hex::<16>(&op)?;
            crate::manifest::decode_hex::<16>(&command)?;
            if matches!(cmd.as_str(), "rebind" | "adopt-copy") {
                let (flag, kind) = if cmd == "rebind" {
                    ("--confirm-same", "same")
                } else {
                    ("--confirm-copy", "copy")
                };
                require(
                    opts.remove(flag).as_deref() == Some(""),
                    "missing origin confirmation",
                )?;
                proof = kind;
                let seq = opts.remove("--seq").ok_or("missing --seq")?;
                let hash = opts.remove("--hash").ok_or("missing --hash")?;
                let target = opts.remove("--observed").ok_or("missing --observed")?;
                let len = opts.remove("--length").ok_or("missing --length")?;
                #[cfg(e4gr_device)]
                let offset = if device.is_some() {
                    opts.remove("--offset").ok_or("missing --offset")?
                } else {
                    "0".into()
                };
                #[cfg(not(e4gr_device))]
                let offset = "0";
                format!("{cmd} {seq} {hash} {target} {offset} {len}")
            } else {
                cmd
            }
        }
        _ => return Err("unknown command".into()),
    };
    require(opts.is_empty(), "unknown or inapplicable option")?;
    Ok(Request {
        #[cfg(e4gr_device)]
        device,
        progress,
        path,
        mirror,
        receipt,
        receipt_file,
        action,
        op,
        command,
        proof,
        start,
        memory,
        dry_run,
    })
}

#[cfg(all(test, e4gr_device))]
#[test]
fn device_selection_is_explicit() {
    let selected = "--device /dev/node --expect-uuid 01234567-89ab-cdef-8123-0123456789ab";
    let request = |s: &str| parse(s.split_whitespace().map(Into::into), false);
    assert!(
        request(&format!("status {selected}"))
            .unwrap()
            .device
            .is_some()
    );
    let prepare = format!("prepare {selected} --ipg 64 --isolated");
    assert_eq!(request(&prepare).unwrap().start.map_memory_mib, 64);
    let explicit = request(&format!("{prepare} --map-memory-mib=16")).unwrap();
    assert_eq!(explicit.start.map_memory_mib, 16);
    assert_eq!(
        request(&format!("status {selected} --inspect-binding"))
            .unwrap()
            .proof,
        "inspect"
    );
    for args in [
        "status --device /dev/node".to_owned(),
        format!("status {selected} --image f"),
        format!("status {selected} --device /dev/other"),
        format!("status {selected} --inspect-binding=false"),
        format!("status {selected} --previous-wwid old"),
        "status --image f --inspect-binding".to_owned(),
        format!("{prepare} --inspect-binding"),
        format!("prepare {selected} --ipg 64"),
        format!("rebind {selected} --isolated"),
        format!("adopt-copy {selected} --isolated"),
    ] {
        assert!(request(&args).is_err(), "{args}");
    }
}

#[cfg(all(test, e4gr_v6))]
#[test]
fn preview_and_receipt_options_are_v6_only() {
    let parse_for = |v6, command: &str| {
        let args = format!(
            "{command} --device /dev/node --expect-uuid 01234567-89ab-cdef-8123-0123456789ab --isolated"
        );
        parse(args.split_whitespace().map(Into::into), v6)
    };
    let preview = "dry-run --ipg 896 --reserve-range 20..25";
    let boundary = "check-boundary --op 00000000000000000000000000000000 --receipt-file=f";
    let finish = "finish-boundary --op 00000000000000000000000000000000";
    let cancel = "cancel-boundary --op 00000000000000000000000000000000";
    let repair = "repair-journal --op 00000000000000000000000000000000";
    let with_file = format!("{repair} --journal-mirror f");
    assert!(!parse_for(true, &with_file).unwrap().dry_run);
    assert!(
        parse_for(true, &format!("{with_file} --dry-run"))
            .unwrap()
            .dry_run
    );
    assert!(parse_for(true, repair).is_err());
    assert!(parse_for(true, &format!("{with_file} --dry-run --dry-run")).is_err());
    for command in [
        preview,
        boundary,
        &format!("{finish} --journal-mirror f"),
        &format!("{finish} --receipt-file f"),
        &format!("{cancel} --receipt-file f"),
        &format!("{cancel} --journal-mirror f"),
    ] {
        assert!(parse_for(false, command).is_err());
        assert!(parse_for(true, command).is_ok());
    }
    for command in [
        format!("{preview} --journal-mirror f"),
        format!("{preview} --receipt-file f"),
        format!("{boundary} --receipt 00"),
        format!("{boundary} --receipt-file g"),
        finish.into(),
        cancel.into(),
        "cancel-boundary --receipt-file f".into(),
        format!("{cancel} --receipt 00 --receipt-file f"),
        format!("{cancel} --receipt 00 --ipg 64"),
        "finish-boundary --receipt-file f".into(),
        format!("{finish} --receipt 00 --receipt-file f"),
        format!("{finish} --receipt 00 --ipg 64"),
        "prepare --dry-run --ipg 896".into(),
        "dry-run".into(),
    ] {
        assert!(parse_for(true, &command).is_err(), "{command}");
    }
}

fn run(req: Request) -> Result<()> {
    let status = req.action == "status";
    let read_only = status || req.dry_run || req.action == "check-boundary";
    let open = || {
        #[cfg(e4gr_device)]
        if let Some(selection) = req.device {
            return block_io::FileBlocks::open_device(
                &req.path,
                &selection,
                read_only,
                !status,
                req.proof,
                req.op,
                req.command,
            );
        }
        let file = block_io::FileBlocks::open_image(&req.path, read_only)?;
        let access =
            binding::Access::local(file.source(), !status, req.proof, req.op, req.command)?;
        Ok::<_, String>((file, access))
    };
    let (mut file, access) = open()?;
    if req.action == "check-boundary" {
        return crate::memory::with_target(req.memory, || {
            boundary::check(
                &file,
                &access,
                req.receipt.as_deref(),
                req.mirror.as_deref(),
            )
        });
    }
    if req.action == "repair-journal" {
        let path = req.mirror.ok_or("missing mirror")?;
        return crate::memory::with_target(req.memory, || {
            mirror::repair_journal(&mut file, &access, &path, req.dry_run)
        });
    }
    if let Some(path) = req.mirror {
        file.mirror = Some(Box::new(mirror::Mirror::pending(path)));
    }
    if status {
        return file.status(&access, "status");
    }
    // Discover missing access to the executable before modifying W or J.
    provenance::writer()?;
    crate::memory::with_target(req.memory, || {
        reportln!(
            "experimental=true isolated=true memory_target_bytes={}",
            crate::Memory::automatic()?.bytes
        )?;
        live::execute(file, access, &req.action, req.start, None)
    })
}

pub fn converter_main() -> ExitCode {
    if crate::device::block_output() {
        return ExitCode::FAILURE;
    }
    let args: Vec<_> = env::args_os().skip(1).collect();
    #[cfg(e4gr_v6)]
    let (v6_mode, args) = if args.first().is_some_and(|v| v == "v6") {
        (true, args.into_iter().skip(1).collect::<Vec<_>>())
    } else {
        (false, args)
    };
    if args.len() == 1 && args[0] == "--version" {
        return match provenance::writer()
            .and_then(|(v, id)| reportln!("ext4-group-convert {v} build_id={}", binding::hex(&id)))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                let _ = writeln!(std::io::stderr().lock(), "{e}");
                ExitCode::FAILURE
            }
        };
    }
    if args.len() == 1 && args.first().is_some_and(|a| a == "--help") {
        #[cfg(e4gr_v6)]
        if v6_mode {
            return if reportln!("{}", v6::USAGE).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        #[cfg(e4gr_v6)]
        if reportln!("Experimental v6 device commands: ext4-group-convert v6 --help").is_err() {
            return ExitCode::FAILURE;
        }
        return if reportln!("{DEVICE_USAGE}{USAGE}").is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    #[cfg(e4gr_v6)]
    if v6_mode
        && args.iter().any(|a| {
            a.to_str().is_some_and(|s| {
                matches!(
                    s.split('=').next(),
                    Some("--map-memory-mib" | "--inspect-binding")
                )
            })
        })
    {
        let _ = writeln!(std::io::stderr().lock(), "unsupported v6 option");
        return ExitCode::from(2);
    }
    #[cfg(not(e4gr_v6))]
    let v6_mode = false;
    let req = match parse(args.into_iter(), v6_mode) {
        Ok(r) => r,
        Err(e) => {
            #[cfg(e4gr_v6)]
            if v6_mode {
                let _ = writeln!(std::io::stderr().lock(), "{e}\n{}", v6::USAGE);
                return ExitCode::from(2);
            }
            let _ = writeln!(std::io::stderr().lock(), "{e}\n{DEVICE_USAGE}{USAGE}");
            return ExitCode::from(2);
        }
    };
    // A redirected diagnostic stream must not itself mutate the image.
    for path in std::iter::once(&req.path)
        .chain(req.mirror.iter())
        .chain(req.receipt_file.iter())
    {
        let Ok(m) = fs::metadata(path) else { continue };
        for fd in [1, 2] {
            if fs::metadata(format!("/proc/self/fd/{fd}"))
                .is_ok_and(|s| s.dev() == m.dev() && s.ino() == m.ino())
            {
                return ExitCode::FAILURE;
            }
        }
    }
    let mode = req.progress;
    let display = if req.action == "status" {
        meter::Mode::Off
    } else {
        mode
    };
    let result = meter::run(display, || {
        #[cfg(e4gr_v6)]
        if v6_mode {
            return crate::memory::with_target(req.memory, || {
                v6::Request {
                    selection: req.device.ok_or("v6 requires --device")?,
                    path: req.path,
                    action: req.action,
                    op: req.op,
                    command: req.command,
                    mirror: req.mirror,
                    repair_preview: req.dry_run,
                    receipt: req.receipt,
                    receipt_file: req.receipt_file,
                    verify: req.start.verify,
                    excluded: req.start.excluded,
                }
                .run()
            });
        }
        run(req)?;
        #[cfg(not(test))]
        crate::output::check_progress()?;
        Ok(())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            mode.error(&format!("converter stopped: {e}"));
            ExitCode::FAILURE
        }
    }
}
