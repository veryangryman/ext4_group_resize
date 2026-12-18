// SPDX-License-Identifier: GPL-2.0-only
//! Archive report preset. The analyzer runs in-process on the original source.
mod cost;
use crate::{Memory, Options, Result, ffi, manifest, output};
use std::{
    fs::{self, File},
    io::{self, BufReader, Seek, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

fn error(e: io::Error) -> String {
    format!("archive report: {e}")
}

fn create(dir: &Path, name: &str) -> Result<File> {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(name))
        .map_err(error)
}

fn memory(value: Option<Memory>) -> Result<Memory> {
    value.map_or_else(Memory::automatic, Ok)
}

pub(super) fn index_cost(path: &Path, budget: Option<Memory>) -> Result<()> {
    let limit = memory(budget)?.indexes(None);
    let mut out = output::stdout()?;
    if path == Path::new("-") {
        cost::summarize(io::stdin().lock(), &mut out, Some(limit), None)
    } else {
        if !path.is_file() {
            return Err("--index-cost requires a regular report file or -".into());
        }
        cost::summarize(
            BufReader::new(File::open(path).map_err(error)?),
            &mut out,
            Some(limit),
            None,
        )
    }
}

pub(super) fn report(parent: &Path, mut opts: Options) -> Result<()> {
    // Pin the checked directory so a changed path cannot redirect the files
    // or the external indexes onto the source volume.
    let root = ffi::index_dir(parent)?;
    if opts.device.is_some() {
        let node = fs::symlink_metadata(&opts.image).map_err(error)?;
        if !node.file_type().is_block_device() {
            return Err("expected a block node, not an alias".into());
        }
        if node.rdev() == root.metadata().map_err(error)?.dev() {
            return Err("work directory on source device".into());
        }
    } else if !opts.image.is_file() {
        return Err("expected a regular image".into());
    }
    let name = format!(
        "ext4-report-{:032x}",
        u128::from_le_bytes(manifest::seed()?)
    );
    let display = parent.join(&name);
    let dir = Path::new(&format!("/proc/self/fd/{}", root.as_raw_fd())).join(name);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(error)?;
    let handle = ffi::index_dir(&dir)?;
    let dir = std::path::PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
    reportln!("Каталог отчёта {}", display.display())?;
    let mut raw = create(&dir, "report.partial")?;
    let mut stats = create(&dir, "stats.txt")?;
    let mut limit = None;
    let ipgs = opts.ipgs.clone();
    if opts.mounted {
        reportln!(
            "Предварительная оценка на смонтированной ext4. Состояние может меняться во время чтения."
        )?;
    } else if !opts.geometry_only {
        opts.full = true;
        opts.request_stage("--write-set");
        opts.index_dir = Some(dir.clone());
        if let Some(bytes) = ffi::available_bytes(&handle) {
            reportln!(
                "Под временные индексы доступно {:.1} ГиБ",
                bytes as f64 / (1u64 << 30) as f64
            )?;
        }
        // The converter allowance is independent of the 64 MiB external sort cap.
        limit = Some(memory(opts.memory)?.indexes(None));
    }
    let result = output::capture(
        raw.try_clone().map_err(error)?,
        stats.try_clone().map_err(error)?,
        || crate::run(opts),
    );
    if let Err(reason) = result {
        writeln!(stats, "analysis failed: {reason}").map_err(error)?;
        return Err(reason);
    }
    raw.sync_all().map_err(error)?;
    stats.sync_all().map_err(error)?;
    fs::rename(dir.join("report.partial"), dir.join("report.txt")).map_err(error)?;
    raw.rewind().map_err(error)?;
    let mut summary = create(&dir, "summary.partial")?;
    if let Err(reason) = cost::summarize(BufReader::new(raw), &mut summary, limit, Some(&ipgs)) {
        writeln!(stats, "summary failed: {reason}").map_err(error)?;
        return Err(reason);
    }
    summary.sync_all().map_err(error)?;
    fs::rename(dir.join("summary.partial"), dir.join("summary.txt")).map_err(error)?;
    reportln!("Готово. Сводка в {}", display.join("summary.txt").display())
}
