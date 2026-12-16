// SPDX-License-Identifier: GPL-2.0-only
//! Fallible CLI output. Rust's standard streams can silently discard EBADF.
//! Duplicate the descriptors once so File reports the actual write errors.
use crate::Result;
#[cfg(any(test, feature = "converter"))]
#[cfg_attr(test, allow(dead_code))]
pub(crate) mod meter;
use std::{
    cell::RefCell,
    fmt,
    fs::File,
    io::{self, Seek, Write},
    os::fd::AsFd,
    sync::LazyLock,
};

// The converter runs the same planner as the standalone analyzer. Only
// an active progress display consumes these phase boundaries.
pub(crate) fn plan_phase(name: &'static str) -> Result<()> {
    #[cfg(feature = "converter")]
    meter::phase(name)?;
    #[cfg(not(feature = "converter"))]
    let _ = name;
    Ok(())
}

pub fn error(e: io::Error) -> String {
    format!("stdout: {e}")
}

fn direct_stdout() -> Result<&'static File> {
    static OUT: LazyLock<io::Result<File>> =
        LazyLock::new(|| io::stdout().as_fd().try_clone_to_owned().map(File::from));
    OUT.as_ref().map_err(|e| format!("stdout: {e}"))
}

fn direct_stderr() -> Result<&'static File> {
    static ERR: LazyLock<io::Result<File>> =
        LazyLock::new(|| io::stderr().as_fd().try_clone_to_owned().map(File::from));
    ERR.as_ref().map_err(|e| format!("stderr: {e}"))
}

// A candidate can stop fitting while we are already streaming its maps.
// Keep only one pass on anonymous files. The initial S=0 probe is discarded.
pub struct Staged {
    out: Option<File>,
    err: Option<File>,
}
thread_local! {
    static STAGED: RefCell<Option<Staged>> = const { RefCell::new(None) };
}

pub fn stage<T>(dir: &File, discard: bool, run: impl FnOnce() -> Result<T>) -> Result<(T, Staged)> {
    let open = || {
        if discard {
            Ok(None)
        } else {
            crate::ffi::temporary(dir).map(Some)
        }
    };
    let pending = Staged {
        out: open()?,
        err: open()?,
    };
    redirect(pending, run)
}

// A named archive report uses the same streams as normal CLI output.
// It never runs the anonymous two-pass --scratch-blocks=auto mode.
pub fn capture(out: File, err: File, run: impl FnOnce() -> Result<()>) -> Result<()> {
    redirect(
        Staged {
            out: Some(out),
            err: Some(err),
        },
        run,
    )
    .map(|_| ())
}

fn redirect<T>(pending: Staged, run: impl FnOnce() -> Result<T>) -> Result<(T, Staged)> {
    assert!(STAGED.replace(Some(pending)).is_none());
    let result = run();
    let pending = STAGED.take().unwrap();
    Ok((result?, pending))
}

impl Staged {
    pub fn publish(self) -> Result<()> {
        fn send(mut from: File, mut to: &File) -> io::Result<()> {
            let len = from.stream_position()?;
            from.rewind()?;
            if io::copy(&mut from, &mut to)? != len {
                return Err(io::Error::other("short staged report"));
            }
            Ok(())
        }
        let out = self.out.ok_or("missing staged output")?;
        let mut err = self.err.ok_or("missing staged statistics")?;
        if err.stream_position().map_err(|e| e.to_string())? != 0 {
            send(err, direct_stderr()?).map_err(|e| format!("stderr: {e}"))?;
        }
        send(out, direct_stdout()?).map_err(error)
    }
}

struct Stream {
    direct: &'static File,
    stats: bool,
}
impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        STAGED.with_borrow(|active| match active {
            None => self.direct.write(bytes),
            Some(files) => match if self.stats { &files.err } else { &files.out } {
                Some(file) => (&*file).write(bytes),
                None => Ok(bytes.len()),
            },
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn stdout() -> Result<impl Write> {
    Ok(Stream {
        direct: direct_stdout()?,
        stats: false,
    })
}

// Only short summaries use this path. Maps use a bounded BufWriter over
// the same descriptor and must flush it before the next summary.
pub fn line(args: fmt::Arguments<'_>) -> Result<()> {
    #[cfg(all(feature = "converter", not(test)))]
    meter::interrupt()?;
    stdout()?
        .write_all(format!("{args}\n").as_bytes())
        .map_err(error)
}

pub fn stats(args: fmt::Arguments<'_>) -> Result<()> {
    Stream {
        direct: direct_stderr()?,
        stats: true,
    }
    .write_all(format!("{args}\n").as_bytes())
    .map_err(|e| format!("stderr: {e}"))
}

#[cfg(all(feature = "converter", not(test)))]
thread_local! {
    static PROGRESS_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

#[cfg(all(feature = "converter", not(test)))]
pub(crate) fn progress(args: fmt::Arguments<'_>) {
    PROGRESS_ERROR.with_borrow_mut(|error| {
        if error.is_none() {
            *error = line(args).err();
        }
    });
}

#[cfg(all(feature = "converter", not(test)))]
pub(crate) fn check_progress() -> Result<()> {
    meter::check()?;
    PROGRESS_ERROR.with_borrow(|error| match error {
        Some(message) => Err(message.clone()),
        None => Ok(()),
    })
}

macro_rules! reportln {
    ($($arg:tt)*) => { $crate::output::line(format_args!($($arg)*)) };
}
