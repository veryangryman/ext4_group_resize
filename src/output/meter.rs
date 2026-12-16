// SPDX-License-Identifier: GPL-2.0-only
//! Progress belongs to one invocation. Only the executor updates counters.
//! The timer sees numbers and static phase names, never the image or journal.
use super::{Result, direct_stderr};
use crate::geometry::BLOCK;
use std::{
    cell::RefCell,
    io::{IsTerminal, Write},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Mode {
    Terminal,
    Plain,
    Json,
    Off,
}

impl Mode {
    pub fn auto() -> Self {
        if std::io::stderr().is_terminal() {
            Self::Terminal
        } else {
            Self::Plain
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "auto" => Ok(Self::auto()),
            "plain" => Ok(Self::Plain),
            "json" => Ok(Self::Json),
            "off" => Ok(Self::Off),
            _ => Err("expected --progress=auto|plain|json|off".into()),
        }
    }

    pub fn error(self, message: &str) {
        let mut err = std::io::stderr().lock();
        if self == Self::Json {
            let mut escaped = String::new();
            for c in message.chars() {
                match c {
                    '"' => escaped.push_str("\\\""),
                    '\\' => escaped.push_str("\\\\"),
                    '\0'..='\x1f' => escaped.push_str(&format!("\\u{:04x}", c as u32)),
                    _ => escaped.push(c),
                }
            }
            let _ = writeln!(err, r#"{{"event":"error","message":"{escaped}"}}"#);
        } else {
            let _ = writeln!(err, "{message}");
        }
    }
}

fn clock(seconds: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

struct Stage {
    name: &'static str,
    since: Instant,
    start: usize,
    done: usize,
    total: usize, // zero denotes an indeterminate stage
}

impl Stage {
    fn render(&self, mode: Mode, event: &str, elapsed: Duration, command: Duration) -> String {
        let secs = elapsed.as_secs_f64();
        let overall = command.as_secs_f64();
        let done = self.done;
        let total = self.total;
        let phase = self.name;
        // Only count work performed by this process. Never round a partial
        // stage up to 100%, even with millions of blocks.
        let tenths = (done as u128 * 1000).checked_div(total as u128);
        let percent = tenths.map(|n| format!("{}.{}", n / 10, n % 10));
        let rate = (done > self.start && secs > 0.0).then(|| (done - self.start) as f64 / secs);
        let speed = rate.map(|r| format!("{:.3}", r * BLOCK as f64 / 1048576.0));
        let eta = rate.map(|r| ((total - done) as f64 / r).ceil() as u64);
        let (speed, percent) = (speed.as_deref(), percent.as_deref());
        match mode {
            Mode::Json => {
                let (done, total) = if total == 0 {
                    ("null".into(), "null".into())
                } else {
                    (done.to_string(), total.to_string())
                };
                let percent = percent.unwrap_or("null");
                let speed = speed.unwrap_or("null");
                let eta = eta.map_or_else(|| "null".into(), |s| s.to_string());
                format!(
                    r#"{{"event":"{event}","phase":"{phase}","blocks":{done},"total_blocks":{total},"percent":{percent},"mib_per_s":{speed},"elapsed_s":{secs:.3},"command_s":{overall:.3},"eta_s":{eta}}}"#
                )
            }
            Mode::Plain => {
                let mut line = format!(
                    "progress event={event} phase={phase} elapsed_s={secs:.3} command_s={overall:.3}"
                );
                if let Some(p) = percent {
                    line.push_str(&format!(" blocks={done}/{total} percent={p}"));
                }
                if let (Some(speed), Some(eta)) = (speed, eta) {
                    line.push_str(&format!(" mib_per_s={speed} eta_s={eta}"));
                }
                line
            }
            Mode::Terminal => {
                if event == "finished" {
                    return format!("{phase}  command finished in {}", clock(command.as_secs()));
                }
                let time = clock(elapsed.as_secs());
                if let (Some(n), Some(p)) = (tenths, percent) {
                    let filled = (n / 100) as usize;
                    let bar = format!("{}{}", "#".repeat(filled), "-".repeat(10 - filled));
                    let speed = speed.unwrap_or("--");
                    let eta = eta.map_or_else(|| "--:--:--".into(), clock);
                    let line = format!(
                        "{phase} [{bar}] {p}% {done}/{total} {speed} MiB/s {time} ETA {eta}"
                    );
                    if line.len() < 80 {
                        line
                    } else {
                        format!("{phase} [{bar}] {p}% {speed} MiB/s {time} ETA {eta}")
                    }
                } else {
                    format!("{phase}  {time}  {event}")
                }
            }
            Mode::Off => unreachable!(),
        }
    }
}

struct Display {
    mode: Mode,
    started: Instant,
    stage: Stage,
    error: Option<String>,
    inline: bool,
}

impl Display {
    fn write(&mut self, text: &str) -> Result<()> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let result = direct_stderr()?
            .write_all(text.as_bytes())
            .map_err(|e| format!("stderr: {e}"));
        if let Err(error) = &result {
            self.error = Some(error.clone());
        }
        result
    }

    fn emit(&mut self, event: &str) -> Result<()> {
        let now = Instant::now();
        let line = self
            .stage
            .render(self.mode, event, now - self.stage.since, now - self.started);
        if self.mode == Mode::Terminal {
            self.inline = matches!(event, "start" | "update");
            let end = if self.inline { "" } else { "\n" };
            self.write(&format!("\r\x1b[2K{line}{end}"))
        } else {
            self.write(&format!("{line}\n"))
        }
    }

    fn newline(&mut self) -> Result<()> {
        if self.inline {
            self.inline = false;
            self.write("\n")?;
        }
        Ok(())
    }
}

thread_local! {
    static ACTIVE: RefCell<Option<Arc<Mutex<Display>>>> = const { RefCell::new(None) };
}

fn with_display(f: impl FnOnce(&mut Display) -> Result<()>) -> Result<()> {
    ACTIVE.with_borrow(|active| match active {
        None => Ok(()),
        Some(display) => f(&mut display.lock().unwrap()),
    })
}

pub fn interrupt() -> Result<()> {
    with_display(Display::newline)
}

pub fn check() -> Result<()> {
    with_display(|d| match &d.error {
        Some(e) => Err(e.clone()),
        None => Ok(()),
    })
}

pub fn phase(name: &'static str) -> Result<()> {
    blocks(name, 0, 0)
}

pub fn blocks(name: &'static str, start: usize, total: usize) -> Result<()> {
    with_display(|d| {
        d.newline()?;
        d.stage = Stage {
            name,
            since: Instant::now(),
            start,
            done: start,
            total,
        };
        d.emit("start")
    })
}

pub fn advance(count: usize) -> Result<()> {
    with_display(|d| {
        d.stage.done = d
            .stage
            .done
            .checked_add(count)
            .filter(|&n| n <= d.stage.total)
            .ok_or("invalid progress counter")?;
        if d.stage.done == d.stage.total && count != 0 {
            d.emit("complete")?;
        }
        Ok(())
    })
}

// A heartbeat also covers long calls into libext2fs and e2fsck. Dropping
// the sender wakes the thread immediately, even for very short commands.
pub fn run(mode: Mode, execute: impl FnOnce() -> Result<()>) -> Result<()> {
    if mode == Mode::Off {
        return execute();
    }
    let interval = if mode == Mode::Terminal {
        Duration::from_millis(250)
    } else {
        Duration::from_secs(10)
    };
    let started = Instant::now();
    let display = Arc::new(Mutex::new(Display {
        mode,
        started,
        stage: Stage {
            name: "opening",
            since: started,
            start: 0,
            done: 0,
            total: 0,
        },
        error: None,
        inline: false,
    }));
    display.lock().unwrap().emit("start")?;
    let (stop, timer) = mpsc::channel::<()>();
    let observer = display.clone();
    let worker = thread::Builder::new()
        .name("progress".into())
        .spawn(move || {
            while timer.recv_timeout(interval) == Err(mpsc::RecvTimeoutError::Timeout) {
                let mut d = observer.lock().unwrap();
                if (d.stage.total == 0 || d.stage.done < d.stage.total) && d.emit("update").is_err()
                {
                    break;
                }
            }
        })
        .map_err(|e| format!("progress timer: {e}"))?;
    ACTIVE.set(Some(display.clone()));
    let result = execute();
    ACTIVE.take();
    drop(stop);
    worker.join().map_err(|_| "progress timer failed")?;
    let mut d = display.lock().unwrap();
    d.newline()?;
    result?;
    d.emit("finished")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resumed_rate_counts_only_new_blocks() {
        let stage = Stage {
            name: "rollback",
            since: Instant::now(),
            start: 512,
            done: 768,
            total: 1024,
        };
        let line = stage.render(
            Mode::Json,
            "update",
            Duration::from_secs(2),
            Duration::from_secs(15),
        );
        assert!(line.contains(r#""percent":75.0,"mib_per_s":0.500"#));
        assert!(line.contains(r#""elapsed_s":2.000,"command_s":15.000,"eta_s":2"#));
        let line = stage.render(
            Mode::Terminal,
            "update",
            Duration::from_secs(2),
            Duration::from_secs(15),
        );
        assert!(line.contains("[#######---] 75.0% 768/1024 0.500 MiB/s 00:00:02 ETA 00:00:02"));
    }

    #[test]
    fn no_premature_completion_or_invented_estimates() {
        let mut stage = Stage {
            name: "apply",
            since: Instant::now(),
            start: 2_182_211,
            done: 2_182_211,
            total: 2_182_212,
        };
        let elapsed = Duration::from_secs(1);
        let line = stage.render(Mode::Json, "start", elapsed, elapsed);
        assert!(line.contains(r#""percent":99.9,"mib_per_s":null"#));
        assert!(line.contains(r#""eta_s":null"#));
        stage.done += 1;
        let line = stage.render(Mode::Plain, "complete", Duration::ZERO, elapsed);
        assert!(line.contains("percent=100.0") && !line.contains("eta_s"));
        assert_eq!(clock(360061), "100:01:01");
    }
}
