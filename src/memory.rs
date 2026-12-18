// SPDX-License-Identifier: GPL-2.0-only
//! Runtime policy only. Neither host RAM nor a user's override belongs in a plan.
use crate::Result;

#[derive(Clone, Copy)]
pub(crate) struct Memory {
    pub bytes: usize,
}

#[cfg(any(test, feature = "converter"))]
thread_local! {
    static TARGET: std::cell::Cell<Option<Memory>> = const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "converter"))]
pub(crate) fn with_target<T>(target: Option<Memory>, run: impl FnOnce() -> Result<T>) -> Result<T> {
    let old = TARGET.replace(target);
    let result = run();
    TARGET.set(old);
    result
}

impl Memory {
    pub const INDEX_BYTES_PER_GIB: usize = Self { bytes: 1 << 30 }.indexes(None);

    pub fn gib(value: &str) -> Result<Self> {
        value
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_mul(1 << 30))
            .filter(|&bytes| bytes > 0)
            .map(|bytes| Self { bytes })
            .ok_or_else(|| "invalid --memory-gib (expected a positive whole number of GiB)".into())
    }

    fn half_total(info: &str) -> Option<Self> {
        let mut fields = info
            .lines()
            .find_map(|line| line.strip_prefix("MemTotal:"))?
            .split_whitespace();
        // MemTotal is reported in KiB. Preserve sub-GiB precision.
        let bytes = fields.next()?.parse::<usize>().ok()?.checked_mul(512)?;
        (bytes > 0 && fields.next()? == "kB" && fields.next().is_none()).then_some(Self { bytes })
    }

    pub fn automatic() -> Result<Self> {
        #[cfg(any(test, feature = "converter"))]
        if let Some(target) = TARGET.get() {
            return Ok(target);
        }
        let info = std::fs::read_to_string("/proc/meminfo")
            .map_err(|e| format!("cannot read /proc/meminfo: {e}, specify --memory-gib"))?;
        Self::half_total(&info)
            .ok_or_else(|| "invalid MemTotal in /proc/meminfo, specify --memory-gib".into())
    }

    pub const fn indexes(self, cap: Option<usize>) -> usize {
        // Leave one quarter for libext2fs, geometry, buffers and allocator overhead.
        let available = self.bytes - self.bytes.div_ceil(4);
        match cap {
            Some(limit) if limit < available => limit,
            _ => available,
        }
    }

    // Shrinking a saved sorting buffer would change merge checkpoints.
    #[cfg(any(test, feature = "converter"))]
    pub(crate) fn check_map_budget(self, mib: usize) -> Result<()> {
        let available = self.indexes(None);
        if mib > available >> 20 {
            return Err(format!(
                "map budget exceeds index allowance: map_memory_mib={mib} index_limit_bytes={available}, increase --memory-gib"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_map_budget_must_fit_without_clipping() {
        let small = Memory { bytes: 64 << 20 };
        assert!(small.check_map_budget(48).is_ok());
        assert!(small.check_map_budget(49).is_err());
        assert!(Memory::gib("1").unwrap().check_map_budget(64).is_ok());
    }

    #[test]
    fn auto_tracks_total_not_free() {
        for gib in [32, 64, 128] {
            let info = format!(
                "MemFree: 123 kB\nMemTotal:  {} kB\nMemAvailable: 42 kB",
                gib << 20
            );
            let auto = Memory::half_total(&info).unwrap();
            let manual = Memory::gib(&(gib / 2).to_string()).unwrap();
            assert_eq!(auto.bytes, manual.bytes);
            assert_eq!(auto.indexes(None), (gib as usize * 3) << 27);
            assert_eq!(auto.indexes(Some(1 << 20)), 1 << 20);
        }
        assert_eq!(
            Memory::half_total("MemTotal: 1025 kB").unwrap().bytes,
            1025 * 512
        );
        for info in [
            "",
            "MemTotal: 0 kB",
            "MemTotal: 5 MB",
            "MemTotal: 5",
            "MemTotal: 18446744073709551615 kB",
        ] {
            assert!(Memory::half_total(info).is_none());
        }
        for value in ["0", "-1", "2.5", "18446744073709551615"] {
            assert!(Memory::gib(value).is_err());
        }
    }
}
