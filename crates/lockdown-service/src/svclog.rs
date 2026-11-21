//! The Windows service log file (`DATA_DIR\service.log`): one line per stderr line, each
//! with an IST time stamp in front, and a size cap (service finding 7, 22 Nov 2026). When
//! the next line would take the file past the cap, the file moves to `service.log.1` (the
//! older `.1` goes) and a new file starts, so the two files together stay under twice the cap.
//!
//! The stamp reads the PC clock. It is a label for a person reading the log only; nothing
//! in enforcement reads it (R25).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use lockdown_core::ist::ist_parts;
use lockdown_core::model::Millis;

/// A log file that moves to `<name>.1` when it would pass `max` bytes. Every error is
/// swallowed: logging never stops the service.
pub struct RotatingLog {
    path: PathBuf,
    max: u64,
    file: Option<File>,
    size: u64,
}

impl RotatingLog {
    /// Open `path` for appending; a file already past `max` moves to `.1` first.
    pub fn open(path: &Path, max: u64) -> RotatingLog {
        let mut log = RotatingLog {
            path: path.to_path_buf(),
            max,
            file: None,
            size: 0,
        };
        log.reopen(false);
        if log.size > max {
            log.reopen(true);
        }
        log
    }

    /// The older file, `<name>.1`.
    pub fn old_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_os_string();
        name.push(".1");
        PathBuf::from(name)
    }

    /// Write one line: `<stamp> <text>\n`. `text` loses its own line ending.
    pub fn write_line(&mut self, now: Millis, text: &str) {
        let line = format!("{} {}\n", stamp(now), text.trim_end_matches(['\r', '\n']));
        let len = line.len() as u64;
        if self.size > 0 && self.size + len > self.max {
            self.reopen(true);
        }
        if let Some(file) = self.file.as_mut() {
            if file.write_all(line.as_bytes()).is_ok() {
                self.size += len;
            }
        }
    }

    /// Open the file again; `rotate` first moves the current file to `.1`.
    fn reopen(&mut self, rotate: bool) {
        self.file = None;
        if rotate {
            let old = self.old_path();
            let _ = fs::remove_file(&old);
            let _ = fs::rename(&self.path, &old);
        }
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .ok();
        self.size = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
    }
}

/// `2026-11-22 14:03:05 IST` for an instant in ms since the epoch.
pub fn stamp(t: Millis) -> String {
    let (y, mo, d, _, tod) = ist_parts(t);
    let secs = tod / 1000;
    format!(
        "{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02} IST",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// The PC clock in ms since the epoch, for the stamp only.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn pc_now() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as Millis)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-22 08:33:05 UTC = 14:03:05 IST.
    const T: Millis = 1_795_336_385_000;

    #[test]
    fn svclog_stamp_is_ist() {
        assert_eq!(stamp(T), "2026-11-22 14:03:05 IST");
        assert_eq!(stamp(0), "1970-01-01 05:30:00 IST");
    }

    #[test]
    fn svclog_lines_carry_the_stamp() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let path = tmp.path().join("service.log");
        let mut log = RotatingLog::open(&path, 1 << 20);
        log.write_line(T, "[lockdownd] service start\n");
        log.write_line(T + 1000, "second\r\n");
        let text = fs::read_to_string(&path).expect("log read");
        assert_eq!(
            text,
            "2026-11-22 14:03:05 IST [lockdownd] service start\n\
             2026-11-22 14:03:06 IST second\n"
        );
    }

    #[test]
    fn svclog_rotates_at_the_cap() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let path = tmp.path().join("service.log");
        let max = 1000;
        let mut log = RotatingLog::open(&path, max);
        let old = log.old_path();
        // 100 lines of about 84 bytes: about 8 KB written, never more than the cap per file.
        for i in 0..100 {
            log.write_line(T, &format!("line {i:03} {}", "x".repeat(50)));
            let now = fs::metadata(&path).expect("log exists").len();
            assert!(
                now <= max,
                "service.log grew to {now} bytes past the cap {max}"
            );
        }
        let old_len = fs::metadata(&old).expect("service.log.1 exists").len();
        assert!(old_len <= max);
        let newest = fs::read_to_string(&path).expect("log read");
        assert!(newest.ends_with(&format!("line 099 {}\n", "x".repeat(50))));
        // Only the two files exist: nothing else piles up.
        assert_eq!(fs::read_dir(tmp.path()).expect("dir").count(), 2);
    }

    #[test]
    fn svclog_open_moves_a_file_past_the_cap() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let path = tmp.path().join("service.log");
        fs::write(&path, vec![b'a'; 2000]).expect("big log");
        let mut log = RotatingLog::open(&path, 1000);
        log.write_line(T, "fresh");
        assert_eq!(
            fs::read_to_string(&path).expect("log read"),
            "2026-11-22 14:03:05 IST fresh\n"
        );
        assert_eq!(fs::metadata(log.old_path()).expect("old").len(), 2000);
    }
}
