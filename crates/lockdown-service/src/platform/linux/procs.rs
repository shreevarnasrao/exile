//! Linux process layer on /proc and libc (R12, R30, R39). The core decides; this module only
//! reports what runs and stops it with SIGKILL.
//
// Nothing constructs LinuxPlatform until the enforcer loop wires `run()`; the Platform trait in
// src/platform/api.rs then warns the same way, and that file belongs to another task.
#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use lockdown_core::{Os, ProcessInfo};
use sha2::{Digest, Sha256};

use super::super::api::Platform;

const PROC_DIR: &str = "/proc";
/// The one Chrome install a Linux build ships (R44).
const CHROME_BIN: &str = "/opt/google/chrome/chrome";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// Cache key of a SHA-256: (path, size, mtime seconds, mtime nanoseconds) (R38).
type ShaKey = (String, u64, i64, i64);

/// Linux side of the `Platform` trait. Production runs as root, so every uid's exe link is
/// readable; a test user sees only its own processes.
///
/// Wired into `run()` by the enforcer task; the unit tests below construct it until then.
#[derive(Default)]
pub struct LinuxPlatform {
    sha_cache: HashMap<ShaKey, String>,
}

impl LinuxPlatform {
    /// SHA-256 of the file at `path`, cached by (path, size, mtime) so the second snapshot
    /// does not read bytes again (R38).
    fn cached_sha256(&mut self, path: &Path) -> Option<String> {
        let meta = fs::metadata(path).ok()?;
        let key: ShaKey = (
            path.to_string_lossy().into_owned(),
            meta.size(),
            meta.mtime(),
            meta.mtime_nsec(),
        );
        if let Some(hash) = self.sha_cache.get(&key) {
            return Some(hash.clone());
        }
        let hash = sha256_file(path)?;
        self.sha_cache.insert(key, hash.clone());
        Some(hash)
    }

    /// One process row. None when /proc/<pid>/exe cannot be read: kernel threads have no exe,
    /// and without root the kernel hides other users' exe links (R39).
    fn one_process(&mut self, pid: u32) -> Option<ProcessInfo> {
        let exe = fs::read_link(status_path(pid, "exe")).ok()?;
        let path = exe.to_string_lossy().into_owned();
        let name = exe
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let (ppid, uid) = read_status(pid);
        let cmdline: Vec<String> = fs::read(status_path(pid, "cmdline"))
            .map(|raw| {
                raw.split(|&byte| byte == 0)
                    .filter(|arg| !arg.is_empty())
                    .map(|arg| String::from_utf8_lossy(arg).into_owned())
                    .collect()
            })
            .unwrap_or_default();
        let file_stat = fs::metadata(&path).ok();
        let file_user_writable = file_stat.as_ref().is_some_and(|meta| {
            (meta.uid() == uid && meta.mode() & 0o200 != 0) || meta.mode() & 0o022 != 0
        });
        let sha256 = self.cached_sha256(&exe);
        Some(ProcessInfo {
            pid,
            ppid,
            path,
            name,
            original_filename: None,
            product_name: None,
            sha256,
            session: u32::from(uid >= 1000),
            has_window: false, // v1 sees no windows, so minimize must fall through to kill (R12)
            file_user_writable,
            cmdline,
        })
    }
}

/// (PPid, real Uid) from /proc/<pid>/status. 0 for a field the file does not give.
fn read_status(pid: u32) -> (u32, u32) {
    let text = match fs::read_to_string(status_path(pid, "status")) {
        Ok(text) => text,
        Err(_) => return (0, 0),
    };
    let mut ppid = 0;
    let mut uid = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest
                .split_whitespace()
                .next()
                .and_then(|field| field.parse().ok())
                .unwrap_or(0);
        }
    }
    (ppid, uid)
}

/// SHA-256 of the file in 128 KiB blocks; Chrome is about 200 MB, so it never sits in RAM (R38).
fn sha256_file(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut reader = io::BufReader::with_capacity(128 * 1024, file);
    let mut hasher = Sha256::new();
    let mut block = [0u8; 128 * 1024];
    loop {
        let read = reader.read(&mut block).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&block[..read]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Milliseconds of `clock`; 0 when the kernel does not supply it.
fn clock_ms(clock: libc::clockid_t) -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes only into the timespec on our stack.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return 0;
    }
    ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000
}

impl Platform for LinuxPlatform {
    fn os(&self) -> Os {
        Os::Linux
    }

    fn snapshot(&mut self) -> Vec<ProcessInfo> {
        let mut rows = Vec::new();
        let Ok(dir) = fs::read_dir(PROC_DIR) else {
            return rows;
        };
        for entry in dir.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if let Some(row) = self.one_process(pid) {
                rows.push(row);
            }
        }
        rows
    }

    fn minimize(&mut self, _pid: u32) -> bool {
        false // no windows in v1, so the engine closes instead (R12)
    }

    fn kill(&mut self, pid: u32) -> bool {
        // pid 0 or a value that turns negative as pid_t would signal a process group; pid 1 is init.
        if pid <= 1 || pid > i32::MAX as u32 {
            return false;
        }
        // SAFETY: kill only sends a signal to the given pid.
        let sent = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        sent == 0
    }

    /// CLOCK_BOOTTIME counts sleep and hibernate, as R24 wants. Old kernels that lack it fall
    /// back to CLOCK_MONOTONIC, which undercounts only sleep time.
    fn mono_ms(&self) -> i64 {
        let boot = clock_ms(libc::CLOCK_BOOTTIME);
        if boot > 0 {
            boot
        } else {
            clock_ms(libc::CLOCK_MONOTONIC)
        }
    }

    fn boot_id(&self) -> String {
        fs::read_to_string(BOOT_ID)
            .unwrap_or_default()
            .trim()
            .to_owned()
    }

    fn chrome_hashes(&mut self) -> Vec<String> {
        self.cached_sha256(Path::new(CHROME_BIN))
            .into_iter()
            .collect()
    }
}

/// One /proc/<pid> file path.
fn status_path(pid: u32, leaf: &str) -> PathBuf {
    Path::new(PROC_DIR).join(pid.to_string()).join(leaf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::parent_id;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    fn sleep_bin() -> PathBuf {
        if Path::new("/bin/sleep").is_file() {
            PathBuf::from("/bin/sleep")
        } else {
            PathBuf::from("/usr/bin/sleep")
        }
    }

    fn spawn_sleep(bin: &Path) -> Child {
        Command::new(bin)
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning sleep works on the test machine")
    }

    fn find_process(platform: &mut LinuxPlatform, pid: u32) -> Option<ProcessInfo> {
        for _ in 0..20 {
            if let Some(row) = platform.snapshot().into_iter().find(|row| row.pid == pid) {
                return Some(row);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    /// The real uid from /proc, parsed here apart from the implementation under test.
    fn real_uid(pid: u32) -> u32 {
        let text = fs::read_to_string(status_path(pid, "status")).expect("status went away");
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                return rest
                    .split_whitespace()
                    .next()
                    .and_then(|field| field.parse().ok())
                    .unwrap_or(0);
            }
        }
        0
    }

    #[test]
    fn r39_snapshot_contains_test_process() {
        let mut platform = LinuxPlatform::default();
        assert_eq!(platform.os(), Os::Linux);
        let me = std::process::id();
        let row = find_process(&mut platform, me).expect("the test must see itself in /proc");
        let exe = std::env::current_exe().expect("current_exe resolves on Linux");
        assert_eq!(Path::new(&row.path), exe.as_path());
        let expected_name = exe.file_name().unwrap_or_default().to_string_lossy();
        assert_eq!(row.name, expected_name);
        assert_eq!(row.ppid, parent_id());
        assert_eq!(row.original_filename, None);
        assert_eq!(row.product_name, None);
        assert_eq!(row.session, u32::from(real_uid(me) >= 1000));
        assert!(!row.cmdline.is_empty());
    }

    #[test]
    fn r12_kill_stops_child() {
        let mut platform = LinuxPlatform::default();
        let mut child = spawn_sleep(&sleep_bin());
        let row = find_process(&mut platform, child.id())
            .expect("a spawned child must appear in the snapshot");
        assert!(!row.has_window);
        // Minimize has no window to touch, so a block must fall through to close (R12).
        assert!(!platform.minimize(child.id()));
        assert!(platform.kill(child.id()));
        let status = child.wait().expect("child.wait works");
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn r24_mono_ms_grows() {
        let platform = LinuxPlatform::default();
        let start = platform.mono_ms();
        std::thread::sleep(Duration::from_millis(15));
        let later = platform.mono_ms();
        assert!(later > start, "CLOCK_BOOTTIME must move forward (R24)");
    }

    #[test]
    fn r08_boot_id_matches_proc_file() {
        let platform = LinuxPlatform::default();
        let on_disk = fs::read_to_string(BOOT_ID).expect("boot_id is world-readable");
        assert!(!on_disk.trim().is_empty());
        assert_eq!(platform.boot_id(), on_disk.trim());
    }

    #[test]
    fn r38_second_snapshot_is_fast() {
        let mut platform = LinuxPlatform::default();
        assert!(!platform.snapshot().is_empty());
        let started = Instant::now();
        let rows = platform.snapshot();
        let ms = started.elapsed().as_millis() as u64;
        assert!(
            ms < 50,
            "cached snapshot took {ms} ms for {} processes (R38)",
            rows.len()
        );
    }

    #[test]
    fn r43_file_user_writable_flags() {
        let bin = sleep_bin();
        let work = std::env::temp_dir().join(format!("lockdown-t14-w{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let copy = work.join("sleep-copy");
        fs::copy(&bin, &copy).expect("copying sleep works");

        let mut owned = spawn_sleep(&copy);
        let mut original = spawn_sleep(&bin);
        let mut platform = LinuxPlatform::default();
        let copy_row = find_process(&mut platform, owned.id());
        let original_row = find_process(&mut platform, original.id());

        let _ = platform.kill(owned.id());
        let _ = platform.kill(original.id());
        let _ = owned.wait();
        let _ = original.wait();
        let _ = fs::remove_dir_all(&work);

        let copy_row = copy_row.expect("the owned copy must appear in the snapshot");
        assert!(
            copy_row.file_user_writable,
            "a user-owned file with the owner write bit counts as writable"
        );
        // SAFETY: geteuid only reads the caller's own user id.
        if unsafe { libc::geteuid() } != 0 {
            let original_row =
                original_row.expect("the system sleep process must appear in the snapshot");
            assert!(
                !original_row.file_user_writable,
                "a root-owned 755 exe is not user-writable"
            );
        }
    }

    #[test]
    fn r44_chrome_hash_when_installed() {
        let mut platform = LinuxPlatform::default();
        let installed = Path::new(CHROME_BIN).is_file();
        let hashes = platform.chrome_hashes();
        assert_eq!(hashes.is_empty(), !installed);
        if installed {
            let expected = sha256_file(Path::new(CHROME_BIN)).expect("chrome installs hash");
            assert_eq!(hashes, vec![expected]);
            assert_eq!(platform.chrome_hashes(), hashes);
        }
    }

    #[test]
    fn r52_kill_refuses_group_and_init_pids() {
        // Regression (lead review): these pids would signal a process group or init.
        let mut platform = LinuxPlatform::default();
        assert!(!platform.kill(0));
        assert!(!platform.kill(1));
        assert!(!platform.kill(u32::MAX));
        assert!(!platform.kill(i32::MAX as u32 + 1));
    }
}
