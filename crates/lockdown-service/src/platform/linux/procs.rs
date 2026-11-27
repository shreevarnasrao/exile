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

use lockdown_core::{ArgFile, Os, ProcessInfo};
use sha2::{Digest, Sha256};

use super::super::api::Platform;

const PROC_DIR: &str = "/proc";
/// The one Chrome install a Linux build ships (R44).
const CHROME_BIN: &str = "/opt/google/chrome/chrome";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// RTF5: how many arguments after argv[0] are read for named files. A scan bound, not
/// a positional window (RT4W-02): filler words cannot push a named file out of the
/// read. RTF9 (RT6W-02): when the command line has more than this, the process is
/// flagged `arg_overflow` — the cut-off rest may name a blocked file — and the block
/// side treats it as blocked.
const MAX_ARG_ARGS: usize = 16384;
/// RTF5: how many arg files one process reports at most (RT4W-02: 64, and the cap is
/// reached only by files that exist, so it costs nothing on a hostile command line).
/// RTF9 (RT6W-02): when the cap is reached, the rest may name a blocked file, so the
/// process is flagged `arg_overflow` and the block side treats it as blocked.
const MAX_ARG_FILES: usize = 4096;
/// RTF5, RTF8 (RT4L-01): a file is hashed when its size is one of the enforcing
/// block entries' sizes; when some entry has no known size (`hash_any`), every
/// file of at most this size is hashed as before, a bigger one keeps no hash.
const MAX_ARG_HASH_BYTES: u64 = 32 * 1024 * 1024;
/// RT4W-01: the shell characters that cut one compound argument into path pieces.
const ARG_SPLIT_CHARS: &[char] = &['\'', '"', ';', '&', '|', '(', ')', '<', '>', ',', '`'];
/// RT4W-01: how many candidates one process's scan reads in total, whole-argument
/// values and split pieces together; after this the scan of the process stops.
/// RTF9 (RT6W-02): when the scan stops here, the rest of the command line was not
/// read, so the process is flagged `arg_overflow` and the block side treats it as
/// blocked.
const MAX_ARG_CANDIDATES: usize = 16384;
/// RTF7 part 2: a process's resolved arg-file paths are reused for this many
/// milliseconds; an older list is resolved again by the next snapshot.
const ARG_PATHS_TTL_MS: i64 = 5_000;
/// RTF8 (RT4L-02): the environment variables whose values are extra arguments for
/// the arg-file candidates, with the same splitting and filters as command-line
/// arguments. An interpreter takes the blocked file's path from one of these
/// (BASH_ENV, PYTHONSTARTUP, NODE_OPTIONS=--require <file>, and their class), so
/// no command line names it (RT4L-02).
const ENV_ARG_VARS: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "NODE_OPTIONS",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
];
/// RTF8 (RT4L-02): the watched variables whose value is a path list, split on the
/// path-list separator first; every other watched value is one extra argument.
const ENV_PATH_LIST_VARS: &[&str] = &["PYTHONPATH", "PERL5LIB", "RUBYLIB"];
/// RTF8 (RT4L-02): the separator of a path-list value on Linux.
const ENV_PATH_LIST_SEP: char = ':';
/// RTF8 (RT4L-02): at most this much of /proc/<pid>/environ is read: far above
/// ARG_MAX, so junk variables put before a watched one cannot push it out of the read.
const ENV_READ_MAX: u64 = 16 * 1024 * 1024;

/// Cache key of a SHA-256: (path, size, mtime seconds, mtime nanoseconds, ctime seconds,
/// ctime nanoseconds, inode) (R38, R43). A user can fake mtime, but not ctime or the inode,
/// so an edited file changes one of them and the cache re-hashes.
type ShaKey = (String, u64, i64, i64, i64, i64, u64);

/// Linux side of the `Platform` trait. Production runs as root, so every uid's exe link is
/// readable; a test user sees only its own processes.
///
/// Wired into `run()` by the enforcer task; the unit tests below construct it until then.
pub struct LinuxPlatform {
    sha_cache: HashMap<ShaKey, String>,
    /// RTF7 part 2: the resolved arg-file paths per (pid, start time from
    /// /proc/<pid>/stat field 22), with the RTF9 `arg_overflow` flag of the scan
    /// and the mono time in ms they were resolved. The command line and cwd of a
    /// process never change; files named on it are re-checked every 5 s so one
    /// created after start is still found within 5 s.
    arg_paths_cache: HashMap<(u32, u64), (Vec<String>, bool, i64)>,
    /// RTF5: arg files are computed only while a block can act; `true` so a platform
    /// built directly and snapshotted (the unit tests) still reports arg files.
    arg_files_on: bool,
    /// RTF8 (RT4L-01): the sizes of the enforcing block entries that carry a SHA-256,
    /// set by `set_arg_files`; a named file is hashed only when its size is one of
    /// these, since equal hashes need equal sizes. Sizes are sorted and deduped.
    arg_hash_sizes: Vec<u64>,
    /// RTF8 (RT4L-01): set when some enforcing block entry carries a SHA-256 but no
    /// size, so every named file of at most 32 MiB is hashed as before.
    arg_hash_any: bool,
    /// RTF8 (RT4L-02): the extra arg-file arguments the watched environment variables
    /// carry, per (pid, start time from /proc/<pid>/stat field 22), with a true
    /// `arg_overflow` flag when the read cut the environ short so a watched value may
    /// sit past [`ENV_READ_MAX`]; read once per process instance, a failed read is not
    /// cached (the next snapshot retries).
    env_args_cache: HashMap<(u32, u64), (Vec<String>, bool)>,
}

impl Default for LinuxPlatform {
    fn default() -> Self {
        Self {
            sha_cache: HashMap::new(),
            arg_paths_cache: HashMap::new(),
            arg_files_on: true,
            arg_hash_sizes: Vec::new(),
            arg_hash_any: true,
            env_args_cache: HashMap::new(),
        }
    }
}

impl LinuxPlatform {
    /// SHA-256 of the file at `path`, cached by (path, size, mtime, ctime, inode) so the
    /// second snapshot does not read bytes again while an edited file re-hashes (R38, R43).
    fn cached_sha256(&mut self, path: &Path) -> Option<String> {
        let meta = fs::metadata(path).ok()?;
        let key: ShaKey = (
            path.to_string_lossy().into_owned(),
            meta.size(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
            meta.ino(),
        );
        if let Some(hash) = self.sha_cache.get(&key) {
            return Some(hash.clone());
        }
        let hash = sha256_file(path)?;
        self.sha_cache.insert(key, hash.clone());
        Some(hash)
    }

    /// The existing regular files the command line names, resolved to absolute paths
    /// (RTF5), plus their SHA-256, and the RTF9 `arg_overflow` flag: true when any
    /// scan bound was hit and a named file can no longer be read and hashed. The
    /// first [`MAX_ARG_ARGS`] arguments after argv[0] are read — a scan bound, not a
    /// positional window (RT4W-02) — and only a real regular file stays; the
    /// process's own exe never counts as its own argument file. At most
    /// [`MAX_ARG_FILES`] files per process.
    ///
    /// RTF7 part 2: the resolving half is cached per (pid, start time) for
    /// [`ARG_PATHS_TTL_MS`] (see [`Self::resolved_arg_paths`]); every snapshot then
    /// only stats each cached path for its size and time and answers the hash from
    /// the SHA cache, so a changed file is still re-hashed.
    fn arg_files_from_cmdline(
        &mut self,
        pid: u32,
        cmdline: &[String],
        own_exe: &str,
    ) -> (Vec<ArgFile>, bool) {
        let (paths, overflow) = self.resolved_arg_paths(pid, cmdline, own_exe);
        let mut out: Vec<ArgFile> = Vec::new();
        for path in paths {
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            // RTF8 (RT4L-01): hash the file only when its size is one of the enforcing
            // block entries' sizes (equal hashes need equal sizes), or when some
            // enforcing entry has no known size (`hash_any`) and the file is at most
            // 32 MiB, as before; any other file keeps its path with no hash.
            let size = meta.len();
            let sha256 = if self.arg_hash_sizes.contains(&size)
                || (self.arg_hash_any && size <= MAX_ARG_HASH_BYTES)
            {
                self.cached_sha256(Path::new(&path))
            } else {
                None
            };
            out.push(ArgFile { path, sha256 });
        }
        (out, overflow)
    }

    /// RTF7 part 2: the resolved arg-file paths of one process, from the candidate
    /// scan of [`Self::scan_arg_paths`], cached per (pid, start time from
    /// /proc/<pid>/stat field 22) with the RTF9 flag and the mono time in ms of the
    /// scan; a list younger than [`ARG_PATHS_TTL_MS`] is reused as it stands, an
    /// older one is resolved again.
    fn resolved_arg_paths(
        &mut self,
        pid: u32,
        cmdline: &[String],
        own_exe: &str,
    ) -> (Vec<String>, bool) {
        let key = (pid, proc_start(pid));
        let now = self.mono_ms();
        if let Some((paths, overflow, at)) = self.arg_paths_cache.get(&key) {
            if now - *at < ARG_PATHS_TTL_MS {
                return (paths.clone(), *overflow);
            }
        }
        let (paths, overflow) = self.scan_arg_paths(pid, cmdline, own_exe);
        if self.arg_paths_cache.len() >= 20_000 {
            self.arg_paths_cache.clear();
        }
        self.arg_paths_cache
            .insert(key, (paths.clone(), overflow, now));
        (paths, overflow)
    }

    /// RTF8 (RT4L-02): the extra arg-file arguments the process's watched environment
    /// variables carry: the value of every [`ENV_ARG_VARS`] name from
    /// /proc/<pid>/environ, a path-list value split on ':' first, with a true
    /// `arg_overflow` flag when the read cut the environ short so a watched value
    /// may sit past [`ENV_READ_MAX`]. Read once per (pid, start time from
    /// /proc/<pid>/stat field 22), like the other per-process caches; a failed read
    /// is not cached, so the next snapshot tries again.
    fn env_extra_args(&mut self, pid: u32) -> (Vec<String>, bool) {
        let key = (pid, proc_start(pid));
        if let Some((args, truncated)) = self.env_args_cache.get(&key) {
            return (args.clone(), *truncated);
        }
        let Some((args, truncated)) = read_environ_args(pid) else {
            return (Vec::new(), false);
        };
        if self.env_args_cache.len() >= 20_000 {
            self.env_args_cache.clear();
        }
        self.env_args_cache.insert(key, (args.clone(), truncated));
        (args, truncated)
    }

    /// The resolving half of the arg-file scan (RTF5, RT4W-01): the first
    /// [`MAX_ARG_ARGS`] arguments after argv[0] are read — a scan bound, not a
    /// positional window (RT4W-02). Each argument hands over the candidates of
    /// [`arg_candidates`] (RT4W-01: the argument's own value first, then the pieces
    /// of a compound or quoted argument); an `--name=value` or `-X=value` option
    /// hands over its value, quotes come off, a relative path resolves against the
    /// process's cwd, and only a real regular file stays. The scan stops after
    /// [`MAX_ARG_CANDIDATES`] candidates in total. The process's own exe never
    /// counts as its own argument file. Paths dedupe; at most [`MAX_ARG_FILES`]
    /// files per process. The cwd link is read only when some candidate is
    /// relative. No hashing here: [`Self::arg_files_from_cmdline`] answers it from
    /// the SHA cache.
    ///
    /// RTF8 (RT4L-02): the values of the watched environment variables ride in as
    /// extra arguments ([`Self::env_extra_args`]), so the same [`arg_candidates`]
    /// splitting and the same filters apply to them.
    ///
    /// RTF9 (RT6W-02): the watched environment values are scanned FIRST, then the
    /// command line, so a bound below can never hide a watched value behind
    /// command-line noise, and the second half of the pair is the flag: True when
    /// any bound was hit — the command line has more than [`MAX_ARG_ARGS`]
    /// arguments after argv[0], the candidate or file cap stopped the scan, or the
    /// environ read cut the watched values short. A bound can then no longer hide
    /// a file: the caller reports the flag and the block side treats the process
    /// as blocked.
    fn scan_arg_paths(
        &mut self,
        pid: u32,
        cmdline: &[String],
        own_exe: &str,
    ) -> (Vec<String>, bool) {
        let mut out: Vec<String> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        // RTF8 (RT4L-02), RTF9 (RT6W-02): the watched environment variables' values,
        // read (and cached) once per process instance, scanned before the command
        // line; when the environ read is cut short a watched value may sit past it.
        let (env_args, env_truncated) = self.env_extra_args(pid);
        let mut overflow = env_truncated;
        // RTF9 (RT6W-02): more arguments after argv[0] than the scan reads is a
        // bound hit: the cut-off rest may name a blocked file.
        overflow |= cmdline.len() > 1 + MAX_ARG_ARGS;
        // Read /proc/<pid>/cwd once, and only when a relative candidate needs it.
        let mut cwd: Option<PathBuf> = None;
        let mut read = 0usize;
        'args: for arg in env_args.iter().map(String::as_str).chain(
            cmdline
                .iter()
                .skip(1)
                .take(MAX_ARG_ARGS)
                .map(String::as_str),
        ) {
            for mut candidate in arg_candidates(arg) {
                if candidate.is_empty() {
                    continue;
                }
                // RT4W-01: after MAX_ARG_CANDIDATES candidates in total, the scan of
                // this process stops.
                if read >= MAX_ARG_CANDIDATES {
                    overflow = true;
                    break 'args;
                }
                read += 1;
                if !candidate.starts_with('/') {
                    if cwd.is_none() {
                        cwd = fs::read_link(status_path(pid, "cwd")).ok();
                    }
                    // A relative candidate with no readable cwd is skipped, not guessed.
                    let Some(base) = &cwd else { continue };
                    candidate = base.join(&candidate).to_string_lossy().into_owned();
                }
                if candidate == own_exe {
                    continue; // the process's own exe is not its argument file
                }
                let Ok(meta) = fs::metadata(&candidate) else {
                    continue;
                };
                if !meta.is_file() || seen.contains(&candidate) {
                    continue;
                }
                seen.push(candidate.clone());
                out.push(candidate);
                if out.len() >= MAX_ARG_FILES {
                    overflow = true;
                    break 'args;
                }
            }
        }
        (out, overflow)
    }

    /// One process row. None when /proc/<pid>/exe cannot be read: kernel threads have no exe,
    /// and without root the kernel hides other users' exe links (R39).
    fn one_process(&mut self, pid: u32) -> Option<ProcessInfo> {
        let exe_link = fs::read_link(status_path(pid, "exe")).ok()?;
        // The kernel ends the exe link with " (deleted)" once the file is gone (RT1-06).
        // Strip the suffix so path and name still match the entry, and read the SHA from
        // the /proc link itself, which still serves the bytes of the deleted file.
        let exe_target = exe_link.to_string_lossy().into_owned();
        let deleted = exe_target.ends_with(" (deleted)");
        let path = exe_target
            .strip_suffix(" (deleted)")
            .unwrap_or(&exe_target)
            .to_owned();
        let name = Path::new(&path)
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let (ppid, uid, gid) = read_status(pid);
        let cmdline: Vec<String> = fs::read(status_path(pid, "cmdline"))
            .map(|raw| {
                raw.split(|&byte| byte == 0)
                    .filter(|arg| !arg.is_empty())
                    .map(|arg| String::from_utf8_lossy(arg).into_owned())
                    .collect()
            })
            .unwrap_or_default();
        // RTF5: files named on the command line, resolved to absolute paths here so the
        // matching rule can block a listed one; computed only while a block can act.
        // RTF9 (RT6W-02): a scan bound hit flags the process, so a cut-off scan cannot
        // hide a blocked file from the block side.
        let (arg_files, arg_overflow) = if self.arg_files_on {
            self.arg_files_from_cmdline(pid, &cmdline, &path)
        } else {
            (Vec::new(), false)
        };
        let file_stat = fs::metadata(&path).ok();
        let file_user_writable = if deleted {
            // A deleted exe is fully in the hands of whoever unlinked it: count it
            // user-writable so an allowlist match still needs the sha (RT1-06).
            true
        } else {
            file_stat.as_ref().is_some_and(|meta| {
                let mode = meta.mode();
                // The file itself: owner write bit for the real uid, the group or other
                // write bit, or the group write bit when the process's gid matches.
                (meta.uid() == uid && mode & 0o200 != 0)
                    || mode & 0o022 != 0
                    || (meta.gid() == gid && mode & 0o020 != 0)
                    // Plus: the real uid may write the exe's folder, or rename
                    // one higher up the chain into a new home for the exe (R43).
                    || ancestor_writable(Path::new(&path), uid, gid)
            })
        };
        let sha256 = if deleted {
            // The file is gone, but /proc/<pid>/exe still serves its bytes (RT1-06). Key
            // the cache by the /proc path (unique for this process instance): the unlinked
            // inode's size, mtime, ctime and inode cannot change, so the hash is read and
            // computed once, not on every tick.
            self.cached_sha256(status_path(pid, "exe").as_path())
        } else {
            self.cached_sha256(Path::new(&path))
        };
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
            microsoft_signed: false,
            cmdline,
            arg_files,
            arg_overflow,
            signer: None,
        })
    }
}

/// The value an option argument carries: for `--name=value` or `-X=value` the part
/// after the first `=`, otherwise the argument itself. Surrounding quotes come off.
fn arg_value_of(arg: &str) -> String {
    let value = match arg.find('=') {
        // Only an option-looking argument (--name=v, -X=v) hands over its value; a
        // plain argument keeps its `=` characters.
        Some(i) if arg.starts_with('-') && i > 0 => arg[i + 1..].to_string(),
        _ => arg.to_string(),
    };
    let trimmed = value.trim();
    if trimmed.len() >= 2
        && (trimmed.starts_with('"') && trimmed.ends_with('"')
            || trimmed.starts_with('\'') && trimmed.ends_with('\''))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

/// RT4W-01: the candidate files one argument may name. The argument's own value, read
/// today by [`arg_value_of`], goes first. When the argument carries whitespace or one
/// of the shell characters in [`ARG_SPLIT_CHARS`], the pieces of the split on all of
/// those are candidates too, each passed through [`arg_value_of`] and trimmed: a
/// `-c` script body like `sleep 30; : game.sh` holds the file inside one argument.
/// A split piece reads like a word, not like an argument: a piece that starts with
/// `-` or carries neither `/` nor `.` never names a file and drops here, while whole
/// arguments keep today's behaviour. Empty candidates drop.
fn arg_candidates(arg: &str) -> Vec<String> {
    let mut out = Vec::new();
    out.push(arg_value_of(arg));
    if !arg
        .chars()
        .any(|c| c.is_whitespace() || ARG_SPLIT_CHARS.contains(&c))
    {
        return out;
    }
    for piece in arg.split(|c: char| c.is_whitespace() || ARG_SPLIT_CHARS.contains(&c)) {
        let through = arg_value_of(piece);
        let piece = through.trim();
        if piece.is_empty() || piece.starts_with('-') || !piece.contains(['/', '.']) {
            continue;
        }
        out.push(piece.to_string());
    }
    out
}

/// (PPid, real Uid, real Gid) from /proc/<pid>/status. 0 for a field the file does not give.
fn read_status(pid: u32) -> (u32, u32, u32) {
    let text = match fs::read_to_string(status_path(pid, "status")) {
        Ok(text) => text,
        Err(_) => return (0, 0, 0),
    };
    let mut ppid = 0;
    let mut uid = 0;
    let mut gid = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest
                .split_whitespace()
                .next()
                .and_then(|field| field.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest
                .split_whitespace()
                .next()
                .and_then(|field| field.parse().ok())
                .unwrap_or(0);
        }
    }
    (ppid, uid, gid)
}

/// Start time in clock ticks since boot, from /proc/<pid>/stat field 22: with the
/// pid it names the process instance, so a reused pid never inherits a stale
/// arg-path list. 0 when the file cannot be read or parsed.
fn proc_start(pid: u32) -> u64 {
    let Ok(text) = fs::read_to_string(status_path(pid, "stat")) else {
        return 0;
    };
    // comm (field 2) sits in parentheses and may itself hold spaces and parentheses,
    // so the numbered fields start after the LAST ')'.
    let Some((_, after)) = text.rsplit_once(')') else {
        return 0;
    };
    // Field 22 (starttime) is the 19th token after comm, whose state (field 3) is 0th.
    after
        .split_whitespace()
        .nth(19)
        .and_then(|field| field.parse().ok())
        .unwrap_or(0)
}

/// POSIX "may this process write this": owner with the write bit for the real uid, the
/// group write bit when the real gid matches, or the write bit for the others (R43).
fn uid_may_write(meta: &fs::Metadata, uid: u32, gid: u32) -> bool {
    let mode = meta.mode();
    (meta.uid() == uid && mode & 0o200 != 0)
        || (meta.gid() == gid && mode & 0o020 != 0)
        || mode & 0o002 != 0
}

/// R43: may the process user write or replace any folder in the chain above `path`?
/// Each ancestor answers by the same owner/group/other w-bit rule as the parent check;
/// a sticky ancestor counts only when the user also owns the child folder below it,
/// because the sticky bit takes the rename of other people's children away (R43).
fn ancestor_writable(path: &Path, uid: u32, gid: u32) -> bool {
    let mut child = path;
    for folder in path.ancestors().skip(1) {
        let meta = match fs::metadata(folder) {
            Ok(meta) => meta,
            Err(_) => {
                child = folder;
                continue;
            }
        };
        // A sticky folder such as /tmp hands rename power only over entries the
        // user owns, so it counts only when the user also owns the folder entry
        // below it (R43).
        let owned_below = fs::metadata(child).is_ok_and(|child| child.uid() == uid);
        if uid_may_write(&meta, uid, gid) && (meta.mode() & 0o1000 == 0 || owned_below) {
            return true;
        }
        child = folder;
    }
    false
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

    /// RTF5/RTF8: arg files are read only while a block can act; the enforcing block
    /// entries' sizes gate the hashing and `hash_any` marks an entry without a size.
    fn set_arg_files(&mut self, on: bool, hash_sizes: &[u64], hash_any: bool) {
        self.arg_files_on = on;
        self.arg_hash_sizes = hash_sizes.to_vec();
        self.arg_hash_sizes.sort_unstable();
        self.arg_hash_sizes.dedup();
        self.arg_hash_any = hash_any;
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

    fn awake_ms(&self) -> i64 {
        // Not CLOCK_BOOTTIME: it adds the suspend time, which the kernel reads from the RTC.
        clock_ms(libc::CLOCK_MONOTONIC)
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

/// RTF8 (RT4L-02): the watched environment values of /proc/<pid>/environ: the
/// value of every [`ENV_ARG_VARS`] name, at most [`ENV_READ_MAX`] bytes, a
/// path-list value split on ':' first. The second half of the pair is a true
/// overflow flag when the read cut the environ short: a watched value may sit
/// past [`ENV_READ_MAX`], so the caller must treat the process as overflowed
/// (RTF9). `None` when the read fails, so the caller does not cache anything
/// for the process.
fn read_environ_args(pid: u32) -> Option<(Vec<String>, bool)> {
    let file = fs::File::open(status_path(pid, "environ")).ok()?;
    let mut buf: Vec<u8> = Vec::new();
    // One byte past ENV_READ_MAX: a full read means the environ is longer than the
    // bound, not that it ends at the bound, and a watched value may sit past it.
    file.take(ENV_READ_MAX + 1).read_to_end(&mut buf).ok()?;
    let truncated = buf.len() as u64 > ENV_READ_MAX;
    buf.truncate(ENV_READ_MAX as usize);
    let mut out: Vec<String> = Vec::new();
    for entry in buf.split(|&byte| byte == 0) {
        // Entries are NAME=value strings; a lossy read still yields readable paths.
        let text = String::from_utf8_lossy(entry);
        let Some((name, value)) = text.split_once('=') else {
            continue;
        };
        if !ENV_ARG_VARS.contains(&name) {
            continue;
        }
        if ENV_PATH_LIST_VARS.contains(&name) {
            out.extend(value.split(ENV_PATH_LIST_SEP).map(str::to_string));
        } else {
            out.push(value.to_string());
        }
    }
    Some((out, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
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

    /// Runs `bin 30`. Another test thread may fork while a fresh copy is still open
    /// for writing; that child holds the fd until it execs, so exec of the copy gets
    /// ETXTBSY for a moment. Retry that error only.
    fn spawn_sleep(bin: &Path) -> Child {
        let mut tries = 0;
        loop {
            match Command::new(bin)
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                other => return other.expect("spawning sleep works on the test machine"),
            }
        }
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
    fn r43_parent_dir_writable_counts() {
        // R43: a file without write bits still counts as user-writable when the process's
        // real uid may write the parent folder. The control notes the reverse: no write
        // bit on the file or its folder means not user-writable.
        let work = std::env::temp_dir().join(format!("lockdown-rtf2-dw-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let bin = work.join("game");
        fs::copy(sleep_bin(), &bin).expect("copying sleep works");
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o555)).expect("chmod works");
        let mut child = spawn_sleep(&bin);
        let mut platform = LinuxPlatform::default();
        let row = find_process(&mut platform, child.id())
            .expect("the owned copy must appear in the snapshot");
        let _ = platform.kill(child.id());
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work);
        assert!(
            row.file_user_writable,
            "an executable in a folder the user may write counts as user-writable"
        );

        // Control: the same file, but in a chain with no write bit for the user
        // anywhere above it. The folders are made root-owned with sudo, because a
        // user-created temp folder is itself a user-owned ancestor; in a sticky
        // folder such as /tmp the walk counts only entries the user owns (R43).
        let work = std::env::temp_dir().join(format!("lockdown-rtf2-dn-{}", std::process::id()));
        run_sudo(&["mkdir", "-p", &work.to_string_lossy()]);
        // Sub-folder the uid may not write; the file inside gets no write bit either.
        let sealed = work.join("sealed");
        run_sudo(&["mkdir", "-p", &sealed.to_string_lossy()]);
        let sealed_bin = sealed.join("game-sealed");
        run_sudo(&[
            "cp",
            &sleep_bin().to_string_lossy(),
            &sealed_bin.to_string_lossy(),
        ]);
        run_sudo(&["chmod", "555", &sealed_bin.to_string_lossy()]);
        run_sudo(&["chmod", "555", &sealed.to_string_lossy()]);
        let mut child2 = Command::new(&sealed_bin)
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spinning the sealed copy works");
        let row2 = find_process(&mut platform, child2.id())
            .expect("the sealed copy must appear in the snapshot");
        let _ = platform.kill(child2.id());
        let _ = child2.wait();
        run_sudo(&["rm", "-rf", &work.to_string_lossy()]);
        assert!(
            !row2.file_user_writable,
            "no writable bit on the file, its folder, or any ancestor means not user-writable"
        );
    }

    /// Restore atime and mtime with utimensat, the way a user would hide an edit (RT1-04).
    fn restore_file_times(path: &Path, atime: (i64, i64), mtime: (i64, i64)) {
        let times = [
            libc::timespec {
                tv_sec: atime.0 as _,
                tv_nsec: atime.1 as _,
            },
            libc::timespec {
                tv_sec: mtime.0 as _,
                tv_nsec: mtime.1 as _,
            },
        ];
        let cpath = std::ffi::CString::new(path.to_string_lossy().into_owned())
            .expect("a temp path turns into a C string");
        // SAFETY: utimensat reads only the C path and the two timespecs on our stack.
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0, "utimensat restores the old file times");
    }

    #[test]
    fn r43_cache_rehashes_after_ctime_change() {
        // RT1-04: patch a temp copy in place and restore the mtime. A user can restore
        // mtime, not ctime, so the (path, size, mtime, ctime, inode) key misses and the
        // cache re-hashes instead of serving the old bytes' hash.
        let work = std::env::temp_dir().join(format!("lockdown-rtf2-ct-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let bin = work.join("game");
        fs::copy(sleep_bin(), &bin).expect("copying sleep works");
        let before_stat = fs::metadata(&bin).expect("the copy has metadata");
        let atime = (before_stat.atime(), before_stat.atime_nsec());
        let mtime = (before_stat.mtime(), before_stat.mtime_nsec());
        let size = before_stat.len();

        let mut platform = LinuxPlatform::default();
        let before = platform.cached_sha256(&bin).expect("the first hash");
        assert_eq!(
            before,
            sha256_file(&bin).expect("hashing works"),
            "the first call hashes the current bytes"
        );

        // Edit one byte in place, then restore mtime and atime; ctime moves anyway.
        let bytes = fs::read(&bin).expect("reading the copy works");
        assert!(!bytes.is_empty(), "the copy has bytes to patch");
        let flipped = [bytes[bytes.len() - 1] ^ 0xFF];
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&bin)
            .expect("opening the copy for write");
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(size - 1))
            .expect("seeking to the last byte works");
        file.write_all(&flipped).expect("the in-place edit writes");
        drop(file);
        restore_file_times(&bin, atime, mtime);

        let after_stat = fs::metadata(&bin).expect("the edited copy has metadata");
        assert_eq!(after_stat.size(), size, "an in-place edit keeps the size");
        assert_eq!(
            (after_stat.mtime(), after_stat.mtime_nsec()),
            mtime,
            "the mtime is restored to the nanosecond"
        );
        let after = platform
            .cached_sha256(&bin)
            .expect("the cache answers again");
        assert_ne!(
            after, before,
            "an in-place edit re-hashes: ctime moved, mtime did not"
        );
        assert_eq!(
            after,
            sha256_file(&bin).expect("hashing the edited bytes"),
            "the new hash matches the new bytes"
        );
        let _ = fs::remove_dir_all(&work);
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

    /// A copy of `sleep_bin` in its own temp folder, running, plus the folder path.
    fn spawn_sleep_copy(tag: &str, name: &str) -> (PathBuf, Child, PathBuf) {
        let work = std::env::temp_dir().join(format!("lockdown-{tag}-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let bin = work.join(name);
        fs::copy(sleep_bin(), &bin).expect("copying sleep works");
        let child = spawn_sleep(&bin);
        (work, child, bin)
    }

    #[test]
    fn r02_deleted_exe_still_matched() {
        // RT1-06: a running app whose exe is unlinked keeps the original path and name
        // (strip the kernel's " (deleted)" suffix) and still reports the sha of its
        // (deleted) bytes, so entry matching keeps working.
        let (work, mut child, bin) = spawn_sleep_copy("rtf2-del", "game");
        let expected_sha = sha256_file(&bin).expect("hashing works");
        let mut platform = LinuxPlatform::default();
        let live = find_process(&mut platform, child.id())
            .expect("the spawned copy must appear in the snapshot");
        assert_eq!(live.path, bin.to_string_lossy());
        assert_eq!(live.name, "game");
        assert_eq!(live.sha256, Some(expected_sha.clone()));

        fs::remove_file(&bin).expect("unlinking the running exe works");
        let gone = find_process(&mut platform, child.id())
            .expect("the deleted-exe copy must still appear in the snapshot");
        let _ = platform.kill(child.id());
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work);

        assert!(!gone.path.ends_with(" (deleted)"));
        assert_eq!(
            gone.path,
            bin.to_string_lossy(),
            "the path loses the deleted suffix"
        );
        assert_eq!(gone.name, "game");
        assert_eq!(
            gone.sha256,
            Some(expected_sha),
            "the sha comes from the deleted bytes"
        );
        assert!(gone.file_user_writable);
    }

    /// R43: an exe in a root-owned folder inside a user-owned temp folder counts
    /// as user-writable, because the user can rename a folder they own above it
    /// and put a new one in its place; the control in a fully root-owned chain
    /// has no user-owned ancestor and does not count.
    #[test]
    fn r43_writable_ancestor_counts() {
        let work = std::env::temp_dir().join(format!("lockdown-rtf3-up-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let locked = work.join("locked");
        run_sudo(&["mkdir", "-p", &locked.to_string_lossy()]);
        run_sudo(&[
            "cp",
            &sleep_bin().to_string_lossy(),
            &locked.join("game").to_string_lossy(),
        ]);
        run_sudo(&["chmod", "555", &locked.join("game").to_string_lossy()]);
        std::thread::sleep(Duration::from_millis(300));
        let mut child = Command::new(locked.join("game"))
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning the moved copy works");
        let row = find_process(&mut LinuxPlatform::default(), child.id())
            .expect("the moved copy must appear in the snapshot");
        assert!(
            row.file_user_writable,
            "an exe under a user-owned temp folder counts as user-writable (R43)"
        );
        let _ = child.kill();
        let _ = child.wait();

        let sealed =
            Path::new("/usr/local").join(format!("lockdown-rtf3-seal-{}", std::process::id()));
        run_sudo(&["mkdir", "-p", &sealed.to_string_lossy()]);
        run_sudo(&[
            "cp",
            &sleep_bin().to_string_lossy(),
            &sealed.join("game").to_string_lossy(),
        ]);
        run_sudo(&["chmod", "555", &sealed.join("game").to_string_lossy()]);
        let mut child2 = Command::new(sealed.join("game"))
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning the sealed copy works");
        let row2 = find_process(&mut LinuxPlatform::default(), child2.id())
            .expect("the sealed copy must appear in the snapshot");
        assert!(
            !row2.file_user_writable,
            "an exe in a chain that is root-owned to the top is not user-writable (R43)"
        );
        let _ = child2.kill();
        let _ = child2.wait();
        run_sudo(&[
            "rm",
            "-rf",
            &work.to_string_lossy(),
            &sealed.to_string_lossy(),
        ]);
    }

    /// A sudo runner for fixture setup; fails the test loudly when sudo cannot run.
    fn run_sudo(args: &[&str]) {
        let status = Command::new("sudo")
            .arg("-n")
            .args(args)
            .status()
            .expect("sudo runs on the test machine");
        assert!(status.success(), "sudo -n {} failed", args.join(" "));
    }

    /// The dash binary of this system (RTF5's wrapper: it keeps the command line).
    fn dash_bin() -> PathBuf {
        if Path::new("/bin/dash").is_file() {
            PathBuf::from("/bin/dash")
        } else {
            PathBuf::from("/usr/bin/dash")
        }
    }

    /// RTF5: a relative argument resolves against /proc/<pid>/cwd and lands in arg_files
    /// with its absolute path and the sha of the file bytes; the file stays a regular file.
    #[test]
    fn rtf5_arg_file_resolves_relative_and_hashes() {
        let work = std::env::temp_dir().join(format!("lockdown-rtf5-ar-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let script = work.join("blocked.sh");
        fs::write(&script, b"echo blocked\n").expect("the temp file writes");
        let expected = sha256_file(&script).expect("hashing works");
        let expected_abs = script.canonicalize().expect("the temp path canonicalizes");
        // GNU sleep rejects an extra non-time operand at once (checked: rc=1 in 0.006 s
        // on the test VM), so the wrapper is a byte copy of dash: it forks its sleep
        // child and keeps the command line with the relative file argument.
        let shell = work.join("mysh");
        fs::copy(dash_bin(), &shell).expect("copying the shell works");
        // The child starts without the watched variables (RTF8): the test machine's own
        // NODE_OPTIONS or PYTHONPATH would add their files as more arg files.
        let mut command = Command::new(&shell);
        for name in ENV_ARG_VARS {
            command.env_remove(name);
        }
        let mut child = command
            .args(["-c", "sleep 30", "blocked.sh"])
            .current_dir(&work)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning the shell works");
        let mut platform = LinuxPlatform::default();
        let row =
            find_process(&mut platform, child.id()).expect("the child appears in the snapshot");
        let _ = platform.kill(child.id());
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work);

        assert_eq!(row.arg_files.len(), 1, "one arg file: {:?}", row.arg_files);
        let arg = &row.arg_files[0];
        assert_eq!(
            Path::new(&arg.path),
            expected_abs.as_path(),
            "the relative argument resolved to the absolute temp path"
        );
        assert_eq!(
            arg.sha256.as_deref(),
            Some(expected.as_str()),
            "the sha is the one the exe's cache computes for the same bytes"
        );
    }

    /// RTF5: a file of over 32 MiB keeps its arg-file path but no sha is hashed for it.
    #[test]
    fn rtf5_big_arg_file_keeps_path_without_sha() {
        let work = std::env::temp_dir().join(format!("lockdown-rtf5-big-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let big = work.join("big.bin");
        let file = fs::File::create(&big).expect("the sparse file is creatable");
        file.set_len(33 * 1024 * 1024)
            .expect("the sparse file grows");
        drop(file);
        let shell = work.join("mysh2");
        fs::copy(dash_bin(), &shell).expect("copying the shell works");
        let mut child = Command::new(&shell)
            .args(["-c", "sleep 30", "big.bin"])
            .current_dir(&work)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning the wrapper works");
        let mut platform = LinuxPlatform::default();
        let row =
            find_process(&mut platform, child.id()).expect("the wrapper appears in the snapshot");
        let _ = platform.kill(child.id());
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work);

        // RTF9 (RT6W-02): the watched environment values are scanned before the
        // command line now, so a test VM's own watched value can land first: find
        // the big file by its path, not by its place in the row.
        let arg = row
            .arg_files
            .iter()
            .find(|a| Path::new(&a.path) == big.as_path())
            .expect("the big file is named");
        assert!(
            arg.sha256.is_none(),
            "a file over 32 MiB is not hashed (sha256 stays None)"
        );
    }

    /// RTF8 (RT4L-01): a sparse 40 MiB file named on a child's command line is hashed
    /// when its size is one of the enforcing sizes (the renamed blocked script padded
    /// past the old 32 MiB cap cannot slip away), and keeps no hash when the sizes
    /// list is empty and `hash_any` is false. The path stays an arg file either way.
    #[test]
    fn rtf8_big_arg_file_hashed_only_by_size_match() {
        let work = std::env::temp_dir().join(format!("lockdown-rtf8-big-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let big = work.join("big.py");
        let file = fs::File::create(&big).expect("the sparse file is creatable");
        file.set_len(40 * 1024 * 1024)
            .expect("the sparse file grows");
        drop(file);
        let expected = sha256_file(&big).expect("hashing the sparse file works");
        let shell = work.join("mysh");
        fs::copy(dash_bin(), &shell).expect("copying the shell works");
        let mut child = Command::new(&shell)
            .args(["-c", "sleep 30", "big.py"])
            .current_dir(&work)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning the wrapper works");
        let mut platform = LinuxPlatform::default();

        // 40 MiB among the sizes: the big named file gets its SHA-256.
        platform.set_arg_files(true, &[40 * 1024 * 1024], false);
        let hashed =
            find_process(&mut platform, child.id()).expect("the wrapper appears in the snapshot");
        assert!(
            hashed
                .arg_files
                .iter()
                .any(|file| file.path == big.to_string_lossy()
                    && file.sha256.as_deref() == Some(expected.as_str())),
            "the 40 MiB named file must be hashed when 40 MiB is a hash size: {:?}",
            hashed.arg_files
        );

        // No size, no hash_any: the same file keeps its path with no hash.
        platform.set_arg_files(true, &[], false);
        let unhashed = find_process(&mut platform, child.id())
            .expect("the wrapper appears again in the snapshot");
        assert!(
            unhashed
                .arg_files
                .iter()
                .any(|file| file.path == big.to_string_lossy() && file.sha256.is_none()),
            "without a size match the named file keeps no hash: {:?}",
            unhashed.arg_files
        );

        let _ = platform.kill(child.id());
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work);
    }

    /// RTF8 (RT4L-02): the interpreter takes the blocked file's path from its
    /// environment (`BASH_ENV`), so no command line names it. The watched value is an
    /// extra argument for the arg-file candidates and the file lands in arg_files.
    #[test]
    fn rtf8_env_var_value_names_arg_file() {
        let work = std::env::temp_dir().join(format!("lockdown-rtf8-env-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let env_file = work.join("blocked.sh");
        fs::write(&env_file, b"echo blocked\n").expect("the temp file writes");
        let expected = sha256_file(&env_file).expect("hashing works");
        let shell = work.join("mysh");
        fs::copy(dash_bin(), &shell).expect("copying the shell works");
        let mut child = Command::new(&shell)
            .args(["-c", "sleep 30"])
            .env("BASH_ENV", &env_file)
            .current_dir(&work)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning the shell works");
        let mut platform = LinuxPlatform::default();
        let row =
            find_process(&mut platform, child.id()).expect("the shell appears in the snapshot");
        let _ = platform.kill(child.id());
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work);

        let arg = row
            .arg_files
            .iter()
            .find(|file| file.path == env_file.to_string_lossy());
        let arg = match arg {
            Some(arg) => arg,
            None => panic!(
                "the BASH_ENV file must be an arg file: arg_files={:?} cmdline={:?}",
                row.arg_files, row.cmdline
            ),
        };
        assert_eq!(
            arg.sha256.as_deref(),
            Some(expected.as_str()),
            "the BASH_ENV file carries its sha like any other arg file"
        );
    }

    /// RTF7 (RT4W-01): the candidate pieces one argument yields.
    #[test]
    fn rtf7_arg_candidates_split_a_compound_argument() {
        // A POSIX shell '-c' body holds the next statement's file in one argument.
        let got = arg_candidates("./game.sh; echo");
        assert!(
            got.iter().any(|c| c == "./game.sh"),
            "the statement's path is a candidate: {got:?}"
        );
        // A PowerShell -Command call string (same split characters hold on Linux).
        let got = arg_candidates("& 'C:\\x\\game.ps1'");
        assert!(
            got.iter().any(|c| c == "C:\\x\\game.ps1"),
            "the quoted path is a candidate: {got:?}"
        );
        // A cmd /c compound keeps its path in one argument with a tail command.
        let got = arg_candidates("C:\\x\\game.bat & rem");
        assert!(
            got.iter().any(|c| c == "C:\\x\\game.bat"),
            "the compound's path is a candidate: {got:?}"
        );
        // A plain path stays one candidate, whole and alone.
        assert_eq!(
            arg_candidates("/tmp/only/game"),
            vec!["/tmp/only/game".to_string()]
        );
    }

    /// RTF7 (RT4W-01): the file named inside ONE compound `-c` argument — a statement
    /// list body — lands in arg_files through its split piece, resolved against the
    /// process cwd, as `dash -c "sleep 30; : blocked.sh"` runs it.
    #[test]
    fn rtf7_arg_file_found_inside_one_compound_argument() {
        let work = std::env::temp_dir().join(format!("lockdown-rtf7-ar-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let script = work.join("blocked.sh");
        fs::write(&script, b"echo blocked\n").expect("the temp file writes");
        let expected_abs = script.canonicalize().expect("the temp path canonicalizes");
        let shell = work.join("mysh");
        fs::copy(dash_bin(), &shell).expect("copying the shell works");
        // The whole body is ONE argument; sleep holds the shell for the snapshot.
        let mut child = Command::new(&shell)
            .args(["-c", "sleep 30; : blocked.sh"])
            .current_dir(&work)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning the shell works");
        let mut platform = LinuxPlatform::default();
        let row =
            find_process(&mut platform, child.id()).expect("the shell appears in the snapshot");
        let _ = platform.kill(child.id());
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work);

        assert!(
            row.arg_files
                .iter()
                .any(|a| Path::new(&a.path) == expected_abs.as_path()),
            "the compound's file resolved: arg_files={:?} cmdline={:?}",
            row.arg_files,
            row.cmdline
        );
    }

    /// RTF9 (RT6W-02): a child whose command line carries more than MAX_ARG_ARGS
    /// filler words before a named file flags `arg_overflow` and the bounded scan
    /// names no arg file, so a block list treats the process as blocked.
    #[test]
    fn rtf9_many_filler_args_set_overflow() {
        let work = std::env::temp_dir().join(format!("lockdown-rtf9-ov-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let script = work.join("blocked.sh");
        fs::write(&script, b"echo blocked\n").expect("the temp file writes");
        let shell = work.join("mysh");
        fs::copy(dash_bin(), &shell).expect("copying the shell works");
        let mut command = Command::new(&shell);
        command.args(["-c", "sleep 30"]);
        for _ in 0..MAX_ARG_ARGS + 1 {
            command.arg("filler");
        }
        command.arg(&script);
        for name in ENV_ARG_VARS {
            command.env_remove(name);
        }
        let mut child = command
            .current_dir(&work)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning the shell works");
        let mut platform = LinuxPlatform::default();
        let row =
            find_process(&mut platform, child.id()).expect("the child appears in the snapshot");
        let _ = platform.kill(child.id());
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work);

        assert!(
            row.arg_overflow,
            "more than MAX_ARG_ARGS fillers before {script:?} flag the overflow (RTF9)"
        );
        assert!(
            !row.arg_files
                .iter()
                .any(|f| f.path == script.to_string_lossy()),
            "the bounded scan named no arg file: arg_files={:?} cmdline={:?} (len {})",
            row.arg_files,
            row.cmdline,
            row.cmdline.len()
        );
    }

    /// RTF9 (RT6W-02): a normal child, whose command line sits far below every
    /// bound and whose named file the scan still finds, reports no overflow.
    #[test]
    fn rtf9_normal_child_reports_no_overflow() {
        let work = std::env::temp_dir().join(format!("lockdown-rtf9-ok-{}", std::process::id()));
        fs::create_dir_all(&work).expect("the temp folder is creatable");
        let script = work.join("blocked.sh");
        fs::write(&script, b"echo blocked\n").expect("the temp file writes");
        let shell = work.join("mysh");
        fs::copy(dash_bin(), &shell).expect("copying the shell works");
        let mut command = Command::new(&shell);
        for name in ENV_ARG_VARS {
            command.env_remove(name);
        }
        let mut child = command
            .args(["-c", "sleep 30", "blocked.sh"])
            .current_dir(&work)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawning the shell works");
        let mut platform = LinuxPlatform::default();
        let row =
            find_process(&mut platform, child.id()).expect("the child appears in the snapshot");
        let _ = platform.kill(child.id());
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work);

        assert!(
            !row.arg_overflow,
            "a normal command line hits no bound: arg_files={:?}",
            row.arg_files
        );
        assert!(
            row.arg_files
                .iter()
                .any(|f| f.path == script.to_string_lossy()),
            "the normal child's named file stays an arg file: arg_files={:?}",
            row.arg_files
        );
    }
}
