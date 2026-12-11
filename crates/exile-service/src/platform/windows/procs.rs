//! T13: `WinPlatform` implements `super::super::api::Platform`.
//!
//! Snapshot (R12, R30, R43, R44, R45): Toolhelp32 for pid, ppid and name;
//! `QueryFullProcessImageNameW` for the path; PE names from the file version
//! resource; SHA-256 of the file. PE names and SHA-256 are cached by
//! (path, size, last write time) so a warm snapshot stays cheap (R38).
//!
//! `file_user_writable` (R43): the process's own token is checked with AccessCheck
//! against the security descriptors of the exe and its parent folder, cached per
//! (path, pid, creation time); a failure falls back to writable when the file is
//! under the Users profile tree.

// Nothing builds on WinPlatform yet (run() is still a todo, T13's last step);
// drop this once the engine calls the platform.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};

use exile_core::model::{DEFAULT_WINDOWS_DIR, SESSION_UNKNOWN};
use exile_core::{ArgFile, Os, ProcessInfo};
use sha2::{Digest, Sha256};

use super::super::api::Platform;

use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FALSE,
    FILETIME, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, TRUE, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    CertVerifyCertificateChainPolicy, CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA,
    CERT_CHAIN_POLICY_STATUS, MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Security::{
    AccessCheck, DuplicateToken, GetTokenInformation, SecurityImpersonation, TokenUser,
    DACL_SECURITY_INFORMATION, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PRIVILEGE_SET, PSECURITY_DESCRIPTOR, TOKEN_DUPLICATE, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetLongPathNameW, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS,
    FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_WRITE_DATA,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::SystemInformation::{GetSystemWindowsDirectoryW, GetTickCount64};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, PROCESS_VM_READ,
};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetWindowLongPtrW, GetWindowTextLengthW,
    GetWindowThreadProcessId, IsWindowVisible, ShowWindow, GWL_EXSTYLE, SW_MINIMIZE,
    WS_EX_TOOLWINDOW,
};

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
/// L1 (RTF7 part 2): how many failed (empty) reads of one (pid, creation time) are
/// tried before the empty line is cached — the first read plus the next two snapshots.
const CMDLINE_FAIL_TRIES: u32 = 3;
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
/// RTF8 (RT4L-02): the separator of a path-list value on Windows.
const ENV_PATH_LIST_SEP: char = ';';
/// RTF8 (RT4L-02): at most this much of a process's environment block is read: far
/// above a normal block, so junk variables put before a watched one cannot push it out.
const ENV_READ_MAX_BYTES: usize = 16 * 1024 * 1024;
/// RTF8 (RT4L-02): the PEB read needs a 64-bit target; the offsets below (the
/// `RTL_USER_PROCESS_PARAMETERS.Environment` pointer at 0x80 and its
/// `EnvironmentSize` at 0x3F0) are x64 layouts. This fails the build elsewhere.
const _: () = assert!(std::mem::size_of::<usize>() == 8);

/// PE names and SHA-256 for one file, from a blizzard of version-resource reads, plus
/// the `file_user_writable` answer computed for the process that this entry served (R43).
#[derive(Clone, Debug, Default)]
struct FileNames {
    original_filename: Option<String>,
    product_name: Option<String>,
    sha256: Option<String>,
    user_writable: bool,
    /// R1 addendum (22 Nov 2026): see [`microsoft_signed`]; checked only when
    /// [`needs_signature`] holds.
    microsoft_signed: bool,
    /// R43 addendum (27 Nov 2026): the publisher of a user-writable file, so an allowed
    /// app that updated itself still matches (`exile_client::trusted_signer`); read only
    /// for user-writable files, `None` for every other file.
    signer: Option<String>,
}

/// Cache key of a `FileNames` entry: (path, size, last write time, salt). The salt is the
/// process creation time of a USER-WRITABLE file and 0 for a protected one, so every new
/// process of a user-writable exe is hashed again while protected files keep one entry (R43).
type FileNameKey = (String, u64, u64, u64);

/// Cache key of one `process_writable` answer: (path, pid, creation time). The pid's
/// creation time names the process instance, so a reused pid never inherits a stale
/// answer (R43).
type WriteKey = (String, u32, u64);

/// How long one ancestor-folder answer stays in [`WinPlatform`]'s walk cache (R43).
const ANCESTOR_TTL: Duration = Duration::from_secs(60);

pub struct WinPlatform {
    name_cache: HashMap<FileNameKey, FileNames>,
    write_cache: HashMap<WriteKey, bool>,
    /// R43: one ancestor answer per (folder, token user SID), living 60 s.
    ancestor_cache: HashMap<(String, String), (bool, Instant)>,
    /// R2: the read command line per (pid, creation time), so each process is
    /// read once.
    cmdline_cache: HashMap<(u32, u64), Vec<String>>,
    /// L1 (RTF7 part 2): failed (empty) cmdline reads so far per (pid, creation
    /// time); the 3rd failed read caches the empty line (see [`Self::cached_cmdline`]).
    cmdline_fails: HashMap<(u32, u64), u32>,
    /// RTF5: the process cwd per (pid, creation time), read from its PEB when the
    /// command line names a relative path; `None` when Windows does not answer.
    cwd_cache: HashMap<(u32, u64), Option<String>>,
    /// RTF5: SHA-256 of one arg file, keyed by (lowercased path, size, modified
    /// time in ns). Block side only, so no per-process salt (R43). Known limit: a
    /// file rewritten in place to the same size with its time set back keeps its
    /// old hash; its path and name are still checked.
    arg_sha_cache: HashMap<(String, u64, u64), Option<String>>,
    /// RTF7 part 2: the resolved arg-file paths per (pid, creation time), with the
    /// RTF9 `arg_overflow` flag of the scan and the mono time in ms they were
    /// resolved. The command line and cwd of a process never change; files named
    /// on it are re-checked every 5 s so one created after start is still found
    /// within 5 s.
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
    /// carry, per (pid, creation time) like the cwd cache, with a true overflow flag
    /// when the read cut the environ block short so a watched value may sit past
    /// [`ENV_READ_MAX_BYTES`]; read once per process instance, a failed read is not
    /// cached (the next snapshot retries).
    env_args_cache: HashMap<(u32, u64), (Vec<String>, bool)>,
    /// Fix 4: the real Windows folder, read once in `new` (`system_windows_dir`).
    windows_dir: String,
}

impl Default for WinPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl WinPlatform {
    pub fn new() -> Self {
        WinPlatform {
            name_cache: HashMap::new(),
            write_cache: HashMap::new(),
            ancestor_cache: HashMap::new(),
            cmdline_cache: HashMap::new(),
            cmdline_fails: HashMap::new(),
            cwd_cache: HashMap::new(),
            arg_sha_cache: HashMap::new(),
            arg_paths_cache: HashMap::new(),
            arg_files_on: true,
            arg_hash_sizes: Vec::new(),
            arg_hash_any: true,
            env_args_cache: HashMap::new(),
            windows_dir: system_windows_dir(),
        }
    }

    /// PE names, SHA-256 and the user-writable flag for the file `path` as seen from
    /// process `pid`, cached by (path, size, last write time) plus a creation-time salt
    /// for user-writable files, so the hash of an editable exe is re-read once per process.
    fn file_names(&mut self, path: &str, pid: u32) -> FileNames {
        let (size, mtime) = match fs::metadata(path) {
            Ok(m) => (
                m.len(),
                m.modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0),
            ),
            Err(_) => return FileNames::default(),
        };
        // One token + ACL check per (file, process): the token cannot change while the
        // process lives, and the key's creation time guards against pid reuse.
        let creation = process_creation(pid);
        let write_key: WriteKey = (path.to_lowercase(), pid, creation);
        let user_writable = match self.write_cache.get(&write_key) {
            Some(writable) => *writable,
            None => {
                let writable = self
                    .process_writable(path, pid)
                    .unwrap_or_else(|| under_users_dir(path));
                if self.write_cache.len() >= 20_000 {
                    self.write_cache.clear();
                }
                self.write_cache.insert(write_key, writable);
                writable
            }
        };
        let salt = if user_writable { creation } else { 0 };
        let key: FileNameKey = (path.to_lowercase(), size, mtime, salt);
        if let Some(v) = self.name_cache.get(&key) {
            return v.clone();
        }
        // The same reader the app used to record the list entry, so both sides agree.
        let (original_filename, product_name) = exile_client::pe_strings(path);
        let value = FileNames {
            original_filename,
            product_name,
            sha256: file_sha256(path),
            user_writable,
            microsoft_signed: needs_signature(path) && microsoft_signed(path),
            signer: if user_writable {
                exile_client::trusted_signer(path)
            } else {
                None
            },
        };
        // Guard the cache so a long session with moving files cannot grow it forever.
        if self.name_cache.len() >= 20_000 {
            self.name_cache.clear();
        }
        self.name_cache.insert(key, value.clone());
        value
    }

    /// R43: may the process `pid` write the file `path`? Checks the token of the
    /// process against the security descriptor of the file (FILE_WRITE_DATA or
    /// DELETE) and of its parent folder (FILE_ADD_FILE or FILE_DELETE_CHILD), then
    /// walks the folder chain above the parent with the same four rights, because
    /// a folder the token may rename hands the whole path below it over (R43).
    /// `None` when the check could not run: no process handle, no token, or an
    /// unreadable descriptor; the caller then falls back to [`under_users_dir`].
    fn process_writable(&mut self, path: &str, pid: u32) -> Option<bool> {
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if process.is_null() || process == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let open = unsafe { OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) };
        unsafe { CloseHandle(process) };
        if open == FALSE {
            return None;
        }
        // AccessCheck reads an impersonation-level token.
        let mut duplicate: HANDLE = std::ptr::null_mut();
        let dup = unsafe { DuplicateToken(token, SecurityImpersonation, &mut duplicate) };
        unsafe { CloseHandle(token) };
        if dup == FALSE {
            return None;
        }
        let file_writable = access_allows(duplicate, path, FILE_WRITE_DATA)
            || access_allows(duplicate, path, DELETE);
        let folder_writable = parent_folder(path).is_some_and(|folder| {
            access_allows(duplicate, &folder, FILE_ADD_FILE)
                || access_allows(duplicate, &folder, FILE_DELETE_CHILD)
        });
        let ancestor_writable = self.ancestor_writable(duplicate, path);
        unsafe { CloseHandle(duplicate) };
        Some(file_writable || folder_writable || ancestor_writable)
    }

    /// R43: may the process's token rename or refill any folder in the chain above
    /// `path`, up to the drive root? Each folder is one AccessCheck for the same
    /// write-family rights; answers are cached per (folder, token user SID) for 60 s
    /// (`ANCESTOR_TTL`) so one process walk does not repeat another's folders.
    fn ancestor_writable(&mut self, token: HANDLE, path: &str) -> bool {
        let sid = token_user_sid(token);
        let mut folder = parent_folder(path);
        while let Some(name) = folder {
            let key = (name.to_lowercase(), sid.clone());
            let now = Instant::now();
            let cached = self.ancestor_cache.get(&key).copied();
            let ok = match cached {
                Some((ok, at)) if now.duration_since(at) < ANCESTOR_TTL => ok,
                _ => {
                    let ok = access_allows(token, &name, FILE_ADD_SUBDIRECTORY)
                        || access_allows(token, &name, FILE_ADD_FILE)
                        || access_allows(token, &name, FILE_DELETE_CHILD)
                        || access_allows(token, &name, DELETE);
                    if self.ancestor_cache.len() >= 20_000 {
                        self.ancestor_cache.clear();
                    }
                    self.ancestor_cache.insert(key, (ok, now));
                    ok
                }
            };
            if ok {
                return true;
            }
            folder = parent_folder(&name);
        }
        false
    }

    /// The command line of `pid`, read once per (pid, creation time): the cache key
    /// names the process instance, so a reused pid cannot inherit a stale line (R2).
    /// A successful (non-empty) read is cached at once (L1). A failed (empty) read
    /// is retried on the next two snapshots only — a line a process is not giving
    /// yet can appear a moment later — and after the 3rd failed read the empty line
    /// is cached like a success, so a protected or system process costs three
    /// OpenProcess attempts in total, not one per snapshot for as long as it lives.
    fn cached_cmdline(&mut self, pid: u32) -> Vec<String> {
        let key = (pid, process_creation(pid));
        if let Some(line) = self.cmdline_cache.get(&key) {
            return line.clone();
        }
        let line = process_open_cmdline(pid);
        if line.is_empty() {
            let fails = self.cmdline_fails.entry(key).or_insert(0);
            *fails += 1;
            if *fails < CMDLINE_FAIL_TRIES {
                return line;
            }
        } else {
            self.cmdline_fails.remove(&key);
        }
        if self.cmdline_cache.len() >= 20_000 {
            self.cmdline_cache.clear();
            self.cmdline_fails.clear();
        }
        self.cmdline_cache.insert(key, line.clone());
        line
    }

    /// RTF5: the current directory of process `pid`, read from its PEB, once per
    /// (pid, creation time) like the cmdline cache; `None` when Windows does not answer.
    fn process_cwd(&mut self, pid: u32) -> Option<String> {
        let creation = process_creation(pid);
        let key = (pid, creation);
        if let Some(cwd) = self.cwd_cache.get(&key) {
            return cwd.clone();
        }
        let cwd = read_process_cwd(pid);
        if self.cwd_cache.len() >= 20_000 {
            self.cwd_cache.clear();
        }
        self.cwd_cache.insert(key, cwd.clone());
        cwd
    }

    /// SHA-256 of one arg file, cached by (lowercased path, size, modified time in ns)
    /// so the second snapshot reads no bytes. Block side only, so no per-process salt
    /// and no PE names or AccessCheck walk ([`Self::file_names`]) are spent on an arg
    /// file. RTF8 (RT4L-01): the size gate lives in the caller
    /// ([`Self::arg_files_from_cmdline`]), so a file of any size is hashed here when
    /// its size matches an enforcing entry.
    fn arg_file_sha256(&mut self, path: &str, size: u64, mtime_ns: u64) -> Option<String> {
        let key = (path.to_lowercase(), size, mtime_ns);
        if let Some(hash) = self.arg_sha_cache.get(&key) {
            return hash.clone();
        }
        let hash = file_sha256(path);
        if self.arg_sha_cache.len() >= 20_000 {
            self.arg_sha_cache.clear();
        }
        self.arg_sha_cache.insert(key, hash.clone());
        hash
    }

    /// RTF5: the existing regular files the command line names, resolved to absolute
    /// paths, plus their SHA-256, and the RTF9 `arg_overflow` flag: true when any
    /// scan bound was hit and a named file can no longer be read and hashed. The
    /// first [`MAX_ARG_ARGS`] arguments after argv[0] are read — a scan bound, not a
    /// positional window (RT4W-02) — and only a candidate that exists and is a
    /// regular file stays; the process's own exe is skipped. At most
    /// [`MAX_ARG_FILES`] files per process.
    ///
    /// RTF7 part 2: the resolving half is cached per (pid, creation time) for
    /// [`ARG_PATHS_TTL_MS`] (see [`Self::resolved_arg_paths`]); every snapshot then
    /// only stats each cached path for its size and time and answers the hash from
    /// [`Self::arg_file_sha256`], so a changed file is still re-hashed.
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
            // 32 MiB, as before; any other file keeps its path with no hash. The hash
            // comes from the plain arg-file cache, not from [`Self::file_names`]: an
            // arg file needs no PE names and no per-process writable walk.
            let size = meta.len();
            let sha256 = if self.arg_hash_sizes.contains(&size)
                || (self.arg_hash_any && size <= MAX_ARG_HASH_BYTES)
            {
                self.arg_file_sha256(&path, size, meta_mtime_ns(&meta))
            } else {
                None
            };
            out.push(ArgFile { path, sha256 });
        }
        (out, overflow)
    }

    /// RTF7 part 2: the resolved arg-file paths of one process, from the candidate
    /// scan of [`Self::scan_arg_paths`], cached per (pid, creation time) with the
    /// RTF9 flag and the mono time in ms of the scan; a list younger than
    /// [`ARG_PATHS_TTL_MS`] is reused as it stands, an older one is resolved again.
    fn resolved_arg_paths(
        &mut self,
        pid: u32,
        cmdline: &[String],
        own_exe: &str,
    ) -> (Vec<String>, bool) {
        let key = (pid, process_creation(pid));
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
    /// variables carry, read from its PEB environment block once per (pid, creation
    /// time) like the cwd cache, with a true overflow flag when the read cut the
    /// block short so a watched value may sit past [`ENV_READ_MAX_BYTES`]; a failed
    /// read is not cached, so the next snapshot tries again. A path-list value
    /// splits on ';' first, every other watched value is one extra argument, and the
    /// same splitting and filters as command-line arguments apply to each
    /// ([`Self::scan_arg_paths`]).
    fn env_extra_args(&mut self, pid: u32) -> (Vec<String>, bool) {
        let key = (pid, process_creation(pid));
        if let Some((args, truncated)) = self.env_args_cache.get(&key) {
            return (args.clone(), *truncated);
        }
        let Some((args, truncated)) = read_env_args(pid) else {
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
    /// hands over its value, quotes come off, and a relative path resolves against
    /// the PEB cwd read above; when that read fails, the relative arguments of that
    /// process are skipped. A candidate stays only when it exists and is a regular
    /// file; the process's own exe is skipped. The scan stops after
    /// [`MAX_ARG_CANDIDATES`] candidates in total. Paths dedupe (case-insensitive
    /// on Windows); at most [`MAX_ARG_FILES`] files per process. No hashing here:
    /// [`Self::arg_files_from_cmdline`] answers it from the hash cache.
    ///
    /// RTF8 (RT4L-02): the values of the watched environment variables ride in as
    /// extra arguments ([`Self::env_extra_args`]), so the same [`arg_candidates`]
    /// splitting and the same filters apply to them.
    ///
    /// RTF9 (RT6W-02): the watched environment values are scanned FIRST, then the
    /// command line, so a bound below can never hide a watched value behind
    /// command-line noise, and the second half of the pair is the flag: true when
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
        // The PEB cwd is read lazily, once, and only when a relative candidate needs it.
        let mut cwd: Option<String> = None;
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
                // RTF9 (RT6W-02): a word an argument parser eats is never a file, and
                // a candidate is counted only after the cheap option/bare-word
                // pre-filter, so free filler words cost nothing. After
                // MAX_ARG_CANDIDATES candidates that can name a file, the scan of
                // this process stops.
                if candidate.starts_with('-')
                    || candidate.starts_with('/')
                    || !candidate.contains(['\\', '/', '.'])
                {
                    continue;
                }
                if read >= MAX_ARG_CANDIDATES {
                    overflow = true;
                    break 'args;
                }
                read += 1;
                if !is_absolute_windows(&candidate) {
                    if cwd.is_none() {
                        cwd = self.process_cwd(pid);
                    }
                    // A relative candidate with no readable cwd is skipped, not guessed.
                    let Some(base) = &cwd else { continue };
                    candidate = format!("{}\\{}", base.trim_end_matches('\\'), candidate);
                }
                if paths_equal_windows(&candidate, own_exe) {
                    continue; // the process's own exe is not its argument file
                }
                let dedupe = candidate.to_lowercase();
                if seen.contains(&dedupe) {
                    continue;
                }
                let Ok(meta) = fs::metadata(&candidate) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                seen.push(dedupe);
                out.push(candidate);
                if out.len() >= MAX_ARG_FILES {
                    overflow = true;
                    break 'args;
                }
            }
        }
        (out, overflow)
    }
}

impl Platform for WinPlatform {
    fn os(&self) -> Os {
        Os::Windows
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
        // Pass 1: pid, ppid and name for every process (R30).
        let mut raw: Vec<(u32, u32, String)> = Vec::new();
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if unsafe { Process32FirstW(snap, &mut entry) } != FALSE {
                loop {
                    raw.push((
                        entry.th32ProcessID,
                        entry.th32ParentProcessID,
                        u16_to_string(&entry.szExeFile),
                    ));
                    if unsafe { Process32NextW(snap, &mut entry) } == FALSE {
                        break;
                    }
                }
            }
            unsafe { CloseHandle(snap) };
        }

        // Pass 2: path, session, PE names and SHA-256 for each process.
        let mut list: Vec<ProcessInfo> = raw
            .iter()
            .map(|(pid, ppid, name)| {
                let path = process_path(*pid).unwrap_or_default();
                let session = process_session(*pid);
                ProcessInfo {
                    pid: *pid,
                    ppid: *ppid,
                    path: path.clone(),
                    name: name.clone(),
                    original_filename: None,
                    product_name: None,
                    sha256: None,
                    session,
                    has_window: false,
                    file_user_writable: false,
                    microsoft_signed: false,
                    cmdline: Vec::new(),
                    arg_files: Vec::new(),
                    arg_overflow: false,
                    signer: None,
                }
            })
            .collect();
        let names: Vec<FileNames> = list
            .iter()
            .map(|p| {
                if p.path.is_empty() {
                    FileNames::default()
                } else {
                    self.file_names(&p.path, p.pid)
                }
            })
            .collect();
        for (p, n) in list.iter_mut().zip(names) {
            p.original_filename = n.original_filename;
            p.product_name = n.product_name;
            p.sha256 = n.sha256;
            p.file_user_writable = n.user_writable;
            p.microsoft_signed = n.microsoft_signed;
            p.signer = n.signer;
            p.cmdline = self.cached_cmdline(p.pid);
            // RTF5, RTF9 (RT6W-02): arg files only while a block can act, and a scan
            // bound hit flags the process, so a cut-off scan cannot hide a blocked
            // file from the block side; an idle snapshot reads no cwd and no environ.
            let (arg_files, arg_overflow) = if self.arg_files_on {
                self.arg_files_from_cmdline(p.pid, &p.cmdline, &p.path)
            } else {
                (Vec::new(), false)
            };
            p.arg_files = arg_files;
            p.arg_overflow = arg_overflow;
        }

        // Pass 3: which process owns a visible top-level window (R30).
        let mut idx: HashMap<u32, usize> = HashMap::new();
        for (i, p) in list.iter().enumerate() {
            idx.entry(p.pid).or_insert(i);
        }
        let mut ctx = TopWinCtx { wins: Vec::new() };
        let ctx_ptr = &mut ctx as *mut TopWinCtx;
        unsafe { EnumWindows(Some(collect_top_windows), ctx_ptr as LPARAM) };
        for (hwnd, pid) in ctx.wins {
            // A window of ApplicationFrameHost.exe stands for a real app (R30): take the child window's pid.
            let owner = match idx.get(&pid).and_then(|&i| list.get(i)) {
                Some(p) if is_frame_host_name(&p.name) => {
                    let mut child = ChildWinCtx {
                        frame_pid: pid,
                        found: None,
                    };
                    unsafe {
                        EnumChildWindows(
                            hwnd,
                            Some(find_child_pid),
                            &mut child as *mut ChildWinCtx as LPARAM,
                        )
                    };
                    child.found
                }
                _ => Some(pid),
            };
            if let Some(owner) = owner {
                if let Some(&i) = idx.get(&owner) {
                    list[i].has_window = true;
                }
            }
        }

        list
    }

    fn minimize(&mut self, pid: u32) -> bool {
        let mut ctx = MinCtx { pid, count: 0 };
        let ctx_ptr = &mut ctx as *mut MinCtx;
        unsafe { EnumWindows(Some(minimize_windows), ctx_ptr as LPARAM) };
        ctx.count > 0
    }

    fn kill(&mut self, pid: u32) -> bool {
        // 0 is the idle process and 4 is the kernel ("System"); never try to stop them.
        if pid == 0 || pid == 4 {
            return false;
        }
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, FALSE, pid) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            // RT6W-01: one line per pid, read once, not one line per failed kill (the
            // tick retries every 500 ms while the block runs).
            let err = std::io::Error::last_os_error();
            log_kill_open_failure(pid, &err);
            return false;
        }
        let ok = unsafe { TerminateProcess(handle, 1) } != FALSE;
        unsafe { CloseHandle(handle) };
        ok
    }

    fn mono_ms(&self) -> i64 {
        (unsafe { GetTickCount64() }) as i64
    }

    fn awake_ms(&self) -> i64 {
        // Not GetTickCount64: it adds the sleep time, which Windows measures with the RTC, and
        // the RTC can be set in the firmware while the machine sleeps or hibernates.
        let mut ticks: u64 = 0;
        // SAFETY: QueryUnbiasedInterruptTime writes one u64 into our stack variable.
        if unsafe { QueryUnbiasedInterruptTime(&mut ticks) } == 0 {
            return 0;
        }
        (ticks / 10_000) as i64
    }

    fn boot_id(&self) -> String {
        let subkey = wide_string(
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
        );
        let value = wide_string("BootId");
        let mut data: u32 = 0;
        let mut size: u32 = 4;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                std::ptr::addr_of_mut!(data).cast(),
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS {
            data.to_string()
        } else {
            String::new()
        }
    }

    fn windows_dir(&self) -> String {
        self.windows_dir.clone()
    }

    fn chrome_hashes(&mut self) -> Vec<String> {
        let roots = [
            std::env::var("ProgramFiles").ok(),
            std::env::var("ProgramFiles(x86)").ok(),
            std::env::var("LOCALAPPDATA").ok(),
        ];
        let mut out: Vec<String> = Vec::new();
        for root in roots.iter().flatten() {
            let path = format!("{}\\Google\\Chrome\\Application\\chrome.exe", root);
            if let Some(hash) = self.file_names(&path, 0).sha256 {
                if !out.contains(&hash) {
                    out.push(hash);
                }
            }
        }
        out
    }
}

fn wide_string(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// RT6W-01: the pids whose failed `OpenProcess` line was already logged. A user can set an
/// empty DACL on their own running process, so the kill call fails with ERROR_ACCESS_DENIED
/// every 500 ms while the block runs; one line per pid keeps the log readable.
static KILL_OPEN_LOGGED: std::sync::LazyLock<Mutex<HashSet<u32>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashSet::new()));

/// Log the first `OpenProcess` failure of `pid` (RT6W-01). The set is dropped once it
/// passes [`KILL_LOG_CAP`] entries, so a stream of new pids cannot grow it for ever.
/// ERROR_INVALID_PARAMETER (87) means no process has that pid any more: it exited between
/// the snapshot and the kill, as an app's helpers do when the app closes first (laptop log,
/// 10 Dec 2026 12:46:54, five Slack helpers). That is not a cleared DACL, so it logs nothing.
fn log_kill_open_failure(pid: u32, err: &std::io::Error) {
    const KILL_LOG_CAP: usize = 1000;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER) {
        return;
    }
    let Ok(mut logged) = KILL_OPEN_LOGGED.lock() else {
        return; // a poisoned set only silences a log line, never the kill itself
    };
    if logged.contains(&pid) {
        return;
    }
    if logged.len() >= KILL_LOG_CAP {
        logged.clear();
    }
    logged.insert(pid);
    eprintln!(
        "[exiled] OpenProcess(PROCESS_TERMINATE) failed for pid {pid}: {err} (RT6W-01: the process's user may have cleared its DACL)"
    );
}

fn u16_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len])
        .to_string_lossy()
        .into_owned()
}

fn is_frame_host_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("applicationframehost.exe")
}

/// Full image path of `pid`, from `QueryFullProcessImageNameW`, in the long form
/// ([`long_path`], R43 addendum, 22 Nov 2026).
pub(crate) fn process_path(pid: u32) -> Option<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut size = 512usize;
    let out = loop {
        if size > 32_768 {
            break None;
        }
        let mut buf = vec![0u16; size];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        } != FALSE;
        if ok {
            buf.truncate(len as usize);
            break Some(long_path(&u16_to_string(&buf)));
        }
        // Windows asked for room (the path is long); grow and read again.
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            break None;
        }
        size *= 4;
    };
    unsafe { CloseHandle(handle) };
    out
}

/// Session id of `pid`. When Windows does not answer, [`SESSION_UNKNOWN`], never session 0.
/// The policy does not enforce such a process (R45 addendum, 21 Nov 2026): the lookup fails
/// only for a process the service cannot open (it has SeDebugPrivilege), and then the kill
/// cannot open it either, so blocking it only logged closes that never happened.
pub(crate) fn process_session(pid: u32) -> u32 {
    let mut session: u32 = SESSION_UNKNOWN;
    if unsafe { ProcessIdToSessionId(pid, &mut session) } == FALSE {
        return SESSION_UNKNOWN;
    }
    session
}

/// R43 addendum (22 Nov 2026): the long spelling of `path`, so an app started through an 8.3
/// short name (`C:\PROGRA~1\MyApp\app.exe`) still matches its allow entry
/// (`C:\Program Files\MyApp\app.exe`). A `\\?\` prefix is dropped first. Only a path with a
/// `~` can hold a short name, so other paths cost no file-system call. On any failure the
/// path comes back as it was (without the prefix). Links, junctions and subst drives are
/// not resolved here on purpose: a link read by path at snapshot time can be pointed
/// somewhere else after the program started, and a blocked program would then look like an
/// allowed one; a short name always names the same entry in the same folder.
pub(crate) fn long_path(path: &str) -> String {
    let plain = strip_verbatim(path);
    if !plain.contains('~') {
        return plain;
    }
    let wide = wide_string(&plain);
    let mut size = 512usize;
    loop {
        let mut buf = vec![0u16; size];
        let room = buf.len() as u32;
        let len = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), room) } as usize;
        if len == 0 {
            return plain;
        }
        if len < buf.len() {
            buf.truncate(len);
            return strip_verbatim(&u16_to_string(&buf));
        }
        // `len` is the room it needs (with the terminating zero); grow once and read again.
        if size > 32_768 {
            return plain;
        }
        size = len + 1;
    }
}

/// Drop a Win32 verbatim prefix: `\\?\C:\x` -> `C:\x`, `\\?\UNC\srv\share` ->
/// `\\srv\share`. Any other path comes back unchanged.
pub(crate) fn strip_verbatim(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return rest.to_string();
        }
    }
    path.to_string()
}

/// The real Windows folder, read once (fix 4, 21 Nov 2026): `GetSystemWindowsDirectoryW` (the
/// shared folder, also under Terminal Services), then `%SystemRoot%`, then the stock
/// `C:\Windows`.
pub fn system_windows_dir() -> String {
    let mut buf = vec![0u16; 260];
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        buf.truncate(len);
        return u16_to_string(&buf);
    }
    match std::env::var("SystemRoot") {
        Ok(root) if !root.trim().is_empty() => root,
        _ => DEFAULT_WINDOWS_DIR.to_string(),
    }
}

/// One AccessCheck of `access` against the descriptor of the file or folder `path` (R43).
fn access_allows(token: HANDLE, path: &str, access: u32) -> bool {
    let wide = wide_string(path);
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if err != ERROR_SUCCESS || descriptor.is_null() {
        return false;
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut privileges: PRIVILEGE_SET = unsafe { std::mem::zeroed() };
    let mut privilege_len = std::mem::size_of::<PRIVILEGE_SET>() as u32;
    let mut granted: u32 = 0;
    let mut allowed = FALSE;
    let ok = unsafe {
        AccessCheck(
            descriptor,
            token,
            access,
            &mapping,
            &mut privileges,
            &mut privilege_len,
            &mut granted,
            &mut allowed,
        )
    } != FALSE
        && allowed != FALSE;
    unsafe { LocalFree(descriptor) };
    ok
}

/// The file name's parent folder, with the trailing backslash trimmed (R43).
fn parent_folder(path: &str) -> Option<String> {
    Path::new(path)
        .parent()
        .map(|folder| {
            let mut text = folder.to_string_lossy().into_owned();
            while text.ends_with('\\') && text.len() > 3 {
                text.pop();
            }
            text
        })
        .filter(|folder| !folder.is_empty())
}

/// The command line arguments of `pid` (R2): one PROCESS_QUERY_LIMITED_INFORMATION
/// handle, then [`process_cmdline`]. Empty when the handle cannot be opened.
fn process_open_cmdline(pid: u32) -> Vec<String> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if process.is_null() || process == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let line = process_cmdline(process);
    unsafe { CloseHandle(process) };
    line
}

/// The command line of the process behind `handle`, split into its arguments the
/// way CommandLineToArgvW splits a line (R2). NtQueryInformationProcess with class
/// 60 writes a UNICODE_STRING whose Buffer points into the same buffer, so the
/// first call only names the size. Any failure leaves the list empty, so the core's
/// rules just see an app without arguments.
fn process_cmdline(handle: HANDLE) -> Vec<String> {
    // The first call fails by design and fills `size` with the room needed.
    let mut size: u32 = 0;
    let _ = unsafe {
        NtQueryInformationProcess(
            handle,
            ProcessCommandLineInformation,
            std::ptr::null_mut(),
            0,
            &mut size,
        )
    };
    if size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            ProcessCommandLineInformation,
            buf.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    if status < 0 {
        return Vec::new();
    }
    // UNICODE_STRING at the front: the line's bytes and a Buffer pointer into this
    // buffer, so the stated length must stay inside what the call actually filled.
    let head = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<UNICODE_STRING>()) };
    let base = buf.as_ptr() as usize;
    let words = head.Length as usize / 2;
    if words == 0
        || ((head.Buffer as usize) < base)
        || ((head.Buffer as usize) + (head.Length as usize) > base + buf.len())
    {
        return Vec::new();
    }
    let line: Vec<u16> = unsafe { std::slice::from_raw_parts(head.Buffer, words) }.to_vec();
    let mut line = line;
    line.push(0);
    let mut argc: i32 = 0;
    // SAFETY: CommandLineToArgvW only reads the null-terminated line we built.
    let argv = unsafe { CommandLineToArgvW(line.as_ptr(), &mut argc) };
    if argv.is_null() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(argc.max(0) as usize);
    for i in 0..argc.max(0) as usize {
        let arg = unsafe { *argv.add(i) };
        if arg.is_null() {
            continue;
        }
        let mut len = 0usize;
        // SAFETY: argv entries are null-terminated; u16_to_string stops at the nul.
        unsafe {
            while *arg.add(len) != 0 {
                len += 1;
            }
        }
        out.push(u16_to_string(unsafe {
            std::slice::from_raw_parts(arg, len)
        }));
    }
    unsafe { LocalFree(argv.cast()) };
    out
}

/// The token user's SID in text form, or "" when Windows does not say: the key that
/// keeps one folder's ancestor answer shared by every process of the same user (R43).
fn token_user_sid(token: HANDLE) -> String {
    let mut size: u32 = 0;
    if unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size) } != FALSE
        || size == 0
    {
        return String::new();
    }
    // TokenUser's layout starts with a pointer, so a u64 buffer keeps it aligned.
    let mut buf = vec![0u64; size.div_ceil(8) as usize];
    if unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size, &mut size) }
        == FALSE
    {
        return String::new();
    }
    let user = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid = user.User.Sid;
    if sid.is_null() {
        return String::new();
    }
    let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == FALSE || text.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
    }
    let out = u16_to_string(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe { LocalFree(text.cast()) };
    out
}

/// True when `path` is inside the Users profile tree: under `C:\Users\` on the standard
/// layout, otherwise under USERPROFILE's parent (R43).
fn under_users_dir(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    if low.starts_with("c:\\users\\") {
        return true;
    }
    let profile = match std::env::var("USERPROFILE") {
        Ok(profile) => profile,
        Err(_) => return false,
    };
    match Path::new(&profile).parent() {
        Some(root) if !root.as_os_str().is_empty() => low.starts_with(&format!(
            "{}\\",
            root.to_string_lossy().to_ascii_lowercase()
        )),
        _ => false,
    }
}

/// FILETIME (100 ns ticks) of when process `pid` started: the salt that keys a
/// user-writable exe's hash once per process (R43). 0 when Windows does not answer.
fn process_creation(pid: u32) -> u64 {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if process.is_null() || process == INVALID_HANDLE_VALUE {
        return 0;
    }
    let (mut created, mut exit, mut kernel, mut user) = (
        FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
    );
    let ok = unsafe { GetProcessTimes(process, &mut created, &mut exit, &mut kernel, &mut user) };
    unsafe { CloseHandle(process) };
    if ok == FALSE {
        return 0;
    }
    ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64
}

/// The file's last write time in nanoseconds since the epoch; 0 when it cannot be read.
/// R1 addendum (22 Nov 2026): only OneDrive's FileCoAuth.exe needs its signature read
/// (`exile_core::exempt::is_onedrive_coauth`), so no other file pays for the check.
fn needs_signature(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case("FileCoAuth.exe"))
}

/// R1 addendum (22 Nov 2026): true when the file `path` has a valid embedded Authenticode
/// signature (WinVerifyTrust) and the signer's chain ends in a Microsoft product root
/// (`CERT_CHAIN_POLICY_MICROSOFT_ROOT`, product or application root, which checks the
/// root's key, so a root that a user added does not pass). No revocation check and no network fetch, so a snapshot never
/// waits on the network; a file without a signature or with a bad one is false.
fn microsoft_signed(path: &str) -> bool {
    let wide = wide_string(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE as HWND,
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    let mut ok = false;
    if status == 0 {
        let prov = unsafe { WTHelperProvDataFromStateData(data.hWVTStateData) };
        if !prov.is_null() {
            let signer = unsafe { WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) };
            if !signer.is_null() {
                let chain = unsafe { (*signer).pChainContext };
                if !chain.is_null() {
                    // Microsoft signs with product roots (Root Certificate Authority
                    // 2010, for OneDrive) and with its application root (2011, for Edge),
                    // and the policy checks the second only with the flag: either passes.
                    ok = [
                        0,
                        MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
                    ]
                    .into_iter()
                    .any(|flags| {
                        let para = CERT_CHAIN_POLICY_PARA {
                            cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
                            dwFlags: flags,
                            ..Default::default()
                        };
                        let mut policy = CERT_CHAIN_POLICY_STATUS {
                            cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
                            ..Default::default()
                        };
                        let called = unsafe {
                            CertVerifyCertificateChainPolicy(
                                CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                                chain,
                                &para,
                                &mut policy,
                            )
                        };
                        called != FALSE && policy.dwError == 0
                    });
                }
            }
        }
    }
    // Free the state WinVerifyTrust kept for the helper calls above.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE as HWND,
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    ok
}

fn meta_mtime_ns(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn file_sha256(path: &str) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect(),
    )
}

struct TopWinCtx {
    wins: Vec<(HWND, u32)>,
}

/// Visible top-level windows only: skip empty titles and tool windows.
unsafe extern "system" fn collect_top_windows(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &mut *(lparam as *mut TopWinCtx);
    if IsWindowVisible(hwnd) == FALSE {
        return TRUE;
    }
    if GetWindowTextLengthW(hwnd) == 0 {
        return TRUE;
    }
    if GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_TOOLWINDOW as isize != 0 {
        return TRUE;
    }
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != 0 {
        ctx.wins.push((hwnd, pid));
    }
    TRUE
}

/// When the pid differs, the child window names the real process behind the host frame.
struct ChildWinCtx {
    frame_pid: u32,
    found: Option<u32>,
}

unsafe extern "system" fn find_child_pid(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &mut *(lparam as *mut ChildWinCtx);
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != 0 && pid != ctx.frame_pid {
        ctx.found = Some(pid);
        return FALSE;
    }
    TRUE
}

struct MinCtx {
    pid: u32,
    count: u32,
}

unsafe extern "system" fn minimize_windows(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &mut *(lparam as *mut MinCtx);
    if IsWindowVisible(hwnd) == FALSE {
        return TRUE;
    }
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid == ctx.pid {
        ShowWindow(hwnd, SW_MINIMIZE);
        ctx.count += 1;
    }
    TRUE
}

/// The current directory of process `pid`, read from its PEB: one
/// PROCESS_QUERY_INFORMATION | PROCESS_VM_READ handle, NtQueryInformationProcess with
/// ProcessBasicInformation, then ReadProcessMemory of the PEB's ProcessParameters
/// pointer (x64 offset 0x20) and of the CURDIR's DosPath UNICODE_STRING (x64 offset
/// 0x38 in RTL_USER_PROCESS_PARAMETERS). `None` when Windows does not answer.
fn read_process_cwd(pid: u32) -> Option<String> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if process.is_null() || process == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut pbi: ProcessBasicInformation_block = std::mem::zeroed();
        let status = NtQueryInformationProcess(
            process,
            ProcessBasicInformation,
            std::ptr::addr_of_mut!(pbi).cast(),
            std::mem::size_of::<ProcessBasicInformation_block>() as u32,
            std::ptr::null_mut(),
        );
        if status < 0 {
            CloseHandle(process);
            return None;
        }
        let peb = pbi.peb_base_address;
        if peb.is_null() {
            CloseHandle(process);
            return None;
        }
        // x64 PEB: RTL_USER_PROCESS_PARAMETERS sits at offset 0x20.
        let mut params: *mut u8 = std::ptr::null_mut();
        let ok = ReadProcessMemory(
            process,
            (peb as usize + 0x20) as *const u8 as *const core::ffi::c_void,
            std::ptr::addr_of_mut!(params).cast(),
            std::mem::size_of::<*mut u8>(),
            std::ptr::null_mut(),
        );
        if ok == FALSE || params.is_null() {
            CloseHandle(process);
            return None;
        }
        // RTL_USER_PROCESS_PARAMETERS + 0x38 (x64): CurrentDirectory, a CURDIR whose
        // first field is the DosPath UNICODE_STRING.
        let mut dos: UNICODE_STRING = std::mem::zeroed();
        let ok = ReadProcessMemory(
            process,
            (params as usize + 0x38) as *const u8 as *const core::ffi::c_void,
            std::ptr::addr_of_mut!(dos).cast(),
            std::mem::size_of::<UNICODE_STRING>(),
            std::ptr::null_mut(),
        );
        if ok == FALSE || dos.Length == 0 || dos.Buffer.is_null() {
            CloseHandle(process);
            return None;
        }
        let mut buf = vec![0u16; dos.Length as usize / 2];
        let ok = ReadProcessMemory(
            process,
            dos.Buffer as *const u8 as *const core::ffi::c_void,
            buf.as_mut_ptr().cast(),
            buf.len() * 2,
            std::ptr::null_mut(),
        );
        let _ = CloseHandle(process);
        if ok == FALSE {
            return None;
        }
        Some(u16_to_string(&buf))
    }
}

/// RTF8 (RT4L-02): the watched environment values of process `pid` as extra
/// argument candidates, read from its PEB environment block, with a true overflow
/// flag when the block read is longer than [`ENV_READ_MAX_BYTES`] and the values
/// of watched variables beyond it are cut off; `None` when the read
/// fails, so the caller does not cache anything for the process. Names match
/// case-insensitively; a path-list value splits on ';' first.
fn read_env_args(pid: u32) -> Option<(Vec<String>, bool)> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid) };
    if process.is_null() || process == INVALID_HANDLE_VALUE {
        return None;
    }
    let block = read_env_block(process);
    let _ = unsafe { CloseHandle(process) };
    let (block, truncated) = block?;
    let mut out: Vec<String> = Vec::new();
    let mut start = 0usize;
    // The block is a run of NUL-terminated UTF-16 `NAME=value` entries; the empty
    // entry (the double NUL) ends it.
    while start < block.len() {
        let Some(len) = block[start..].iter().position(|&c| c == 0) else {
            break;
        };
        let entry = &block[start..start + len];
        start += len + 1;
        if entry.is_empty() {
            break;
        }
        let text = String::from_utf16_lossy(entry);
        let Some((name, value)) = text.split_once('=') else {
            continue;
        };
        if !ENV_ARG_VARS
            .iter()
            .any(|name_known| name_known.eq_ignore_ascii_case(name))
        {
            continue;
        }
        if ENV_PATH_LIST_VARS
            .iter()
            .any(|name_known| name_known.eq_ignore_ascii_case(name))
        {
            out.extend(
                value
                    .split(ENV_PATH_LIST_SEP)
                    .filter(|part| !part.is_empty())
                    .map(str::to_string),
            );
        } else {
            out.push(value.to_string());
        }
    }
    Some((out, truncated))
}

/// The environment block of an open process handle, at most
/// [`ENV_READ_MAX_BYTES`] bytes: the `RTL_USER_PROCESS_PARAMETERS.Environment`
/// pointer (x64 offset 0x80 in the parameters the PEB names at 0x20) and its
/// `EnvironmentSize` (`SIZE_T` at offset 0x3F0), read with `ReadProcessMemory`
/// the way the cwd is read. The second half of the pair is a true overflow flag
/// when the true block size sits past [`ENV_READ_MAX_BYTES`] and a watched value
/// may sit past the read. `None` when any read fails.
fn read_env_block(process: HANDLE) -> Option<(Vec<u16>, bool)> {
    unsafe {
        let mut pbi: ProcessBasicInformation_block = std::mem::zeroed();
        let status = NtQueryInformationProcess(
            process,
            ProcessBasicInformation,
            std::ptr::addr_of_mut!(pbi).cast(),
            std::mem::size_of::<ProcessBasicInformation_block>() as u32,
            std::ptr::null_mut(),
        );
        let peb = if status < 0 {
            return None;
        } else {
            pbi.peb_base_address
        };
        if peb.is_null() {
            return None;
        }
        // x64 PEB: RTL_USER_PROCESS_PARAMETERS sits at offset 0x20.
        let mut params: *mut u8 = std::ptr::null_mut();
        let ok = ReadProcessMemory(
            process,
            (peb as usize + 0x20) as *const u8 as *const core::ffi::c_void,
            std::ptr::addr_of_mut!(params).cast(),
            std::mem::size_of::<*mut u8>(),
            std::ptr::null_mut(),
        );
        if ok == FALSE || params.is_null() {
            return None;
        }
        // RTL_USER_PROCESS_PARAMETERS + 0x80 (x64): the Environment pointer.
        let mut env: *mut u16 = std::ptr::null_mut();
        let ok = ReadProcessMemory(
            process,
            (params as usize + 0x80) as *const u8 as *const core::ffi::c_void,
            std::ptr::addr_of_mut!(env).cast(),
            std::mem::size_of::<*mut u16>(),
            std::ptr::null_mut(),
        );
        if ok == FALSE || env.is_null() {
            return None;
        }
        // RTL_USER_PROCESS_PARAMETERS + 0x3F0 (x64): EnvironmentSize, a SIZE_T.
        let mut size: usize = 0;
        let ok = ReadProcessMemory(
            process,
            (params as usize + 0x3F0) as *const u8 as *const core::ffi::c_void,
            std::ptr::addr_of_mut!(size).cast(),
            std::mem::size_of::<usize>(),
            std::ptr::null_mut(),
        );
        if ok == FALSE || size == 0 {
            return None;
        }
        // RTF9 (RT6W-02): a true block size past ENV_READ_MAX_BYTES has watched
        // values past the read; the caller must treat the process as overflowed.
        let truncated = size > ENV_READ_MAX_BYTES;
        // Whole UTF-16 units only, and never more than ENV_READ_MAX_BYTES.
        let take = (size.min(ENV_READ_MAX_BYTES) / 2) * 2;
        let mut buf = vec![0u8; take];
        let ok = ReadProcessMemory(
            process,
            env as *const u8 as *const core::ffi::c_void,
            buf.as_mut_ptr().cast(),
            buf.len(),
            std::ptr::null_mut(),
        );
        if ok == FALSE {
            return None;
        }
        Some((
            (0..buf.len() / 2)
                .map(|unit| u16::from_le_bytes([buf[2 * unit], buf[2 * unit + 1]]))
                .collect(),
            truncated,
        ))
    }
}

/// Local layout of `PROCESS_BASIC_INFORMATION` (x64); Windows does not answer without
/// the right access, and the service runs as SYSTEM, so this holds.
#[repr(C)]
struct ProcessBasicInformation_block {
    exit_status: i32,
    /// The PEB, in the target's address space.
    peb_base_address: *mut u8,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

/// True when `path` is absolute on Windows: a drive prefix (`C:\…`), a UNC start
/// (`\\…`), or a rooted path (`\…`). A relative candidate joins the cwd.
fn is_absolute_windows(path: &str) -> bool {
    let bytes = path.as_bytes();
    (bytes.len() >= 2 && bytes[1] == b':') || path.starts_with("\\\\") || path.starts_with('\\')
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
/// PowerShell `-Command` call string (`& 'C:\x\game.ps1'`) and a `cmd /c` compound
/// (`C:\x\game.bat & rem`) hold the script path inside one argument. The pieces keep
/// every form the loop's own option-word and bare-word skip judges, as whole
/// arguments do. Empty candidates drop.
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
        if !piece.is_empty() {
            out.push(piece.to_string());
        }
    }
    out
}

/// Path compare, case-insensitive on Windows and exact on Linux.
fn paths_equal_windows(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// True when `dir` is a shared folder, Windows side.
fn is_shared_folder_windows(dir: &str) -> bool {
    exile_core::matching::is_shared_folder(dir, Os::Windows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// True when this test process's token is an elevated admin token. The SSH test
    /// session on the Windows laptop runs elevated (DECISIONS.md), so System32 write
    /// asserts hold only for a plain token.
    fn token_is_elevated() -> bool {
        use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION};
        let process =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, std::process::id()) };
        if process.is_null() || process == INVALID_HANDLE_VALUE {
            return true; // cannot read: run the weaker (assert-only-what-holds) branch
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let open = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
        let _ = unsafe { CloseHandle(process) };
        if open == FALSE {
            return true;
        }
        let mut elevation: TOKEN_ELEVATION = unsafe { std::mem::zeroed() };
        let mut needed: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                std::ptr::addr_of_mut!(elevation).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut needed,
            )
        };
        let _ = unsafe { CloseHandle(token) };
        ok != FALSE && elevation.TokenIsElevated != 0
    }

    fn own_entry(platform: &mut WinPlatform) -> ProcessInfo {
        let exe = std::env::current_exe().expect("current_exe works in tests");
        let exe = exe.to_string_lossy().to_string();
        platform
            .snapshot()
            .into_iter()
            .find(|p| p.path.eq_ignore_ascii_case(&exe))
            .expect("the test process is in the snapshot")
    }

    /// RT6W-01: the service enables SeDebugPrivilege at start so the kill rule reaches a
    /// process whose user cleared its DACL. An elevated test token (the SSH session on the
    /// laptop runs elevated, DECISIONS.md) enables it; a plain token is skipped.
    #[test]
    fn rt6w01_sedebug_privilege_enables_when_elevated() {
        use super::super::install::enable_privilege;
        if !token_is_elevated() {
            println!("not elevated: SeDebugPrivilege is not in the token; enable assert skipped");
            return;
        }
        enable_privilege("SeDebugPrivilege").expect("an elevated token enables SeDebugPrivilege");
    }

    #[test]
    fn r30_snapshot_contains_test_process() {
        let mut platform = WinPlatform::new();
        let me = own_entry(&mut platform);
        assert!(me.pid > 0, "pid is set");
        assert!(me.ppid > 0, "ppid is set");
        assert!(
            !me.path.is_empty(),
            "the image path came from QueryFullProcessImageNameW"
        );
        let snap = WinPlatform::new().snapshot();
        let parent = snap
            .iter()
            .find(|p| p.pid == me.ppid)
            .expect("the parent pid is in the snapshot");
        assert_eq!(
            me.session, parent.session,
            "the test process and its parent share a session"
        );
        println!("own session id: {} (0 is normal over ssh)", me.session);
    }

    /// R1 addendum (22 Nov 2026): a file with an embedded Microsoft signature passes, the
    /// unsigned test binary does not, and only FileCoAuth.exe is checked at all.
    #[test]
    fn r1_microsoft_signature_check() {
        let me = std::env::current_exe().expect("current_exe works in tests");
        assert!(
            !microsoft_signed(&me.to_string_lossy()),
            "the test binary is unsigned"
        );
        assert!(!microsoft_signed(r"C:\no\such\file.exe"));
        assert!(needs_signature(
            r"C:\Users\u\AppData\Local\Microsoft\OneDrive\1\FileCoAuth.exe"
        ));
        assert!(!needs_signature(r"C:\Windows\System32\cmd.exe"));
        // Files Microsoft signs inside the file itself (not through a catalog).
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let mut candidates = vec![
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string(),
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe".to_string(),
        ];
        if let Ok(dirs) = fs::read_dir(format!(r"{local}\Microsoft\OneDrive")) {
            for d in dirs.flatten() {
                candidates.push(format!(r"{}\FileCoAuth.exe", d.path().display()));
            }
        }
        let found: Vec<&String> = candidates
            .iter()
            .filter(|c| Path::new(c.as_str()).is_file())
            .collect();
        for file in &found {
            assert!(microsoft_signed(file), "{file} is signed by Microsoft");
            println!("signed by Microsoft: {file}");
        }
        if found.is_empty() {
            println!("no Edge or OneDrive here: the positive check is skipped");
        }
    }

    /// R43 addendum (27 Nov 2026): `trusted_signer` names the publisher of a file Microsoft
    /// signs inside the file (Edge, OneDrive's FileCoAuth, VS Code when installed), and
    /// nothing for the unsigned test binary or a missing file.
    #[test]
    fn r43_trusted_signer_reads_the_publisher() {
        let me = std::env::current_exe().expect("the test binary path");
        assert_eq!(exile_client::trusted_signer(&me.to_string_lossy()), None);
        assert_eq!(exile_client::trusted_signer(r"C:\no\such\file.exe"), None);
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let mut candidates = vec![
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string(),
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe".to_string(),
            format!(r"{local}\Programs\Microsoft VS Code\Code.exe"),
        ];
        if let Ok(dirs) = fs::read_dir(format!(r"{local}\Microsoft\OneDrive")) {
            for d in dirs.flatten() {
                candidates.push(format!(r"{}\FileCoAuth.exe", d.path().display()));
            }
        }
        let found: Vec<&String> = candidates
            .iter()
            .filter(|c| Path::new(c.as_str()).is_file())
            .collect();
        for file in &found {
            let signer = exile_client::trusted_signer(file);
            println!("{file}: {signer:?}");
            assert!(
                signer
                    .as_deref()
                    .is_some_and(|s| s.contains("O=Microsoft Corporation")),
                "{file} is signed by Microsoft: {signer:?}"
            );
        }
        if found.is_empty() {
            println!("no Edge, OneDrive or VS Code here: the positive check is skipped");
        }
    }

    /// R43 addendum (22 Nov 2026): the `\\?\` prefix is dropped, plain paths stay as they are.
    #[test]
    fn r43_strip_verbatim_prefix() {
        assert_eq!(
            strip_verbatim(r"\\?\C:\Program Files\a.exe"),
            r"C:\Program Files\a.exe"
        );
        assert_eq!(
            strip_verbatim(r"\\?\UNC\srv\share\a.exe"),
            r"\\srv\share\a.exe"
        );
        assert_eq!(
            strip_verbatim(r"C:\Program Files\a.exe"),
            r"C:\Program Files\a.exe"
        );
        assert_eq!(strip_verbatim(r"\\srv\share\a.exe"), r"\\srv\share\a.exe");
        // A device path is no drive path: it stays as it was.
        assert_eq!(
            strip_verbatim(r"\\?\Volume{1234}\a.exe"),
            r"\\?\Volume{1234}\a.exe"
        );
        assert_eq!(long_path(r"\\?\C:\Windows"), r"C:\Windows");
    }

    /// The 8.3 short form of `path`, or `None` when the volume makes no short names.
    fn short_path(path: &str) -> Option<String> {
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let wide = wide_string(path);
        let mut buf = vec![0u16; 1024];
        let size = buf.len() as u32;
        let len = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), size) } as usize;
        if len == 0 || len >= buf.len() {
            return None;
        }
        buf.truncate(len);
        let short = u16_to_string(&buf);
        (!short.eq_ignore_ascii_case(path)).then_some(short)
    }

    /// R43 addendum (22 Nov 2026): a program started through an 8.3 short path is reported
    /// with its long path, so it matches an allow entry saved with the long path.
    #[test]
    fn r43_short_path_launch_reports_long_path() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().join("exile long folder name");
        std::fs::create_dir(&dir).expect("make the long folder");
        let exe = dir.join("long program name.exe");
        std::fs::copy(r"C:\Windows\System32\cmd.exe", &exe).expect("copy cmd.exe");
        let long = long_path(&exe.to_string_lossy());
        let Some(short) = short_path(&long) else {
            println!("this volume makes no 8.3 names; nothing to check");
            return;
        };
        assert!(short.contains('~'), "a short form: {short}");
        assert!(
            long_path(&short).eq_ignore_ascii_case(&long),
            "{short} expands to {long}"
        );

        let mut child = std::process::Command::new(&short)
            .args(["/c", "ping -n 4 127.0.0.1 > nul"])
            .spawn()
            .expect("start the copy through its short path");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = child.id();
        let seen = process_path(pid);
        let snap = WinPlatform::new().snapshot();
        let _ = child.kill();
        let _ = child.wait();
        let seen = seen.expect("the image path of the child");
        assert!(
            seen.eq_ignore_ascii_case(&long),
            "started as {short}, reported as {seen}, want {long}"
        );
        let row = snap
            .iter()
            .find(|p| p.pid == pid)
            .expect("the child is in the snapshot");
        assert!(
            row.path.eq_ignore_ascii_case(&long),
            "snapshot path {}",
            row.path
        );
    }

    /// R43, 9 Dec 2026: Store Notepad names one version table in its Translation (language
    /// neutral) and stores another (`040904B0`). The service read only the named one, found no
    /// PE names, and so closed Notepad although the allow list named it. The service now reads
    /// the names the app recorded, and the entry matches the running file. Skipped where Store
    /// Notepad is not installed.
    #[test]
    fn r43_store_notepad_matches_its_list_entry() {
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-AppxPackage Microsoft.WindowsNotepad).InstallLocation",
            ])
            .output()
            .expect("can run powershell");
        let dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let path = format!("{dir}\\Notepad\\Notepad.exe");
        if dir.is_empty() || !Path::new(&path).exists() {
            eprintln!("Store Notepad is not installed: skipped");
            return;
        }
        let entry = exile_client::app_entry(&path).expect("the app reads Notepad");
        let mut platform = WinPlatform::new();
        let names = platform.file_names(&path, std::process::id());
        assert_eq!(names.original_filename, entry.original_filename);
        assert_eq!(names.product_name, entry.product_name);
        assert!(
            names
                .original_filename
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case("notepad.exe")),
            "the service reads Notepad's OriginalFilename, got {:?}",
            names.original_filename
        );
        // The running file as the service sees it: the package folder in lower case.
        let running = ProcessInfo {
            pid: 1234,
            ppid: 1,
            path: path.to_lowercase(),
            name: "Notepad.exe".into(),
            original_filename: names.original_filename,
            product_name: names.product_name,
            sha256: names.sha256,
            session: 1,
            has_window: true,
            file_user_writable: names.user_writable,
            microsoft_signed: false,
            cmdline: Vec::new(),
            arg_files: Vec::new(),
            arg_overflow: false,
            signer: names.signer,
        };
        assert!(
            exile_core::matching::allow_entry_matches_in(
                &entry,
                &running,
                Os::Windows,
                &platform.windows_dir
            ),
            "the allow-list entry for Notepad matches the running Notepad"
        );
    }

    /// R43 addendum, 11 Dec 2026: GitHub Desktop is listed as the Squirrel launcher its Start
    /// menu shortcut names (`%LOCALAPPDATA%\GitHubDesktop\GitHubDesktop.exe`); the window
    /// belongs to `app-<version>\GitHubDesktop.exe`, another file. The entry the app stores for
    /// the launcher matches the real program as the service reads it. Skipped where GitHub
    /// Desktop is not installed.
    #[test]
    fn r43_github_desktop_launcher_entry_matches_its_real_program() {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let root = format!(r"{local}\GitHubDesktop");
        let launcher = format!(r"{root}\GitHubDesktop.exe");
        let real = fs::read_dir(&root).ok().and_then(|dirs| {
            dirs.flatten()
                .filter(|d| d.file_name().to_string_lossy().starts_with("app-"))
                .map(|d| d.path().join("GitHubDesktop.exe"))
                .find(|p| p.is_file())
        });
        let (true, Some(real)) = (Path::new(&launcher).is_file(), real) else {
            eprintln!("GitHub Desktop is not installed: skipped");
            return;
        };
        let real = real.to_string_lossy().into_owned();
        let entry = exile_client::app_entry(&launcher).expect("the app reads the launcher");
        assert!(entry.signer.is_some(), "the launcher is signed: {entry:?}");
        let mut platform = WinPlatform::new();
        let names = platform.file_names(&real, std::process::id());
        assert!(names.user_writable, "{real} is in the user's AppData");
        let running = ProcessInfo {
            pid: 1234,
            ppid: 1,
            path: real.clone(),
            name: "GitHubDesktop.exe".into(),
            original_filename: names.original_filename,
            product_name: names.product_name,
            sha256: names.sha256,
            session: 1,
            has_window: true,
            file_user_writable: names.user_writable,
            microsoft_signed: false,
            cmdline: Vec::new(),
            arg_files: Vec::new(),
            arg_overflow: false,
            signer: names.signer,
        };
        assert!(
            exile_core::matching::allow_entry_matches_in(
                &entry,
                &running,
                Os::Windows,
                &platform.windows_dir
            ),
            "the launcher's entry {entry:?} matches the real program {running:?}"
        );
    }

    #[test]
    fn r43_pe_names_of_cmd_exe() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping -n 4 127.0.0.1 > nul"])
            .spawn()
            .expect("can start cmd.exe");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = child.id();
        let mut platform = WinPlatform::new();
        let entry = platform
            .snapshot()
            .into_iter()
            .find(|p| p.pid == pid)
            .expect("cmd.exe child is in the snapshot");
        let orig = entry
            .original_filename
            .expect("cmd.exe has an OriginalFilename");
        // This Windows 11 build stores the MUI name "Cmd.Exe.MUI" in the resource;
        // the base name is still cmd.exe.
        assert_eq!(
            orig.to_lowercase().trim_end_matches(".mui"),
            "cmd.exe",
            "OriginalFilename of cmd.exe"
        );
        let prod = entry.product_name.expect("cmd.exe has a ProductName");
        assert!(
            prod.to_lowercase().contains("windows"),
            "ProductName of cmd.exe mentions Windows, got {:?}",
            prod
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn r12_kill_stops_child_ping() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .spawn()
            .expect("can start ping");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut platform = WinPlatform::new();
        assert!(platform.kill(child.id()), "kill returns true");
        let status = child.wait().expect("the child ends after TerminateProcess");
        assert_eq!(
            status.code(),
            Some(1),
            "the exit code is the one we asked for"
        );
    }

    #[test]
    fn r24_mono_ms_grows() {
        let platform = WinPlatform::new();
        let before = platform.mono_ms();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let after = platform.mono_ms();
        assert!(
            after > before,
            "mono_ms moved forward, not from the PC clock"
        );
    }

    #[test]
    fn r8_boot_id_stable() {
        let platform = WinPlatform::new();
        let first = platform.boot_id();
        let second = platform.boot_id();
        assert!(!first.is_empty(), "the BootId registry value was read");
        assert_eq!(first, second, "boot_id is the same on two calls");
        assert!(
            first.parse::<u64>().is_ok(),
            "boot_id is a decimal number, got {:?}",
            first
        );
    }

    #[test]
    fn r38_second_snapshot_is_cached() {
        let mut platform = WinPlatform::new();
        let _ = platform.snapshot();
        // The fastest of three warm snapshots: the cost of the warm path, not the time
        // the parallel test load keeps this thread off the CPU.
        let elapsed = (0..3)
            .map(|_| {
                let start = std::time::Instant::now();
                let _ = platform.snapshot();
                start.elapsed()
            })
            .min()
            .expect("three runs");
        println!("second snapshot: {} ms", elapsed.as_millis());
        // The warm path still opens each process once for its creation time (the cache
        // key, R43); a cold walk with token and ACL checks is tens of times slower.
        assert!(
            elapsed.as_millis() < 250,
            "a warm snapshot stays cheap, took {} ms",
            elapsed.as_millis()
        );
    }

    /// A running copy of cmd.exe under %TEMP%: the file is user-profile-owned, so the
    /// process token may write it (R43).
    #[test]
    fn r43_user_profile_file_is_writable() {
        let dir = std::env::temp_dir().join(format!("exile-r43-w{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the temp folder is creatable");
        let comspec = std::env::var("COMSPEC")
            .unwrap_or_else(|_| "C:\\Windows\\System32\\cmd.exe".to_string());
        let copy = dir.join("copied-cmd.exe");
        std::fs::copy(comspec, &copy).expect("copying cmd.exe works");
        let mut child = std::process::Command::new(&copy)
            .args(["/c", "ping -n 30 127.0.0.1 > nul"])
            .spawn()
            .expect("can start the copy of cmd.exe");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = child.id();
        let mut platform = WinPlatform::new();
        let row = platform
            .snapshot()
            .into_iter()
            .find(|p| p.pid == pid)
            .expect("the copy is in the snapshot");
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            row.path.eq_ignore_ascii_case(&copy.to_string_lossy()),
            "the row is the copied exe, got {}",
            row.path
        );
        assert!(
            row.file_user_writable,
            "a copy under %TEMP% (Users profile) is writable for its own user"
        );
    }

    /// C:\Windows\System32\cmd.exe is admin-owned; a plain user token may not write it.
    /// The ssh test session on this laptop runs with an elevated admin token (DECISIONS.md),
    /// and an admin token may write System32 files on some builds, so the strict assert
    /// runs only when the token is not elevated; the elevated run just reports.
    #[test]
    fn r43_system32_file_not_writable() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping -n 30 127.0.0.1 > nul"])
            .spawn()
            .expect("can start cmd.exe");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = child.id();
        let mut platform = WinPlatform::new();
        let row = platform
            .snapshot()
            .into_iter()
            .find(|p| p.pid == pid)
            .expect("cmd.exe is in the snapshot");
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            row.path.to_lowercase().contains("system32"),
            "the row is System32 cmd.exe, got {}",
            row.path
        );
        if token_is_elevated() {
            println!(
                "ssh session token is elevated admin, so write on System32 may hold; \
                 flag={}",
                row.file_user_writable
            );
        } else {
            assert!(
                !row.file_user_writable,
                "System32 cmd.exe is not writable for a plain user token"
            );
        }
    }

    /// A file under %TEMP%\a\b counts as user-writable through the ancestor walk;
    /// C:\Windows\System32\notepad.exe does not, while the token is not elevated
    /// (R43). Both checks run on the caller's own token, so no child is needed.
    #[test]
    fn r43_writable_ancestor_counts() {
        let dir = std::env::temp_dir().join("a").join("b");
        std::fs::create_dir_all(&dir).expect("the %TEMP% ladder is creatable");
        let file = dir.join("annotest.txt");
        std::fs::write(&file, "x").expect("the temp file writes");
        let pid = std::process::id();
        let mut platform = WinPlatform::new();
        let mine = platform
            .process_writable(&file.to_string_lossy(), pid)
            .unwrap_or_else(|| under_users_dir(&file.to_string_lossy()));
        assert!(mine, "a file under %TEMP%\\a\\b is user-writable (R43)");
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("a"));

        if token_is_elevated() {
            println!("ssh session token is elevated admin; skipping the System32 negative");
        } else {
            let system = platform
                .process_writable(r"C:\Windows\System32\notepad.exe", pid)
                .unwrap_or_else(|| under_users_dir(r"C:\Windows\System32\notepad.exe"));
            assert!(
                !system,
                "System32 notepad.exe is not user-writable for a plain token (R43)"
            );
        }
    }

    /// RTF5: a RELATIVE temp file named as an extra argument resolves against the
    /// process's PEB cwd and lands in arg_files with the absolute path and the sha.
    /// The host runs a tiny script (so it stays put for the snapshot; a direct
    /// `ping <file>` would die at once - a second target is a bad parameter).
    #[test]
    fn rtf5_arg_file_resolves_from_peb_cwd() {
        let dir = std::env::temp_dir().join(format!("exile-rtf5-w{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the temp folder is creatable");
        let script = dir.join("blocked-arg.txt");
        std::fs::write(&script, b"data\n").expect("the temp file writes");
        let expected =
            file_sha256(&script.to_string_lossy()).expect("the temp file of 5 bytes hashes");
        let bogus = dir.join("bogus.cmd");
        // The first snapshot hashes every exe on a cold cache and can take over 30 s, so
        // the host stays alive for 300 s and is killed right after the snapshot.
        std::fs::write(&bogus, "@echo off\r\nping -n 300 127.0.0.1 > nul\r\n")
            .expect("the busy script writes");
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", bogus.to_str().unwrap(), "blocked-arg.txt"])
            .current_dir(&dir)
            .spawn()
            .expect("can start cmd.exe");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = child.id();
        let mut platform = WinPlatform::new();
        let snap = platform.snapshot();
        let row = snap.iter().find(|p| p.pid == pid).unwrap_or_else(|| {
            let pids: Vec<u32> = snap.iter().map(|p| p.pid).take(20).collect();
            panic!(
                "powershell.exe child {pid} not in snapshot ({} rows): first pids {:?}",
                snap.len(),
                pids
            )
        });
        // Kill the whole tree, in case PowerShell started a child.
        let _ = std::process::Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .output();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);

        let arg = row
            .arg_files
            .iter()
            .find(|a| a.path.eq_ignore_ascii_case(&script.to_string_lossy()));
        let arg = match arg {
            Some(a) => a,
            None => panic!(
                "the relative arg did not resolve: arg_files={:?} cmdline={:?}",
                row.arg_files, row.cmdline
            ),
        };
        assert_eq!(
            arg.sha256.as_deref(),
            Some(expected.as_str()),
            "the arg file's sha comes from the same file cache"
        );
    }

    /// RTF7 (RT4W-01): the candidate pieces one argument yields.
    #[test]
    fn rtf7_arg_candidates_split_a_compound_argument() {
        // A PowerShell -Command call operator holds its script inside one argument.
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
        // A semicolon lists the next statement (same split characters hold here).
        let got = arg_candidates("./game.sh; echo");
        assert!(
            got.iter().any(|c| c == "./game.sh"),
            "the statement's path is a candidate: {got:?}"
        );
        // A plain path stays one candidate, whole and alone.
        assert_eq!(
            arg_candidates("C:\\x\\only.exe"),
            vec!["C:\\x\\only.exe".to_string()]
        );
    }

    /// RTF7 (RT4W-01): a blocked file named inside ONE compound `/c` argument — a
    /// quoted command string — lands in arg_files with its sha through its split
    /// piece, as `cmd /c "<bogus.cmd> & rem <file>"` runs the script and the rest.
    /// Modelled on [`rtf5_arg_file_resolves_from_peb_cwd`]: the 300-count ping keeps
    /// the host alive for the snapshot; the tree dies with taskkill /T /F.
    #[test]
    fn rtf7_arg_file_found_inside_one_compound_argument() {
        let dir = std::env::temp_dir().join(format!("exile-rtf7-w{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the temp folder is creatable");
        let script = dir.join("blocked-arg.txt");
        std::fs::write(&script, b"data\n").expect("the temp file writes");
        let expected =
            file_sha256(&script.to_string_lossy()).expect("the temp file of 5 bytes hashes");
        let bogus = dir.join("bogus.cmd");
        // The first snapshot hashes every exe on a cold cache and can take over 30 s, so
        // the host stays alive for 300 s and is killed right after the snapshot.
        std::fs::write(&bogus, "@echo off\r\nping -n 300 127.0.0.1 > nul\r\n")
            .expect("the busy script writes");
        // The body of `/c` is ONE argument: the runs-first script and the blocked
        // file behind a `rem`, exactly the pass-4 attack shape (RT4W-01).
        let compound = format!(
            "{} & rem {}",
            bogus.to_str().unwrap(),
            script.to_str().unwrap()
        );
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", compound.as_str()])
            .current_dir(&dir)
            .spawn()
            .expect("can start cmd.exe");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = child.id();
        let mut platform = WinPlatform::new();
        let snap = platform.snapshot();
        let row = snap.iter().find(|p| p.pid == pid).unwrap_or_else(|| {
            let pids: Vec<u32> = snap.iter().map(|p| p.pid).take(20).collect();
            panic!(
                "powershell.exe child {pid} not in snapshot ({} rows): first pids {:?}",
                snap.len(),
                pids
            )
        });
        // Kill the whole tree, in case PowerShell started a child.
        let _ = std::process::Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .output();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);

        let arg = row
            .arg_files
            .iter()
            .find(|a| a.path.eq_ignore_ascii_case(&script.to_string_lossy()));
        let arg = match arg {
            Some(a) => a,
            None => panic!(
                "the path inside the compound argument did not resolve: arg_files={:?} cmdline={:?}",
                row.arg_files, row.cmdline
            ),
        };
        assert_eq!(
            arg.sha256.as_deref(),
            Some(expected.as_str()),
            "the arg file's sha comes from the same file cache"
        );
    }

    /// RTF8 (RT4L-02): `NODE_OPTIONS=--require <temp file>` points the interpreter at
    /// the file so no command line names it. The cmd.exe host (the 300-count ping of
    /// the PEB cwd test) keeps the value in its environment; the watched value is an
    /// extra argument for the arg-file candidates and the file lands in arg_files
    /// with its sha, read from the PEB environment block like the cwd.
    #[test]
    fn rtf8_env_var_value_names_arg_file() {
        let dir = std::env::temp_dir().join(format!("exile-rtf8-w{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("the temp folder is creatable");
        let env_file = dir.join("temp.js");
        std::fs::write(&env_file, b"// required through NODE_OPTIONS\n")
            .expect("the temp file writes");
        let expected =
            file_sha256(&env_file.to_string_lossy()).expect("the temp file of a comment hashes");
        let bogus = dir.join("bogus.cmd");
        // The first snapshot hashes every exe on a cold cache and can take over 30 s, so
        // the host stays alive for 300 s and is killed right after the snapshot.
        std::fs::write(&bogus, "@echo off\r\nping -n 300 127.0.0.1 > nul\r\n")
            .expect("the busy script writes");
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", bogus.to_str().unwrap()])
            .env(
                "NODE_OPTIONS",
                format!("--require {}", env_file.to_str().unwrap()),
            )
            .spawn()
            .expect("can start cmd.exe");
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut platform = WinPlatform::new();
        let snap = platform.snapshot();
        let row = snap.iter().find(|p| p.pid == pid).unwrap_or_else(|| {
            let pids: Vec<u32> = snap.iter().map(|p| p.pid).take(20).collect();
            panic!(
                "powershell.exe child {pid} not in snapshot ({} rows): first pids {:?}",
                snap.len(),
                pids
            )
        });
        // Kill the whole tree, in case PowerShell started a child.
        let _ = std::process::Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .output();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);

        let arg = row
            .arg_files
            .iter()
            .find(|a| a.path.eq_ignore_ascii_case(&env_file.to_string_lossy()));
        let arg = match arg {
            Some(a) => a,
            None => panic!(
                "the NODE_OPTIONS file did not resolve: arg_files={:?} cmdline={:?}",
                row.arg_files, row.cmdline
            ),
        };
        assert_eq!(
            arg.sha256.as_deref(),
            Some(expected.as_str()),
            "the NODE_OPTIONS file is hashed like any other arg file"
        );
    }

    /// RTF9 (RT6W-02): a child whose command line carries many filler words before
    /// a named file still reports the file as an arg file with no overflow: a
    /// candidate is counted only after the cheap option/bare-word pre-filter
    /// ([`Self::scan_arg_paths`]), so free filler words cost nothing and no bound
    /// hides the file. The fillers sit well over the old 1024-argument read but
    /// under the new bounds and the Windows command-line limit.
    #[test]
    fn rtf9_many_filler_words_before_file_still_found() {
        let dir = std::env::temp_dir().join(format!("exile-rtf9-w{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the temp folder is creatable");
        let script = dir.join("blocked-arg.txt");
        std::fs::write(&script, b"data\n").expect("the temp file writes");
        // The host must keep a command line longer than cmd.exe's 8191-character limit
        // (1200 filler words), so it is PowerShell: its -Command joins every later
        // argument into one script, and the `#` turns the fillers and the file into a
        // comment. It sleeps 300 s, because the first snapshot hashes every exe on a
        // cold cache and can take over 30 s; it is killed right after the snapshot.
        let mut command = std::process::Command::new("powershell.exe");
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 300 #",
        ]);
        for _ in 0..1200 {
            command.arg("filler");
        }
        command.arg(script.as_os_str());
        let mut child = command.spawn().expect("can start powershell.exe");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = child.id();
        let mut platform = WinPlatform::new();
        let snap = platform.snapshot();
        let row = snap.iter().find(|p| p.pid == pid).unwrap_or_else(|| {
            let pids: Vec<u32> = snap.iter().map(|p| p.pid).take(20).collect();
            panic!(
                "powershell.exe child {pid} not in snapshot ({} rows): first pids {:?}",
                snap.len(),
                pids
            )
        });
        // Kill the whole tree, in case PowerShell started a child.
        let _ = std::process::Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .output();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);

        let arg = row
            .arg_files
            .iter()
            .find(|a| a.path.eq_ignore_ascii_case(&script.to_string_lossy()));
        let arg = match arg {
            Some(a) => a,
            None => panic!(
                "the file behind 1200 filler words is an arg file: arg_files={:?} cmdline={:?}",
                row.arg_files, row.cmdline
            ),
        };
        assert!(
            !row.arg_overflow,
            "free filler words cost nothing and hit no bound (RTF9)"
        );
        assert!(
            arg.sha256.is_some(),
            "the arg under the fillers hashes like any other small arg file"
        );
    }
}
