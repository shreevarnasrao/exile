//! The apps installed on this computer, for the "Add apps" picker: the user ticks apps from a
//! list instead of looking for an .exe file.
//!
//! Windows: the Start menu and desktop shortcuts (for every user and for this user), the Store
//! apps the Start menu lists, the Uninstall keys of the registry, and the apps that show a
//! window now. Linux: the
//! `.desktop` files of the desktop's app menu. The scan only finds files; the service still
//! judges every list change.
// Each system uses its own half of the parsers below; the tests run both halves everywhere.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::icons::{self, Icon};

/// One app the picker shows: the name the user knows and the program file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundApp {
    pub name: String,
    pub path: String,
    /// The app's own icon, when one could be read.
    pub icon: Option<Arc<Icon>>,
}

/// Every installed app found, one row per program file, sorted by name.
pub fn scan() -> Vec<FoundApp> {
    let mut found = Vec::new();
    #[cfg(windows)]
    windows::scan(&mut found);
    #[cfg(target_os = "linux")]
    linux::scan(&mut found);
    let mut apps = tidy(found);
    for a in &mut apps {
        if a.icon.is_none() {
            a.icon = icons::of_file(&a.path).map(Arc::new);
        }
    }
    apps
}

/// The apps that show a window now (Windows: the apps of the pids that own a visible
/// desktop window — a Store app's window belongs to ApplicationFrameHost, so the app
/// inside its frame counts too — outside the Windows folder), one row per program file.
/// Elsewhere none are named: the Start summary then says only that other apps close.
pub fn running_now() -> Vec<FoundApp> {
    #[allow(unused_mut)]
    let mut found: Vec<FoundApp> = Vec::new();
    #[cfg(windows)]
    windows::running(&mut found);
    let mut seen: Vec<String> = Vec::new();
    found.retain(|a: &FoundApp| {
        let k = a.path.to_lowercase();
        if seen.contains(&k) {
            false
        } else {
            seen.push(k);
            true
        }
    });
    found
}

/// The pids that own a visible window on this desktop (Windows), for the service's
/// allow-list background rule. Elsewhere none: Linux has no window data in v1.
pub fn desktop_window_pids() -> Vec<u32> {
    #[cfg(windows)]
    {
        windows::desktop_window_pids()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// The running-app rows of a process list (pid and program file): the pids that own a
/// visible desktop window keep their program file, and the Windows folder is left out. On
/// Windows `shown` comes from `desktop_window_pids`, the ApplicationFrameHost-aware set the
/// service's own window rule uses, so an open Store (UWP) app is named too (R55): its
/// window belongs to ApplicationFrameHost, whose own program file sits in the Windows
/// folder and does not show; the app inside the frame does.
pub fn running_rows(procs: &[(u32, String)], shown: &[u32], windows_dir: &str) -> Vec<FoundApp> {
    let windir = windows_dir.to_lowercase();
    procs
        .iter()
        .filter(|(pid, _)| shown.contains(pid))
        .filter(|(_, p)| !p.to_lowercase().starts_with(&windir))
        .map(|(_, p)| {
            // The last path part both systems write, split the same way on every platform.
            let file = p.rsplit(['\\', '/']).next().unwrap_or(p.as_str());
            FoundApp {
                name: Path::new(file)
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                path: p.clone(),
                icon: None,
            }
        })
        .collect()
}

/// Drop junk rows and repeats: one row per program file, only files that exist, sorted by
/// name (a scan adds its best sources first). Two programs may share one display name — a
/// desktop install and its Store package, say — and both stay, told apart by the path each
/// row shows; dropping one would hide an app the user runs.
pub fn tidy(found: Vec<FoundApp>) -> Vec<FoundApp> {
    let mut seen: HashMap<String, ()> = HashMap::new();
    // One row per display name and file name when one copy sits inside the other's folder
    // (22 Nov 2026): Edge's versioned copy (`Application\158.0...\msedge.exe`) is the same
    // install as `Application\msedge.exe`, and the shorter path wins. A second install of
    // the same name elsewhere (a Store copy and a desktop copy) keeps a row each.
    let mut by_name_file: HashMap<(String, String), usize> = HashMap::new();
    let mut out: Vec<FoundApp> = Vec::new();
    for app in found {
        let key = if cfg!(windows) {
            app.path.to_lowercase()
        } else {
            app.path.clone()
        };
        let name_key = app.name.trim().to_lowercase();
        if name_key.is_empty() || is_junk(&app.name, &app.path) || seen.contains_key(&key) {
            continue;
        }
        if !Path::new(&app.path).is_file() {
            continue;
        }
        seen.insert(key, ());
        let file = app
            .path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .to_lowercase();
        let k = (name_key, file);
        match by_name_file.get(&k) {
            Some(&i) if nested_copy(&out[i].path, &app.path) => {
                if app.path.len() < out[i].path.len() {
                    out[i] = app;
                }
            }
            Some(_) => out.push(app),
            None => {
                by_name_file.insert(k, out.len());
                out.push(app);
            }
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

/// True when one of the two files sits in a folder inside the other's folder (or the same
/// folder): a versioned copy of one install, not a second install.
fn nested_copy(a: &str, b: &str) -> bool {
    let dir = |p: &str| -> String {
        let p = if cfg!(windows) {
            p.to_lowercase()
        } else {
            p.to_string()
        };
        match p.rfind(['\\', '/']) {
            Some(i) => p[..=i].replace('\\', "/"),
            None => String::new(),
        }
    };
    let (da, db) = (dir(a), dir(b));
    !da.is_empty() && !db.is_empty() && (da.starts_with(&db) || db.starts_with(&da))
}

/// Uninstallers, setup and update helpers, and files that are not programs.
pub fn is_junk(name: &str, path: &str) -> bool {
    let n = name.to_lowercase();
    let file = path.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
    let words = [
        "uninstall",
        "uninst",
        "updater",
        "redistributable",
        "runtime",
        "unins0",
        "remove ",
        "setup",
        "installer",
        "readme",
        "release notes",
        "license",
        "website",
        "help",
        "documentation",
        "manual",
        "crash report",
        "bug report",
    ];
    if words
        .iter()
        .any(|w| n.contains(w) || file.contains(w.trim()))
    {
        return true;
    }
    // Windows Installer keeps copies of setup files and shortcut icons there; never the app.
    if path.to_lowercase().contains("\\windows\\installer\\") {
        return true;
    }
    // A Windows path: only programs, and not the Squirrel updater that starts another one.
    if path.contains('\\') {
        return !file.ends_with(".exe") || file == "update.exe";
    }
    false
}

/// The picker rows that match `query` (any case, any part of the name or the file name).
pub fn filter<'a>(apps: &'a [FoundApp], query: &str) -> Vec<&'a FoundApp> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return apps.iter().collect();
    }
    apps.iter()
        .filter(|a| {
            a.name.to_lowercase().contains(&q)
                || a.path
                    .rsplit(['\\', '/'])
                    .next()
                    .is_some_and(|f| f.to_lowercase().contains(&q))
        })
        .collect()
}

// ---- Windows shortcut files (.lnk, MS-SHLLINK) ----

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// A NUL-terminated single-byte string at `at` (the shortcut's ANSI path).
fn cstr_at(b: &[u8], at: usize) -> Option<String> {
    let rest = b.get(at..)?;
    let end = rest.iter().position(|&c| c == 0)?;
    Some(rest[..end].iter().map(|&c| c as char).collect())
}

/// A NUL-terminated UTF-16 string at `at`.
fn wstr_at(b: &[u8], at: usize) -> Option<String> {
    let mut units = Vec::new();
    let mut i = at;
    loop {
        let u = u16_at(b, i)?;
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    Some(String::from_utf16_lossy(&units))
}

/// The target path of a shortcut file: the local path of its LinkInfo, else the path of its
/// environment-variable block (for example `%windir%\notepad.exe`, expanded with `env`).
/// `None` for a shortcut with neither, such as a web link or an advertised installer entry.
pub fn lnk_target(b: &[u8], env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    if u32_at(b, 0)? != 0x4C {
        return None;
    }
    let flags = u32_at(b, 0x14)?;
    let unicode = flags & 0x80 != 0;
    let mut at = 0x4Cusize;
    if flags & 0x1 != 0 {
        at += 2 + u16_at(b, at)? as usize;
    }
    let mut target = None;
    if flags & 0x2 != 0 {
        let info = at;
        let size = u32_at(b, info)? as usize;
        let header = u32_at(b, info + 4)? as usize;
        let info_flags = u32_at(b, info + 8)?;
        if info_flags & 0x1 != 0 {
            let suffix_off = u32_at(b, info + 24)? as usize;
            let (base, suffix) = if header >= 0x24 {
                let base_w = u32_at(b, info + 28)? as usize;
                let suffix_w = u32_at(b, info + 32)? as usize;
                (
                    wstr_at(b, info + base_w),
                    if suffix_w != 0 {
                        wstr_at(b, info + suffix_w)
                    } else {
                        None
                    },
                )
            } else {
                let base_off = u32_at(b, info + 16)? as usize;
                (cstr_at(b, info + base_off), cstr_at(b, info + suffix_off))
            };
            if let Some(base) = base.filter(|s| !s.is_empty()) {
                let suffix = suffix.unwrap_or_default();
                target = Some(if suffix.is_empty() {
                    base
                } else if base.ends_with('\\') {
                    format!("{base}{suffix}")
                } else {
                    format!("{base}\\{suffix}")
                });
            }
        }
        at = info + size;
    }
    if target.is_some() {
        return target;
    }
    // Skip the string data: name, relative path, working folder, arguments, icon.
    for bit in [0x4, 0x8, 0x10, 0x20, 0x40] {
        if flags & bit != 0 {
            let n = u16_at(b, at)? as usize;
            at += 2 + if unicode { n * 2 } else { n };
        }
    }
    // The extra data blocks: the environment-variable block holds the target path.
    loop {
        let size = u32_at(b, at)? as usize;
        if size < 8 {
            return None;
        }
        if u32_at(b, at + 4)? == 0xA000_0001 {
            let path = wstr_at(b, at + 8 + 260)
                .filter(|s| !s.is_empty())
                .or_else(|| cstr_at(b, at + 8))?;
            return Some(expand_env(&path, env));
        }
        at += size;
    }
}

/// The command-line arguments a shortcut passes to its target (its COMMAND_LINE_ARGUMENTS
/// string), or `None` when it has none.
pub fn lnk_args(b: &[u8]) -> Option<String> {
    if u32_at(b, 0)? != 0x4C {
        return None;
    }
    let flags = u32_at(b, 0x14)?;
    let unicode = flags & 0x80 != 0;
    let mut at = 0x4Cusize;
    if flags & 0x1 != 0 {
        at += 2 + u16_at(b, at)? as usize;
    }
    if flags & 0x2 != 0 {
        at += u32_at(b, at)? as usize;
    }
    for bit in [0x4, 0x8, 0x10, 0x20] {
        if flags & bit == 0 {
            continue;
        }
        let n = u16_at(b, at)? as usize;
        let len = if unicode { n * 2 } else { n };
        if bit == 0x20 {
            let raw = b.get(at + 2..at + 2 + len)?;
            let text = if unicode {
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                raw.iter().map(|&c| c as char).collect()
            };
            return (!text.trim().is_empty()).then_some(text);
        }
        at += 2 + len;
    }
    None
}

/// Squirrel apps (Discord, Slack, GitHub Desktop): the Start menu shortcut starts
/// `Update.exe --processStart "Discord.exe"`. This gives the file name it starts, or `None`.
/// A name with a folder part is refused, so the result stays inside the app's own folder.
pub fn squirrel_start_name(args: &str) -> Option<String> {
    let mut words = args.split_whitespace();
    while let Some(w) = words.next() {
        let (flag, inline) = match w.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (w, None),
        };
        if !flag.eq_ignore_ascii_case("--processStart")
            && !flag.eq_ignore_ascii_case("--processStartAndWait")
        {
            continue;
        }
        let raw = match inline {
            Some(v) => v,
            None => {
                let first = words.next()?.to_string();
                if first.starts_with('"') && !(first.len() > 1 && first.ends_with('"')) {
                    // A quoted name with spaces: join words up to the closing quote.
                    let mut joined = first;
                    for more in words.by_ref() {
                        joined.push(' ');
                        joined.push_str(more);
                        if more.ends_with('"') {
                            break;
                        }
                    }
                    joined
                } else {
                    first
                }
            }
        };
        let name = raw.trim_matches('"').trim().to_string();
        let ok = name.to_lowercase().ends_with(".exe")
            && !name.contains(['\\', '/'])
            && name != ".."
            && name.len() > 4;
        return ok.then_some(name);
    }
    None
}

/// The version numbers of a Squirrel `app-1.0.9` folder name, for sorting; `None` when the
/// name is not `app-` and numbers.
fn squirrel_version(dir_name: &str) -> Option<Vec<u64>> {
    let v = dir_name.strip_prefix("app-")?;
    v.split(['.', '-'])
        .map(|part| part.parse::<u64>().ok())
        .collect()
}

/// The real program of a Squirrel app: `exe` (or, when `None`, the file named after the app's
/// folder, such as `Discord\...\Discord.exe`) in the newest `app-<version>` folder next to
/// `update_exe`. `None` when no such file exists. Squirrel moves the app to a new folder on
/// each update, so the picker shows the current one.
pub fn squirrel_app(update_exe: &Path, exe: Option<&str>) -> Option<PathBuf> {
    let root = update_exe.parent()?;
    let exe = match exe {
        Some(e) => e.to_string(),
        None => format!("{}.exe", root.file_name()?.to_str()?),
    };
    let mut versions: Vec<(Vec<u64>, PathBuf)> = std::fs::read_dir(root)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let v = squirrel_version(e.file_name().to_str()?)?;
            Some((v, e.path()))
        })
        .collect();
    versions.sort_by(|a, b| b.0.cmp(&a.0));
    versions.into_iter().find_map(|(_, dir)| {
        std::fs::read_dir(&dir).ok()?.flatten().find_map(|f| {
            let name = f.file_name();
            let name = name.to_str()?;
            (name.eq_ignore_ascii_case(&exe) && f.path().is_file()).then(|| f.path())
        })
    })
}

/// True when `path` names a Squirrel `Update.exe` (any case).
pub fn is_squirrel_update(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|f| f.eq_ignore_ascii_case("update.exe"))
}

/// `%NAME%` replaced by the value `env` gives (left as it is when unknown).
pub fn expand_env(s: &str, env: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match env(name) {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// The `.lnk` files under `dir`, at any depth, with the shortcut's name (its file name).
pub fn shortcuts_in(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk")) {
                if let Some(stem) = p.file_stem() {
                    out.push((stem.to_string_lossy().into_owned(), p.clone()));
                }
            }
        }
    }
    out
}

// ---- Store app manifests (AppxManifest.xml) ----

/// The value of `attr="..."` inside `tag`.
fn attr(tag: &str, name: &str) -> Option<String> {
    let key = format!("{name}=\"");
    let mut from = 0;
    while let Some(i) = tag[from..].find(&key) {
        let start = from + i;
        // Only a whole attribute name: `Executable`, not `uap:Executable` inside another.
        let ok = start == 0
            || tag[..start]
                .chars()
                .last()
                .is_some_and(|c| c.is_whitespace());
        let v = start + key.len();
        if ok {
            let end = tag[v..].find('"')?;
            return Some(unescape(&tag[v..v + end]));
        }
        from = v;
    }
    None
}

/// XML text with its five named characters written out.
fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// One app of a Store package. The paths are relative to the package folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreApp {
    pub name: String,
    pub exe: String,
    /// The Start menu tile logo the manifest names (`Square44x44Logo`), when it names one.
    pub logo: Option<String>,
}

/// The apps of one Store package.
/// Names that point at a resource (`ms-resource:`) fall back to `fallback`. Programs the Start
/// menu does not list (`AppListEntry="none"`: helpers, updaters, background parts) are left out.
pub fn manifest_apps(xml: &str, fallback: &str) -> Vec<StoreApp> {
    manifest_apps_named(xml, fallback, &|_| None)
}

/// [`manifest_apps`], with `resolve` turning an `ms-resource:` display name into the name the
/// Start menu shows (Windows: `SHLoadIndirectString`). A name it cannot resolve uses `fallback`.
pub fn manifest_apps_named(
    xml: &str,
    fallback: &str,
    resolve: &dyn Fn(&str) -> Option<String>,
) -> Vec<StoreApp> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Application ") {
        let body = &rest[i..];
        let end = body.find("</Application>").unwrap_or(body.len());
        let app = &body[..end];
        let tag_end = app.find('>').unwrap_or(app.len());
        if let Some(exe) = attr(&app[..tag_end], "Executable") {
            let visual = app.find("VisualElements").map(|v| &app[v..]);
            let listed = visual
                .and_then(|v| attr(v, "AppListEntry"))
                .is_none_or(|e| !e.eq_ignore_ascii_case("none"));
            if listed && exe.to_lowercase().ends_with(".exe") && !exe.contains('$') {
                let name = visual
                    .and_then(|v| attr(v, "DisplayName"))
                    .and_then(|n| {
                        if n.starts_with("ms-resource:") {
                            resolve(&n)
                        } else {
                            Some(n)
                        }
                    })
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| fallback.to_string());
                let logo = visual
                    .and_then(|v| attr(v, "Square44x44Logo"))
                    .map(|l| l.replace('/', "\\"));
                out.push(StoreApp {
                    name,
                    exe: exe.replace('/', "\\"),
                    logo,
                });
            }
        }
        rest = &body[end.min(body.len())..];
        if end == body.len() {
            break;
        }
    }
    out
}

/// The file of a Store logo. The manifest names `Assets\Logo.png`, but the package holds
/// sized copies such as `Logo.targetsize-48.png` or `Logo.scale-200.png`; the 48 px one is
/// the best fit, then a plain one, then the smallest scale.
pub fn logo_file(dir: &Path, logo: &str) -> Option<PathBuf> {
    let rel = Path::new(logo);
    let exact = dir.join(rel);
    let folder = exact.parent()?.to_path_buf();
    let stem = rel.file_stem()?.to_string_lossy().to_lowercase();
    let mut best: Option<(u32, PathBuf)> = None;
    for e in std::fs::read_dir(&folder).ok()?.flatten() {
        let n = e.file_name().to_string_lossy().to_lowercase();
        let Some(rest) = n.strip_prefix(&format!("{stem}.")) else {
            continue;
        };
        let Some(q) = rest.strip_suffix(".png") else {
            continue;
        };
        let rank = match q {
            "targetsize-48" => 0,
            "targetsize-48_altform-unplated" => 1,
            "targetsize-64" | "targetsize-32" => 2,
            "scale-100" => 4,
            "scale-200" => 5,
            "scale-150" | "scale-125" => 6,
            q if q.starts_with("targetsize-") && !q.contains("contrast") => 7,
            q if q.starts_with("scale-") && !q.contains("contrast") => 8,
            _ => continue,
        };
        if best.as_ref().is_none_or(|(r, _)| rank < *r) {
            best = Some((rank, e.path()));
        }
    }
    match best {
        Some((r, p)) if r < 3 => Some(p),
        _ if exact.is_file() => Some(exact),
        Some((_, p)) => Some(p),
        None => None,
    }
}

/// A readable name from a package name: `Microsoft.WindowsNotepad_11.2_x64__8wekyb` gives
/// `Windows Notepad`.
pub fn package_name(pkg: &str) -> String {
    let base = pkg.split('_').next().unwrap_or(pkg);
    let last = base.rsplit('.').next().unwrap_or(base);
    let mut out = String::new();
    let mut prev_lower = false;
    for c in last.chars() {
        if c.is_uppercase() && prev_lower {
            out.push(' ');
        }
        prev_lower = c.is_lowercase();
        out.push(c);
    }
    out
}

/// The folder of a Store package. Windows leaves `PackageRootFolder` out (or empty) for some
/// main packages, Notepad among them; such a package sits in `<Program Files>\WindowsApps\<name>`.
pub fn package_root(
    stored: Option<String>,
    program_files: Option<&str>,
    pkg: &str,
) -> Option<String> {
    match stored.filter(|s| !s.trim().is_empty()) {
        Some(root) => Some(root),
        None => program_files
            .filter(|p| !p.is_empty())
            .map(|p| format!("{}\\WindowsApps\\{pkg}", p.trim_end_matches('\\'))),
    }
}

/// The `SHLoadIndirectString` sources to try, in order, for a manifest's `ms-resource:` name,
/// for the package `pkg_full` (its full name, the registry key). `ms-resource:AppName` and
/// `ms-resource:Resources/AppName` both live in the package's `Resources` map.
pub fn resource_sources(pkg_full: &str, res: &str) -> Vec<String> {
    let Some(rest) = res.strip_prefix("ms-resource:") else {
        return Vec::new();
    };
    let Some(name) = pkg_full.split('_').next().filter(|n| !n.is_empty()) else {
        return Vec::new();
    };
    let uris = if let Some(full) = rest.strip_prefix("//") {
        vec![format!("ms-resource://{full}")]
    } else {
        let rest = rest.trim_start_matches('/');
        if rest.contains('/') {
            // `Map/Name` names its own map (`ActionFX/Resources/AppDisplayName`), or is a
            // nested name in `Resources` (`AppName/Text`): try both, in that order.
            vec![
                format!("ms-resource://{name}/{rest}"),
                format!("ms-resource://{name}/Resources/{rest}"),
            ]
        } else {
            vec![format!("ms-resource://{name}/Resources/{rest}")]
        }
    };
    uris.into_iter()
        .map(|uri| format!("@{{{pkg_full}?{uri}}}"))
        .collect()
}

/// The text of a `desktop.ini` (UTF-16 with a byte order mark, or UTF-8).
pub fn ini_text(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes)
            .trim_start_matches('\u{feff}')
            .to_string()
    }
}

/// The name a Start menu folder's `desktop.ini` gives `file` under `[LocalizedFileNames]`
/// (often `@%SystemRoot%\system32\shell32.dll,-22067`, for `SHLoadIndirectString`).
pub fn localized_name(ini: &str, file: &str) -> Option<String> {
    let mut in_names = false;
    for line in ini.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_names = line.eq_ignore_ascii_case("[LocalizedFileNames]");
            continue;
        }
        if !in_names {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case(file) && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

// ---- Linux app menu files (.desktop) ----

/// The name and program of a `.desktop` file, or `None` for a hidden entry, a non-app entry,
/// or one that starts through a wrapper (flatpak, snap, env) that names no program of its own.
pub fn desktop_entry(text: &str) -> Option<(String, String)> {
    let mut in_main = false;
    let (mut name, mut exec, mut kind) = (None, None, None);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_main = line == "[Desktop Entry]";
            continue;
        }
        if !in_main {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "Name" => name = Some(v.trim().to_string()),
            "Exec" => exec = Some(v.trim().to_string()),
            "Type" => kind = Some(v.trim().to_string()),
            "NoDisplay" | "Hidden" if v.trim() == "true" => return None,
            _ => {}
        }
    }
    if kind.as_deref().is_some_and(|k| k != "Application") {
        return None;
    }
    let exec = exec?;
    let prog = first_word(&exec)?;
    let file = prog.rsplit('/').next().unwrap_or(&prog);
    if ["env", "flatpak", "snap", "sh", "bash", "gtk-launch"].contains(&file) {
        return None;
    }
    Some((name?, prog))
}

/// The icon name or path of a `.desktop` file's main entry.
pub fn desktop_icon(text: &str) -> Option<String> {
    let mut in_main = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_main = line == "[Desktop Entry]";
        } else if in_main {
            if let Some(v) = line.strip_prefix("Icon=") {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// The first word of an Exec line, with its quotes removed.
fn first_word(exec: &str) -> Option<String> {
    let s = exec.trim();
    if let Some(rest) = s.strip_prefix('"') {
        return rest.split('"').next().map(str::to_string);
    }
    s.split_whitespace().next().map(str::to_string)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    pub fn scan(found: &mut Vec<FoundApp>) {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(h) = &home {
            dirs.push(h.join(".local/share/applications"));
        }
        let data = std::env::var("XDG_DATA_DIRS")
            .unwrap_or_else(|_| "/usr/local/share:/usr/share".to_string());
        for d in data.split(':').filter(|d| !d.is_empty()) {
            dirs.push(Path::new(d).join("applications"));
        }
        // The data folders that hold the icon themes: each menu folder's parent.
        let roots: Vec<PathBuf> = dirs
            .iter()
            .filter_map(|d| d.parent().map(Path::to_path_buf))
            .collect();
        let path: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        for d in dirs {
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().is_none_or(|x| x != "desktop") {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(&p) else {
                    continue;
                };
                let Some((name, prog)) = desktop_entry(&text) else {
                    continue;
                };
                let full = if prog.starts_with('/') {
                    Some(prog)
                } else {
                    path.iter()
                        .map(|d| d.join(&prog))
                        .find(|c| c.is_file())
                        .map(|c| c.to_string_lossy().into_owned())
                };
                if let Some(full) = full {
                    // A link such as /usr/bin/firefox resolves to the real program file.
                    let real = std::fs::canonicalize(&full)
                        .map(|c| c.to_string_lossy().into_owned())
                        .unwrap_or(full);
                    let icon = desktop_icon(&text)
                        .and_then(|n| icons::of_theme_name(&n, &roots))
                        .map(Arc::new);
                    found.push(FoundApp {
                        name,
                        path: real,
                        icon,
                    });
                }
            }
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, RRF_RT_REG_EXPAND_SZ,
        RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumChildWindows, EnumWindows, GetClassNameW, GetWindow, GetWindowThreadProcessId,
        IsWindowVisible, GW_OWNER,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn env(name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    /// An indirect string (`@file,-id` or `@{package?ms-resource://...}`) as text.
    fn indirect(src: &str) -> Option<String> {
        let s = wide(src);
        let mut buf = vec![0u16; 1024];
        // SAFETY: s is NUL-terminated; buf holds buf.len() units; the reserved pointer is null.
        let hr = unsafe {
            windows_sys::Win32::UI::Shell::SHLoadIndirectString(
                s.as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                std::ptr::null_mut(),
            )
        };
        if hr < 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let out = String::from_utf16_lossy(&buf[..len]);
        (!out.trim().is_empty()).then_some(out)
    }

    pub fn scan(found: &mut Vec<FoundApp>) {
        // The Start menu first: its names are the ones the user sees.
        let mut menus = Vec::new();
        if let Ok(pd) = std::env::var("ProgramData") {
            menus.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs"));
        }
        if let Ok(ad) = std::env::var("APPDATA") {
            menus.push(PathBuf::from(ad).join(r"Microsoft\Windows\Start Menu\Programs"));
        }
        if let Ok(up) = std::env::var("USERPROFILE") {
            menus.push(PathBuf::from(up).join("Desktop"));
        }
        if let Ok(pub_) = std::env::var("PUBLIC") {
            menus.push(PathBuf::from(pub_).join("Desktop"));
        }
        for dir in menus {
            for (name, lnk) in shortcuts_in(&dir) {
                let Ok(bytes) = std::fs::read(&lnk) else {
                    continue;
                };
                if let Some(target) = lnk_target(&bytes, &env) {
                    // A Squirrel shortcut starts Update.exe, which starts the app: list the
                    // app itself (its current `app-<version>` copy), or skip the shortcut.
                    let target = if is_squirrel_update(&target) {
                        let start = lnk_args(&bytes).and_then(|a| squirrel_start_name(&a));
                        match squirrel_app(Path::new(&target), start.as_deref()) {
                            Some(app) => app.to_string_lossy().into_owned(),
                            None => continue,
                        }
                    } else {
                        target
                    };
                    // The Start menu shows the folder's localized name when desktop.ini has one.
                    let name = lnk
                        .parent()
                        .and_then(|d| std::fs::read(d.join("desktop.ini")).ok())
                        .zip(lnk.file_name().and_then(|f| f.to_str()))
                        .and_then(|(ini, file)| localized_name(&ini_text(&ini), file))
                        .and_then(|v| {
                            if v.starts_with('@') {
                                indirect(&expand_env(&v, &env))
                            } else {
                                Some(v)
                            }
                        })
                        .filter(|n| !n.trim().is_empty())
                        .unwrap_or(name);
                    found.push(FoundApp {
                        name,
                        path: target,
                        icon: None,
                    });
                }
            }
        }
        store_apps(found);
        uninstall_keys(found);
        running(found);
    }

    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the handle came from RegOpenKeyExW and is closed once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn open(root: HKEY, path: &str, view: u32) -> Option<Key> {
        let mut h: HKEY = std::ptr::null_mut();
        let p = wide(path);
        // SAFETY: p is NUL-terminated; h receives the handle.
        let rc = unsafe { RegOpenKeyExW(root, p.as_ptr(), 0, KEY_READ | view, &mut h) };
        (rc == ERROR_SUCCESS).then_some(Key(h))
    }

    fn subkeys(k: &Key) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0.. {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            // SAFETY: buf holds len units; the other out values are not wanted.
            let rc = unsafe {
                RegEnumKeyExW(
                    k.0,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    fn value(k: &Key, sub: &str, name: Option<&str>) -> Option<String> {
        let s = wide(sub);
        let n = name.map(wide);
        let mut buf = vec![0u16; 2048];
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: the strings are NUL-terminated; buf holds len bytes.
        let rc = unsafe {
            RegGetValueW(
                k.0,
                s.as_ptr(),
                n.as_ref().map_or(std::ptr::null(), |n| n.as_ptr()),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        let n = (len as usize / 2).min(buf.len());
        let v = String::from_utf16_lossy(&buf[..n]);
        let v = v.trim_end_matches('\0').trim().to_string();
        (!v.is_empty()).then_some(v)
    }

    /// `"C:\x\app.exe",0` or `C:\x\app.exe` gives `C:\x\app.exe`.
    fn exe_of(v: &str) -> Option<String> {
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .map_or(v, |r| r.split('"').next().unwrap_or(r));
        let lower = v.to_lowercase();
        let end = lower.find(".exe")? + 4;
        Some(expand_env(&v[..end], &env))
    }

    fn uninstall_keys(found: &mut Vec<FoundApp>) {
        let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        for (root, view) in [
            (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
            (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
            (HKEY_CURRENT_USER, 0),
        ] {
            let Some(k) = open(root, path, view) else {
                continue;
            };
            for sub in subkeys(&k) {
                let Some(name) = value(&k, &sub, Some("DisplayName")) else {
                    continue;
                };
                let icon_exe = value(&k, &sub, Some("DisplayIcon"))
                    .and_then(|v| exe_of(&v))
                    .filter(|e| !is_squirrel_update(e));
                // A Squirrel app's key names `app.ico` and `Update.exe --uninstall`: the
                // program is in the newest `app-<version>` folder next to Update.exe.
                let exe = icon_exe.or_else(|| {
                    value(&k, &sub, Some("UninstallString"))
                        .and_then(|v| exe_of(&v))
                        .filter(|e| is_squirrel_update(e))
                        .and_then(|u| squirrel_app(Path::new(&u), None))
                        .map(|p| p.to_string_lossy().into_owned())
                });
                if let Some(exe) = exe {
                    found.push(FoundApp {
                        name,
                        path: exe,
                        icon: None,
                    });
                }
            }
        }
    }

    /// The Store apps of this user: each package folder holds an AppxManifest.xml that names
    /// its programs. The WindowsApps folder cannot be listed, but its packages can be read.
    fn store_apps(found: &mut Vec<FoundApp>) {
        let path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        let Some(k) = open(HKEY_CURRENT_USER, path, 0) else {
            return;
        };
        for pkg in subkeys(&k) {
            let program_files = std::env::var("ProgramFiles").ok();
            let Some(root) = package_root(
                value(&k, &pkg, Some("PackageRootFolder")),
                program_files.as_deref(),
                &pkg,
            ) else {
                continue;
            };
            // Resource packs hold no app. System apps stay: Settings or Snipping Tool may be
            // needed on an allow list. Hidden parts carry AppListEntry="none" and drop out below.
            if pkg.contains("_neutral_split.") {
                continue;
            }
            let Ok(xml) = std::fs::read_to_string(Path::new(&root).join("AppxManifest.xml")) else {
                continue;
            };
            if xml.contains("<Framework>true</Framework>") {
                continue;
            }
            let resolve = |res: &str| {
                resource_sources(&pkg, res)
                    .iter()
                    .find_map(|src| indirect(src))
            };
            for app in manifest_apps_named(&xml, &package_name(&pkg), &resolve) {
                // A Store program file holds a plain icon; the tile logo is the one the user knows.
                let icon = app
                    .logo
                    .as_deref()
                    .and_then(|l| logo_file(Path::new(&root), l))
                    .and_then(|f| f.to_str().and_then(icons::read_png))
                    .map(Arc::new);
                found.push(FoundApp {
                    name: app.name,
                    path: Path::new(&root)
                        .join(app.exe)
                        .to_string_lossy()
                        .into_owned(),
                    icon,
                });
            }
        }
    }

    /// Every process that owns a visible top-level window that no other window owns, titled
    /// or not. A Store app's window belongs to ApplicationFrameHost (class
    /// `ApplicationFrameWindow`), so the app inside it counts too. Other child windows do not
    /// count: a WebView2 helper drawing inside an allowed app is no app of its own.
    pub fn desktop_window_pids() -> Vec<u32> {
        unsafe extern "system" fn child(hwnd: HWND, lp: LPARAM) -> i32 {
            // SAFETY: lp is the set passed through EnumChildWindows below, alive for the call.
            let set = unsafe { &mut *(lp as *mut std::collections::BTreeSet<u32>) };
            let mut pid = 0u32;
            // SAFETY: hwnd comes from EnumChildWindows.
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            if pid != 0 {
                set.insert(pid);
            }
            1
        }
        unsafe extern "system" fn each(hwnd: HWND, lp: LPARAM) -> i32 {
            // SAFETY: lp is the set passed to EnumWindows below, alive for the whole call.
            let set = unsafe { &mut *(lp as *mut std::collections::BTreeSet<u32>) };
            // SAFETY: hwnd comes from EnumWindows.
            let shown =
                unsafe { IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() };
            if !shown {
                return 1;
            }
            let mut pid = 0u32;
            // SAFETY: pid receives the window's process id.
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            if pid != 0 {
                set.insert(pid);
            }
            let mut class = [0u16; 64];
            // SAFETY: class holds 64 units.
            let n = unsafe { GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32) };
            if n > 0 && String::from_utf16_lossy(&class[..n as usize]) == "ApplicationFrameWindow" {
                // SAFETY: the callback only uses the set, which outlives this call.
                unsafe { EnumChildWindows(hwnd, Some(child), lp) };
            }
            1
        }
        let mut set = std::collections::BTreeSet::new();
        // SAFETY: the callback only uses the set, which outlives this call.
        unsafe { EnumWindows(Some(each), &mut set as *mut _ as LPARAM) };
        set.into_iter().collect()
    }

    /// The apps that show a window now, outside the Windows folder. The pid set is the
    /// ApplicationFrameHost-aware `desktop_window_pids` (a Store app's window belongs to
    /// ApplicationFrameHost, so the app inside the frame counts), not the titled-window
    /// set alone: the will-close line must name open Store apps (R55).
    pub fn running(found: &mut Vec<FoundApp>) {
        let shown = desktop_window_pids();
        // SAFETY: a snapshot handle, closed below.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return;
        }
        // SAFETY: PROCESSENTRY32W is plain data; dwSize is set before the first call.
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: snap is valid and e is sized.
        let mut ok = unsafe { Process32FirstW(snap, &mut e) } != 0;
        let mut procs: Vec<(u32, String)> = Vec::new();
        while ok {
            // SAFETY: a query-only handle, closed below.
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID) };
            if !h.is_null() {
                let mut buf = [0u16; 1024];
                let mut len = buf.len() as u32;
                // SAFETY: buf holds len units.
                if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0 {
                    procs.push((
                        e.th32ProcessID,
                        String::from_utf16_lossy(&buf[..len as usize]),
                    ));
                }
                // SAFETY: h came from OpenProcess.
                unsafe { CloseHandle(h) };
            }
            // SAFETY: as above.
            ok = unsafe { Process32NextW(snap, &mut e) } != 0;
        }
        // SAFETY: snap came from CreateToolhelp32Snapshot.
        unsafe { CloseHandle(snap) };
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        found.extend(running_rows(&procs, &shown, &windir));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    /// A shortcut with a LinkInfo that holds the ANSI local path, as Windows writes it.
    fn lnk_with_linkinfo(path: &str, unicode_info: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x4C];
        b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&(0x2u32 | 0x80).to_le_bytes());
        let header: u32 = if unicode_info { 0x24 } else { 0x1C };
        let mut info = vec![0u8; header as usize];
        let base_off = info.len() as u32;
        info.extend(path.bytes());
        info.push(0);
        let suffix_off = info.len() as u32;
        info.push(0);
        let mut base_w = 0;
        let mut suffix_w = 0;
        if unicode_info {
            base_w = info.len() as u32;
            for u in path.encode_utf16() {
                info.extend(u.to_le_bytes());
            }
            info.extend([0, 0]);
            suffix_w = info.len() as u32;
            info.extend([0, 0]);
        }
        let size = info.len() as u32;
        info[0..4].copy_from_slice(&size.to_le_bytes());
        info[4..8].copy_from_slice(&header.to_le_bytes());
        info[8..12].copy_from_slice(&1u32.to_le_bytes());
        info[16..20].copy_from_slice(&base_off.to_le_bytes());
        info[24..28].copy_from_slice(&suffix_off.to_le_bytes());
        if unicode_info {
            info[28..32].copy_from_slice(&base_w.to_le_bytes());
            info[32..36].copy_from_slice(&suffix_w.to_le_bytes());
        }
        b.extend(info);
        b.extend([0u8; 4]);
        b
    }

    /// A shortcut's string data: the arguments (flag 0x20) in UTF-16 or single bytes.
    fn with_args(mut b: Vec<u8>, args: &str, unicode: bool) -> Vec<u8> {
        // Drop the 4-byte terminal block, add the arguments, put the block back.
        b.truncate(b.len() - 4);
        let mut flags = u32::from_le_bytes(b[0x14..0x18].try_into().unwrap()) | 0x20;
        if !unicode {
            flags &= !0x80;
        }
        b[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        if unicode {
            let units: Vec<u16> = args.encode_utf16().collect();
            b.extend((units.len() as u16).to_le_bytes());
            for u in units {
                b.extend(u.to_le_bytes());
            }
        } else {
            b.extend((args.len() as u16).to_le_bytes());
            b.extend(args.bytes());
        }
        b.extend([0u8; 4]);
        b
    }

    /// Squirrel apps (22 Nov 2026): the shortcut's arguments come back, with or without a
    /// LinkInfo before them, and the target path still reads.
    #[test]
    fn lnk_arguments_read_after_the_link_info() {
        let target = r"C:\Users\u\AppData\Local\Discord\Update.exe";
        let args = r#"--processStart "Discord.exe""#;
        let b = with_args(lnk_with_linkinfo(target, true), args, true);
        assert_eq!(lnk_args(&b).as_deref(), Some(args));
        assert_eq!(lnk_target(&b, &no_env).as_deref(), Some(target));
        let b = with_args(lnk_with_linkinfo(target, false), args, false);
        assert_eq!(lnk_args(&b).as_deref(), Some(args));
        assert_eq!(lnk_args(&lnk_with_linkinfo(target, true)), None);
        assert_eq!(lnk_args(b"not a shortcut"), None);
    }

    #[test]
    fn squirrel_start_names() {
        let n = |a: &str| squirrel_start_name(a);
        assert_eq!(
            n(r#"--processStart "Discord.exe""#).as_deref(),
            Some("Discord.exe")
        );
        assert_eq!(n("--processStart slack.exe").as_deref(), Some("slack.exe"));
        assert_eq!(
            n(r#"--processStartAndWait "GitHub Desktop.exe" --process-start-args "x""#).as_deref(),
            Some("GitHub Desktop.exe")
        );
        assert_eq!(n("--processStart=Teams.exe").as_deref(), Some("Teams.exe"));
        // A folder part, no .exe, or no flag: refused.
        assert_eq!(n(r#"--processStart "..\..\evil.exe""#), None);
        assert_eq!(n("--processStart notes.txt"), None);
        assert_eq!(n("--squirrel-firstrun"), None);
        assert_eq!(n("--processStart"), None);
    }

    /// The newest `app-<version>` folder that holds the program wins (numbers, not text:
    /// 1.0.10 is newer than 1.0.9); a newer folder without it, and other folders, are skipped.
    #[test]
    fn squirrel_app_is_the_newest_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Discord");
        let mk = |dir: &str, file: &str| {
            let d = root.join(dir);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(file), b"MZ").unwrap();
        };
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("Update.exe"), b"MZ").unwrap();
        mk("app-1.0.9", "Discord.exe");
        mk("app-1.0.10", "Discord.exe");
        mk("app-1.0.11", "Squirrel.exe");
        mk("app-2.0.0-beta", "Discord.exe");
        mk("packages", "Discord.exe");
        let update = root.join("Update.exe");
        let want = root.join("app-1.0.10").join("Discord.exe");
        assert_eq!(
            squirrel_app(&update, Some("Discord.exe")),
            Some(want.clone())
        );
        assert_eq!(
            squirrel_app(&update, Some("discord.EXE")),
            Some(want.clone())
        );
        // No name: the file named after the app's folder.
        assert_eq!(squirrel_app(&update, None), Some(want));
        assert_eq!(squirrel_app(&update, Some("Other.exe")), None);
        assert!(is_squirrel_update(r"C:\x\Discord\Update.exe"));
        assert!(!is_squirrel_update(r"C:\x\Discord\Updater.exe"));
    }

    #[test]
    fn store_resource_names_point_into_the_package() {
        let pkg = "Microsoft.WindowsNotepad_11.2609.11.0_x64__8wekyb3d8bbwe";
        let at = |uri: &str| format!("@{{{pkg}?{uri}}}");
        assert_eq!(
            resource_sources(pkg, "ms-resource:AppName"),
            vec![at(
                "ms-resource://Microsoft.WindowsNotepad/Resources/AppName"
            )]
        );
        // Snipping Tool and Clock: `AppName/Text` sits in Resources, so it is the second try.
        assert_eq!(
            resource_sources(pkg, "ms-resource:AppName/Text"),
            vec![
                at("ms-resource://Microsoft.WindowsNotepad/AppName/Text"),
                at("ms-resource://Microsoft.WindowsNotepad/Resources/AppName/Text"),
            ]
        );
        assert_eq!(
            resource_sources(pkg, "ms-resource:Resources/AppDisplayName_Notepad")[0],
            at("ms-resource://Microsoft.WindowsNotepad/Resources/AppDisplayName_Notepad")
        );
        assert_eq!(
            resource_sources(pkg, "ms-resource://Other/Strings/X"),
            vec![at("ms-resource://Other/Strings/X")]
        );
        assert!(resource_sources(pkg, "Notepad").is_empty());
        let xml = r#"<Application Id="App" Executable="Notepad\Notepad.exe">
            <uap:VisualElements DisplayName="ms-resource:Resources/AppDisplayName_Notepad"/>
            </Application>"#;
        let named = manifest_apps_named(xml, "Windows Notepad", &|_| Some("Notepad".into()));
        assert_eq!(named[0].name, "Notepad");
        let unnamed = manifest_apps_named(xml, "Windows Notepad", &|_| None);
        assert_eq!(unnamed[0].name, "Windows Notepad");
    }

    #[test]
    fn start_menu_folders_give_localized_names() {
        let text = "[.ShellClassInfo]\r\n[LocalizedFileNames]\r\n\
                    Magnify.lnk=@%SystemRoot%\\system32\\shell32.dll,-22067\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for u in text.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let ini = ini_text(&bytes);
        assert_eq!(
            localized_name(&ini, "magnify.lnk").as_deref(),
            Some(r"@%SystemRoot%\system32\shell32.dll,-22067")
        );
        assert_eq!(localized_name(&ini, "Narrator.lnk"), None);
        assert_eq!(localized_name("[Other]\nA.lnk=B", "A.lnk"), None);
        assert_eq!(
            ini_text(b"[LocalizedFileNames]\nA.lnk=Bee"),
            "[LocalizedFileNames]\nA.lnk=Bee"
        );
    }

    #[test]
    fn store_package_without_a_stored_folder_uses_windowsapps() {
        let pkg = "Microsoft.WindowsNotepad_11.2609.11.0_x64__8wekyb3d8bbwe";
        const WANT: &str = r"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2609.11.0_x64__8wekyb3d8bbwe";
        assert_eq!(
            package_root(None, Some(r"C:\Program Files"), pkg).as_deref(),
            Some(WANT)
        );
        assert_eq!(
            package_root(Some(String::new()), Some(r"C:\Program Files\"), pkg).as_deref(),
            Some(WANT)
        );
        assert_eq!(
            package_root(
                Some(r"D:\Apps\x".to_string()),
                Some(r"C:\Program Files"),
                pkg
            )
            .as_deref(),
            Some(r"D:\Apps\x")
        );
        assert_eq!(package_root(None, None, pkg), None);
        assert_eq!(package_name(pkg), "Windows Notepad");
    }

    #[test]
    fn a_shortcut_gives_its_program_path() {
        let p = r"C:\Users\me\AppData\Local\Programs\T3 Code\T3 Code.exe";
        assert_eq!(
            lnk_target(&lnk_with_linkinfo(p, false), &no_env).as_deref(),
            Some(p)
        );
        assert_eq!(
            lnk_target(&lnk_with_linkinfo(p, true), &no_env).as_deref(),
            Some(p)
        );
    }

    #[test]
    fn a_shortcut_with_only_an_environment_path_is_expanded() {
        let mut b = vec![0u8; 0x4C];
        b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        // HasName, unicode, and HasExpString; no LinkInfo.
        b[0x14..0x18].copy_from_slice(&(0x4u32 | 0x80 | 0x200).to_le_bytes());
        let name: Vec<u16> = "Notepad".encode_utf16().collect();
        b.extend((name.len() as u16).to_le_bytes());
        for u in name {
            b.extend(u.to_le_bytes());
        }
        let mut block = vec![0u8; 0x314];
        block[0..4].copy_from_slice(&0x314u32.to_le_bytes());
        block[4..8].copy_from_slice(&0xA000_0001u32.to_le_bytes());
        for (i, u) in r"%windir%\notepad.exe".encode_utf16().enumerate() {
            block[8 + 260 + i * 2..8 + 262 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        b.extend(block);
        b.extend([0u8; 4]);
        let env = |n: &str| (n == "windir").then(|| r"C:\Windows".to_string());
        assert_eq!(
            lnk_target(&b, &env).as_deref(),
            Some(r"C:\Windows\notepad.exe")
        );
    }

    #[test]
    fn a_broken_or_foreign_file_gives_no_path() {
        assert_eq!(lnk_target(b"not a shortcut", &no_env), None);
        assert_eq!(lnk_target(&[0x4C, 0, 0, 0], &no_env), None);
        let mut cut = lnk_with_linkinfo(r"C:\a.exe", false);
        cut.truncate(0x50);
        assert_eq!(lnk_target(&cut, &no_env), None);
    }

    #[test]
    fn uninstallers_and_helpers_are_left_out() {
        assert!(is_junk("Uninstall T3 Code", r"C:\x\Uninstall T3 Code.exe"));
        assert!(is_junk("Steam", r"C:\Steam\unins000.exe"));
        assert!(is_junk("Python docs", r"C:\Python\Doc\python.chm"));
        assert!(is_junk("Visit the website", r"C:\x\site.url"));
        assert!(is_junk(
            "Microsoft Visual C++ 2015-2022 Redistributable (x64)",
            r"C:\x\vcredist.exe"
        ));
        assert!(is_junk(
            "Microsoft Edge WebView2 Runtime",
            r"C:\x\msedgewebview2.exe"
        ));
        assert!(is_junk(
            "Power Automate Desktop Updater",
            r"C:\x\PAD.Updater.exe"
        ));
        assert!(!is_junk("T3 Code", r"C:\x\T3 Code.exe"));
        assert!(!is_junk("Firefox", "/usr/lib/firefox/firefox"));
    }

    #[test]
    fn tidy_keeps_one_row_for_one_program_in_two_folders() {
        // 22 Nov 2026, the laptop's picker: "Microsoft Edge" showed twice (Application\msedge.exe
        // and its versioned copy), and "Freedom" twice (a copy under Windows\Installer).
        let dir = tempfile::tempdir().unwrap();
        let ver = dir.path().join("158.0");
        std::fs::create_dir(&ver).unwrap();
        let main = dir.path().join("msedge.exe");
        let copy = ver.join("msedge.exe");
        std::fs::write(&main, b"x").unwrap();
        std::fs::write(&copy, b"x").unwrap();
        let row = |path: &std::path::Path| FoundApp {
            name: "Microsoft Edge".into(),
            path: path.to_string_lossy().into_owned(),
            icon: None,
        };
        // The longer path first: the shorter one still wins.
        assert_eq!(tidy(vec![row(&copy), row(&main)]), vec![row(&main)]);
        assert!(is_junk(
            "Freedom",
            r"C:\Windows\Installer\{67C6E08C-8F1A-4FD6-87A8-11AFDB68E56C}\FreedomBlocker.exe"
        ));
        assert!(!is_junk(
            "Freedom",
            r"C:\Program Files (x86)\Freedom\FreedomBlocker.exe"
        ));
    }

    #[test]
    fn tidy_keeps_one_row_per_file_two_rows_for_two_files_of_one_name() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("game.exe");
        std::fs::write(&exe, b"x").unwrap();
        std::fs::write(dir.path().join("other.exe"), b"x").unwrap();
        let p = exe.to_string_lossy().into_owned();
        let rows = tidy(vec![
            FoundApp {
                name: "Space Game".into(),
                path: p.clone(),
                icon: None,
            },
            FoundApp {
                name: "game".into(),
                path: p.clone(),
                icon: None,
            },
            FoundApp {
                name: "SPACE GAME".into(),
                path: dir.path().join("other.exe").to_string_lossy().into(),
                icon: None,
            },
            FoundApp {
                name: "Gone".into(),
                path: dir.path().join("gone.exe").to_string_lossy().into(),
                icon: None,
            },
        ]);
        // One row per file (the first name of a file wins); a second file that shares the
        // display name stays, so the Store and desktop copies of one app both show, told
        // apart by the path on the row.
        assert_eq!(
            rows,
            vec![
                FoundApp {
                    name: "Space Game".into(),
                    path: p,
                    icon: None
                },
                FoundApp {
                    name: "SPACE GAME".into(),
                    path: dir.path().join("other.exe").to_string_lossy().into(),
                    icon: None
                },
            ]
        );
    }

    #[test]
    fn the_picker_keeps_same_name_apps_of_different_files() {
        // The desktop install and the Store package of one app both show (ui-lists
        // finding 7): a name alone never hides a different program file.
        let dir = tempfile::tempdir().unwrap();
        let desktop = dir.path().join(r"Programs\Spotify.exe");
        let store = dir
            .path()
            .join(r"WindowsApps\SpotifyAB.SpotifyMusic_1.2.0_x64__8wekyb\Spotify.exe");
        std::fs::create_dir_all(desktop.parent().unwrap()).unwrap();
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        std::fs::write(&desktop, b"x").unwrap();
        std::fs::write(&store, b"x").unwrap();
        let rows = tidy(vec![
            FoundApp {
                name: "Spotify".into(),
                path: desktop.to_string_lossy().into_owned(),
                icon: None,
            },
            FoundApp {
                name: "Spotify".into(),
                path: store.to_string_lossy().into_owned(),
                icon: None,
            },
        ]);
        assert_eq!(rows.len(), 2, "both rows stay, one file each");
        let paths: Vec<String> = rows.iter().map(|a| a.path.clone()).collect();
        assert!(paths.contains(&desktop.to_string_lossy().into_owned()));
        assert!(paths.contains(&store.to_string_lossy().into_owned()));
    }

    #[test]
    fn running_names_store_apps_the_frame_host_holds() {
        // The will-close line counts an open Store (UWP) app (R55): its window belongs to
        // ApplicationFrameHost, so the running apps come from the frame-aware pid set the
        // service's own window rule uses (desktop_window_pids), not titled windows alone.
        let uwp = r"C:\Program Files\WindowsApps\Microsoft.Photos_2026.1.10.0_x64__8wekyb3d8bbwe\Photos.exe";
        let rows = running_rows(
            &[
                (
                    7,
                    r"C:\Windows\System32\ApplicationFrameHost.exe".to_string(),
                ),
                (8, uwp.to_string()),
                (9, r"C:\apps\Spotify.exe".to_string()),
                (10, r"C:\apps\Idled.exe".to_string()),
            ],
            &[7, 8], // the pids the desktop rule owns: the frame host and the app inside it
            r"C:\Windows",
        );
        // Photos is named; the frame host itself and pids that own no window are not.
        assert_eq!(
            rows,
            vec![FoundApp {
                name: "Photos".to_string(),
                path: uwp.to_string(),
                icon: None,
            }]
        );
    }

    #[test]
    fn the_search_matches_the_name_or_the_file_in_any_case() {
        let apps = vec![
            FoundApp {
                name: "T3 Code".into(),
                path: r"C:\a\T3 Code.exe".into(),
                icon: None,
            },
            FoundApp {
                name: "Discord".into(),
                path: r"C:\b\Update.exe".into(),
                icon: None,
            },
            FoundApp {
                name: "Steam".into(),
                path: r"C:\c\steam.exe".into(),
                icon: None,
            },
        ];
        let names = |q: &str| {
            filter(&apps, q)
                .iter()
                .map(|a| a.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(names("t3"), vec!["T3 Code"]);
        assert_eq!(names("STEAM"), vec!["Steam"]);
        assert_eq!(names("update"), vec!["Discord"]);
        assert_eq!(names("  ").len(), 3);
    }

    #[test]
    fn store_manifests_name_their_programs() {
        let xml = r#"<Package><Applications>
            <Application Id="App" Executable="WhatsApp.exe" EntryPoint="x">
              <uap:VisualElements DisplayName="WhatsApp" Square150x150Logo="a.png"
                Square44x44Logo="Assets/Small.png"/>
            </Application>
            <Application Id="Two" Executable="bin/Tool.exe">
              <uap:VisualElements DisplayName="ms-resource:AppName"/>
            </Application>
            <Application Id="Web" StartPage="index.html"></Application>
            <Application Id="Helper" Executable="helper.exe">
              <uap:VisualElements DisplayName="Helper" AppListEntry="none"/>
            </Application>
            <Application Id="Cards" Executable="cards.exe">
              <uap:VisualElements DisplayName="Solitaire &amp; Casual Games"/>
            </Application>
        </Applications></Package>"#;
        let app = |name: &str, exe: &str, logo: Option<&str>| StoreApp {
            name: name.into(),
            exe: exe.into(),
            logo: logo.map(Into::into),
        };
        assert_eq!(
            manifest_apps(xml, "Fallback"),
            vec![
                app("WhatsApp", "WhatsApp.exe", Some(r"Assets\Small.png")),
                app("Fallback", r"bin\Tool.exe", None),
                app("Solitaire & Casual Games", "cards.exe", None),
            ]
        );
        assert_eq!(
            package_name("Microsoft.WindowsNotepad_11.2_x64__8wekyb"),
            "Windows Notepad"
        );
    }

    #[test]
    fn a_store_logo_picks_its_48_px_copy_then_the_plain_file() {
        let dir = tempfile::tempdir().unwrap();
        let assets = dir.path().join("Assets");
        std::fs::create_dir_all(&assets).unwrap();
        for f in [
            "Small.scale-200.png",
            "Small.targetsize-48.png",
            "Small.targetsize-48_contrast-black.png",
            "Other.png",
        ] {
            std::fs::write(assets.join(f), b"x").unwrap();
        }
        assert_eq!(
            logo_file(dir.path(), r"Assets/Small.png"),
            Some(assets.join("Small.targetsize-48.png"))
        );
        assert_eq!(
            logo_file(dir.path(), "Assets/Other.png"),
            Some(assets.join("Other.png"))
        );
        std::fs::remove_file(assets.join("Small.targetsize-48.png")).unwrap();
        assert_eq!(
            logo_file(dir.path(), "Assets/Small.png"),
            Some(assets.join("Small.scale-200.png"))
        );
        assert_eq!(logo_file(dir.path(), "Assets/Gone.png"), None);
    }

    #[test]
    fn desktop_files_give_the_menu_name_and_program() {
        let firefox = "[Desktop Entry]\nType=Application\nName=Firefox\nExec=firefox %u\n[Desktop Action new]\nName=New window\nExec=firefox --new-window\n";
        assert_eq!(
            desktop_entry(firefox),
            Some(("Firefox".into(), "firefox".into()))
        );
        let quoted = "[Desktop Entry]\nName=My App\nExec=\"/opt/My App/app\" --x\n";
        assert_eq!(
            desktop_entry(quoted),
            Some(("My App".into(), "/opt/My App/app".into()))
        );
        assert_eq!(
            desktop_entry("[Desktop Entry]\nName=H\nExec=h\nNoDisplay=true\n"),
            None
        );
        assert_eq!(
            desktop_entry("[Desktop Entry]\nName=F\nExec=flatpak run org.x\n"),
            None
        );
        assert_eq!(
            desktop_entry("[Desktop Entry]\nType=Link\nName=L\nExec=l\n"),
            None
        );
    }

    #[test]
    fn environment_names_expand_and_unknown_ones_stay() {
        let env = |n: &str| (n == "A").then(|| "x".to_string());
        assert_eq!(expand_env("%A%\\b", &env), "x\\b");
        assert_eq!(expand_env("%Z%\\b", &env), "%Z%\\b");
        assert_eq!(expand_env("50% off", &env), "50% off");
    }
}
