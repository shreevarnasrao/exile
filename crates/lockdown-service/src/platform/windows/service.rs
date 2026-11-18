//! The Windows service host (R33) and the names, paths and the engine loop shared by
//! `lockdownd service` and `lockdownd console`.

/// The service account name the SCM knows (R33). Dev-escape builds install a parallel
/// `LockdownTest` service so tests never touch a real `Lockdown` (R47).
#[cfg(feature = "dev-escape")]
pub const SERVICE_NAME: &str = "LockdownTest";
#[cfg(not(feature = "dev-escape"))]
pub const SERVICE_NAME: &str = "Lockdown";

/// `%ProgramData%\Lockdown`, dev-escape: `%ProgramData%\LockdownTest` (R35).
pub fn data_dir() -> std::path::PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    std::path::Path::new(&base).join(SERVICE_NAME)
}

/// The per-boot token file the UI reads to connect (R35).
pub fn token_path() -> std::path::PathBuf {
    data_dir().join("token")
}

/// The folder of the running exe: `lockdownd.exe` and `lockdown.exe` live here (R36).
pub fn install_dir() -> Result<std::path::PathBuf, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("cannot find the running exe: {e}"))?;
    exe.parent()
        .map(std::path::Path::to_path_buf)
        .ok_or_else(|| "the exe has no parent folder".to_string())
}
