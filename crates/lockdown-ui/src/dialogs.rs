//! The native file dialogs of the Lists and Settings pages: Windows, and Linux through the
//! desktop portal. Elsewhere, or when the portal is missing, each function answers `None` and
//! the page keeps its typed path field.

/// Pick one app file (an .exe on Windows).
#[cfg(windows)]
pub fn pick_app(title: &str) -> Option<String> {
    let start = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    rfd::FileDialog::new()
        .set_title(title)
        .set_directory(start)
        .add_filter("Apps", &["exe"])
        .pick_file()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Pick one app file (any executable file on Linux, so no extension filter).
#[cfg(target_os = "linux")]
pub fn pick_app(title: &str) -> Option<String> {
    rfd::FileDialog::new()
        .set_title(title)
        .set_directory("/usr/bin")
        .pick_file()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Pick a list file to import.
#[cfg(any(windows, target_os = "linux"))]
pub fn pick_list_file() -> Option<String> {
    rfd::FileDialog::new()
        .set_title("Import a list")
        .add_filter("Lockdown list", &["json"])
        .pick_file()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Pick where to save the list `name`.
#[cfg(any(windows, target_os = "linux"))]
pub fn save_list_file(name: &str) -> Option<String> {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == ' ' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    rfd::FileDialog::new()
        .set_title("Export the list")
        .set_file_name(format!("{}.json", safe.trim()))
        .add_filter("Lockdown list", &["json"])
        .save_file()
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn pick_app(_title: &str) -> Option<String> {
    None
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn pick_list_file() -> Option<String> {
    None
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn save_list_file(_name: &str) -> Option<String> {
    None
}
