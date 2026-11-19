//! The native file dialogs of the Lists and Settings pages (Windows). Elsewhere each function
//! answers `None` and the page keeps its typed path field.

/// Pick one app file (an .exe on Windows).
pub fn pick_app(title: &str) -> Option<String> {
    #[cfg(windows)]
    {
        let start = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        return rfd::FileDialog::new()
            .set_title(title)
            .set_directory(start)
            .add_filter("Apps", &["exe"])
            .pick_file()
            .map(|p| p.to_string_lossy().into_owned());
    }
    #[cfg(not(windows))]
    {
        let _ = title;
        None
    }
}

/// Pick a list file to import.
pub fn pick_list_file() -> Option<String> {
    #[cfg(windows)]
    {
        return rfd::FileDialog::new()
            .set_title("Import a list")
            .add_filter("Lockdown list", &["json"])
            .pick_file()
            .map(|p| p.to_string_lossy().into_owned());
    }
    #[cfg(not(windows))]
    None
}

/// Pick where to save the list `name`.
pub fn save_list_file(name: &str) -> Option<String> {
    #[cfg(windows)]
    {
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
        return rfd::FileDialog::new()
            .set_title("Export the list")
            .set_file_name(format!("{}.json", safe.trim()))
            .add_filter("Lockdown list", &["json"])
            .save_file()
            .map(|p| p.to_string_lossy().into_owned());
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        None
    }
}
