//! List import and export (R5, R6). File format: JSON `{"format":"lockdown-list/1","list":AppList}`.

use crate::model::AppList;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ListFileError {
    #[error("the file is not a Lockdown list")]
    BadFormat,
    #[error("the list has no name")]
    NoName,
}

/// Write a list to the file text. A later `import_list` of that text gives an equal list.
pub fn export_list(list: &AppList) -> String {
    let _ = list;
    todo!("T03")
}

/// Read a list from file text. A bad file returns an error and changes nothing.
pub fn import_list(text: &str) -> Result<AppList, ListFileError> {
    let _ = text;
    todo!("T03")
}
