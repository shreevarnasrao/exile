//! List import and export (R5, R6). File format: JSON `{"format":"lockdown-list/1","list":AppList}`.

use crate::model::AppList;
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ListFileError {
    #[error("the file is not a Lockdown list")]
    BadFormat,
    #[error("the list has no name")]
    NoName,
}

const FORMAT: &str = "lockdown-list/1";

#[derive(Serialize, Deserialize)]
struct ListFile {
    format: String,
    list: AppList,
}

/// Write a list to the file text. A later `import_list` of that text gives an equal list.
pub fn export_list(list: &AppList) -> String {
    let file = ListFile {
        format: FORMAT.to_string(),
        list: list.clone(),
    };
    serde_json::to_string(&file).unwrap_or_default()
}

/// Read a list from file text. A bad file returns an error and changes nothing.
pub fn import_list(text: &str) -> Result<AppList, ListFileError> {
    let file: ListFile = serde_json::from_str(text).map_err(|_| ListFileError::BadFormat)?;
    if file.format != FORMAT {
        return Err(ListFileError::BadFormat);
    }
    if file.list.name.trim().is_empty() {
        return Err(ListFileError::NoName);
    }
    Ok(file.list)
}
