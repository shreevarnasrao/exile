//! Signed state (R35). File text: line 1 is `LDS1 <hex HMAC-SHA256 of the body bytes>`, then `\n`,
//! then the body: compact `State` JSON. The MAC covers the exact body bytes.

use crate::model::State;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StateError {
    #[error("the state file was changed outside Lockdown")]
    BadMac,
    #[error("the state file is not readable")]
    BadFormat,
    #[error("the state file is older than the one already loaded")]
    Rollback,
}

pub fn seal(state: &State, key: &[u8]) -> String {
    let _ = (state, key);
    todo!("T11")
}

/// Verify and read. `min_generation` is the highest generation seen (from the second copy);
/// a lower generation is a rollback and fails.
pub fn open(text: &str, key: &[u8], min_generation: u64) -> Result<State, StateError> {
    let _ = (text, key, min_generation);
    todo!("T11")
}

/// Pick the state to use from the primary and backup copies. A bad copy is ignored. The higher valid
/// generation wins. When both are bad, `Err` and the service keeps enforcing its in-memory state
/// (or, at start, a fail-closed state that blocks nothing new but refuses every loosening).
pub fn pick(primary: Option<&str>, backup: Option<&str>, key: &[u8]) -> Result<State, StateError> {
    let _ = (primary, backup, key);
    todo!("T11")
}
