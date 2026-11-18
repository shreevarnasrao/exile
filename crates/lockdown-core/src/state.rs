//! Signed state (R35). File text: line 1 is `LDS1 <hex HMAC-SHA256 of the body bytes>`, then `\n`,
//! then the body: compact `State` JSON. The MAC covers the exact body bytes.

use crate::model::State;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StateError {
    #[error("the state file was changed outside Lockdown")]
    BadMac,
    #[error("the state file is not readable")]
    BadFormat,
    #[error("the state file is older than the one already loaded")]
    Rollback,
}

fn tag(key: &[u8], body: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(body);
    mac.finalize().into_bytes().into()
}

pub fn seal(state: &State, key: &[u8]) -> String {
    let body = serde_json::to_string(state).expect("compact State JSON");
    let mac = tag(key, body.as_bytes());
    format!("LDS1 {}\n{}", hex::encode(mac), body)
}

/// Verify and read. `min_generation` is the highest generation seen (from the second copy);
/// a lower generation is a rollback and fails.
pub fn open(text: &str, key: &[u8], min_generation: u64) -> Result<State, StateError> {
    let (header, body) = text.split_once('\n').ok_or(StateError::BadFormat)?;
    let hex_tag = header.strip_prefix("LDS1 ").ok_or(StateError::BadFormat)?;
    let tag = hex::decode(hex_tag).map_err(|_| StateError::BadFormat)?;
    if tag.len() != 32 {
        return Err(StateError::BadFormat);
    }
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(body.as_bytes());
    // Constant-time compare (hmac's verify_slice), so the check does not leak the tag byte by byte.
    mac.verify_slice(&tag).map_err(|_| StateError::BadMac)?;
    let state: State = serde_json::from_str(body).map_err(|_| StateError::BadFormat)?;
    if min_generation > state.generation {
        return Err(StateError::Rollback);
    }
    Ok(state)
}

/// Pick the state to use from the primary and backup copies. A bad copy is ignored. The higher valid
/// generation wins. When both are bad, `Err` and the service keeps enforcing its in-memory state
/// (or, at start, a fail-closed state that blocks nothing new but refuses every loosening).
pub fn pick(primary: Option<&str>, backup: Option<&str>, key: &[u8]) -> Result<State, StateError> {
    let p = primary.map(|text| open(text, key, 0));
    let b = backup.map(|text| open(text, key, 0));
    match (p, b) {
        (Some(Ok(p)), Some(Ok(b))) => {
            if b.generation > p.generation {
                Ok(b)
            } else {
                Ok(p)
            }
        }
        (Some(Ok(p)), _) => Ok(p),
        (_, Some(Ok(b))) => Ok(b),
        (Some(Err(e)), _) => Err(e),
        (None, Some(Err(e))) => Err(e),
        (None, None) => Err(StateError::BadFormat),
    }
}
