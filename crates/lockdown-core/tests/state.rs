//! R35: the stored state is tamper-evident. A changed body byte, a wrong key or garbage is refused;
//! a lower generation than the running one is a rollback; `pick` takes the highest valid generation.

use lockdown_core::model::{AppEntry, AppList, ListKind, Settings, State};
use lockdown_core::state::{self, StateError};

fn sample(generation: u64) -> State {
    State {
        generation,
        settings: Settings::default(),
        lists: vec![AppList {
            id: "l1".to_string(),
            name: "Games".to_string(),
            kind: ListKind::Block,
            apps: vec![AppEntry {
                path: "C:/Games/game.exe".to_string(),
                name: "game.exe".to_string(),
                original_filename: None,
                product_name: None,
                sha256: None,
                size: None,
                signer: None,
            }],
        }],
        schedules: vec![],
        recent: vec![],
        last_trusted: None,
        allowance_use: Vec::new(),
    }
}

/// Change one body byte (the digit of the leading `generation` field) so the MAC no longer matches.
fn tamper_body(sealed: &str) -> String {
    const GEN_PREFIX: &str = "{\"generation\":";
    let mut bytes = sealed.as_bytes().to_vec();
    let body_start = bytes
        .iter()
        .position(|&b| b == b'\n')
        .expect("a sealed file has the header line");
    let at = body_start + GEN_PREFIX.len();
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    String::from_utf8(bytes).expect("still UTF-8")
}

#[test]
fn r35_tamper_evident_state() {
    let key = b"state-key-held-by-root-only";

    // Round trip.
    let state = sample(0);
    let sealed = state::seal(&state, key);
    assert!(sealed.starts_with("LDS1 "));
    assert_eq!(state::open(&sealed, key, 0), Ok(state));

    // One changed body byte: BadMac.
    let tampered = tamper_body(&sealed);
    assert_ne!(tampered, sealed);
    assert_eq!(state::open(&tampered, key, 0), Err(StateError::BadMac));

    // Another key: BadMac.
    assert_eq!(
        state::open(&sealed, b"wrong key", 0),
        Err(StateError::BadMac)
    );

    // Garbage: BadFormat.
    assert_eq!(state::open("garbage", key, 0), Err(StateError::BadFormat));
    assert_eq!(state::open("", key, 0), Err(StateError::BadFormat));
    assert_eq!(
        state::open("LDS1 zz\n{}", key, 0),
        Err(StateError::BadFormat)
    );

    // A `min_generation` above the stored one is a rollback; equal or below is not.
    let later = sample(3);
    let sealed_later = state::seal(&later, key);
    assert_eq!(state::open(&sealed_later, key, 0), Ok(later.clone()));
    assert_eq!(state::open(&sealed_later, key, 3), Ok(later.clone()));
    assert_eq!(
        state::open(&sealed_later, key, 4),
        Err(StateError::Rollback)
    );

    // `pick` takes the higher valid generation, either order.
    let low = state::seal(&sample(1), key);
    let low_state = sample(1);
    assert_eq!(
        state::pick(Some(low.as_str()), Some(sealed_later.as_str()), key),
        Ok(later.clone())
    );
    assert_eq!(
        state::pick(Some(sealed_later.as_str()), Some(low.as_str()), key),
        Ok(later.clone())
    );

    // A tampered copy is ignored, even against a lower valid one.
    let bad_high = tamper_body(&sealed_later);
    assert_eq!(
        state::pick(Some(low.as_str()), Some(bad_high.as_str()), key),
        Ok(low_state.clone())
    );
    assert_eq!(
        state::pick(Some(bad_high.as_str()), Some(low.as_str()), key),
        Ok(low_state.clone())
    );

    // Both bad: error.
    assert_eq!(
        state::pick(Some("garbage"), Some("also bad"), key),
        Err(StateError::BadFormat)
    );
    let other_key = state::seal(&sample(9), b"another key");
    assert_eq!(
        state::pick(Some(bad_high.as_str()), Some(other_key.as_str()), key),
        Err(StateError::BadMac)
    );

    // One None and one valid: the valid one.
    assert_eq!(
        state::pick(Some(low.as_str()), None, key),
        Ok(low_state.clone())
    );
    assert_eq!(state::pick(None, Some(low.as_str()), key), Ok(low_state));
}
