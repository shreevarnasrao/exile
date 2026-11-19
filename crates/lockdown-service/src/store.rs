//! The signed state store (R35): a key file plus two copies of the sealed state.
//!
//! `Store::open` reads the key and the `state.lds` / `state.bak.lds` pair through
//! `lockdown_core::state::pick`; `Store::save` seals the state and writes each copy atomically
//! through a `*.tmp` file. File permissions are the platform's job (T20, T21), never this file's.

#![allow(dead_code)] // used by the engine, the pipe server and the runner (T19, T23)

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use rand::RngCore;

use lockdown_core::model::State;
use lockdown_core::state;

const KEY_LEN: usize = 32;

/// What `Store::open` found on disk.
#[derive(Debug, PartialEq, Eq)]
pub enum LoadResult {
    /// No state files: the engine starts from `State::default()`.
    Fresh,
    /// A valid copy was loaded.
    Loaded(State),
    /// State files exist but none is valid, or the key file is missing while state files exist.
    /// The engine starts from `State::default()` with `tampered = true` and refuses every
    /// loosening change (R35).
    Tampered,
}

/// The directory holding `key`, `state.lds` and `state.bak.lds`.
pub struct Store {
    dir: PathBuf,
    key: Vec<u8>,
}

impl Store {
    /// Open the store in `dir`. Creates the directory, and on first run with no state files a
    /// fresh key of 32 random bytes. Returns the store and what was loaded.
    pub fn open(dir: &Path) -> io::Result<(Store, LoadResult)> {
        fs::create_dir_all(dir)?;
        let key_path = dir.join("key");
        let key = match fs::read(&key_path) {
            Ok(bytes) if bytes.len() == KEY_LEN => bytes,
            // Missing or wrong length: mint a new key. With state files present the check below
            // then fails the MAC and the engine starts tampered (fail closed, R35).
            Ok(_) => new_key(&key_path)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => new_key(&key_path)?,
            Err(e) => return Err(e),
        };
        let store = Store {
            dir: dir.to_path_buf(),
            key,
        };
        let primary = dir.join("state.lds");
        let backup = dir.join("state.bak.lds");
        if !primary.exists() && !backup.exists() {
            return Ok((store, LoadResult::Fresh));
        }
        let primary = read_opt(&primary)?;
        let backup = read_opt(&backup)?;
        let result = match state::pick(primary.as_deref(), backup.as_deref(), &store.key) {
            Ok(state) => LoadResult::Loaded(state),
            Err(_) => LoadResult::Tampered,
        };
        Ok((store, result))
    }

    /// Seal and save the state: `state.tmp` -> `state.lds`, then `state.bak.tmp` ->
    /// `state.bak.lds`. Each copy is flushed and synced before the rename, so a crash mid-write
    /// leaves either the old or the new file, never a torn one (R35).
    pub fn save(&self, state: &State) -> io::Result<()> {
        let text = state::seal(state, &self.key);
        write_copy(
            &self.dir.join("state.lds"),
            &self.dir.join("state.tmp"),
            &text,
        )?;
        write_copy(
            &self.dir.join("state.bak.lds"),
            &self.dir.join("state.bak.tmp"),
            &text,
        )?;
        Ok(())
    }
}

/// A fresh random key, written at once so later runs can still open the saved state.
fn new_key(path: &Path) -> io::Result<Vec<u8>> {
    let mut key = vec![0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut key);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(&key)?;
    file.flush()?;
    file.sync_all()?;
    Ok(key)
}

/// The file text, or `None` when it does not exist. Any other read error is an error.
fn read_opt(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Write `text` to `tmp_path` (flush and sync), then rename it over `final_path`.
fn write_copy(final_path: &Path, tmp_path: &Path, text: &str) -> io::Result<()> {
    let mut file = fs::File::create(tmp_path)?;
    file.write_all(text.as_bytes())?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp_path, final_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockdown_core::model::State;

    const T0: i64 = 1_700_000_000_000;

    fn seeded() -> State {
        State {
            generation: 3,
            last_trusted: Some(T0),
            allowance_use: Vec::new(),
            ..State::default()
        }
    }

    /// Flip one byte after the `LDS1 <mac>` header line, so the body no longer matches the MAC.
    fn corrupt(path: &Path) {
        let mut bytes = fs::read(path).expect("read the state file");
        let pos = bytes
            .iter()
            .position(|&b| b == b'\n')
            .expect("the state file has a header line")
            + 1;
        bytes[pos] ^= 0x01;
        fs::write(path, &bytes).expect("write the corrupted file");
    }

    #[test]
    fn r35_store_fresh_directory() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let (store, load) = Store::open(tmp.path()).expect("open");
        assert_eq!(load, LoadResult::Fresh);
        let key = fs::read(tmp.path().join("key")).expect("key file");
        assert_eq!(key.len(), 32);
        assert!(!tmp.path().join("state.lds").exists());
        assert!(!tmp.path().join("state.bak.lds").exists());
        drop(store);
    }

    #[test]
    fn r35_store_round_trip() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let want = seeded();
        {
            let (store, load) = Store::open(tmp.path()).expect("open");
            assert_eq!(load, LoadResult::Fresh);
            store.save(&want).expect("save");
        }
        let (store, load) = Store::open(tmp.path()).expect("reopen");
        assert_eq!(load, LoadResult::Loaded(want));
        drop(store);
    }

    #[test]
    fn r35_store_loads_backup() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let want = seeded();
        {
            let (store, _) = Store::open(tmp.path()).expect("open");
            store.save(&want).expect("save");
        }
        corrupt(&tmp.path().join("state.lds"));
        let (_, load) = Store::open(tmp.path()).expect("reopen");
        assert_eq!(load, LoadResult::Loaded(want));
    }

    #[test]
    fn r35_store_tampered_when_both_bad() {
        let tmp = tempfile::tempdir().expect("temp dir");
        {
            let (store, _) = Store::open(tmp.path()).expect("open");
            store.save(&seeded()).expect("save");
        }
        corrupt(&tmp.path().join("state.lds"));
        corrupt(&tmp.path().join("state.bak.lds"));
        let (_, load) = Store::open(tmp.path()).expect("reopen");
        assert_eq!(load, LoadResult::Tampered);
    }

    #[test]
    fn r35_store_missing_key_is_tampered() {
        let tmp = tempfile::tempdir().expect("temp dir");
        {
            let (store, _) = Store::open(tmp.path()).expect("open");
            store.save(&seeded()).expect("save");
        }
        fs::remove_file(tmp.path().join("key")).expect("remove the key");
        let (_, load) = Store::open(tmp.path()).expect("reopen");
        assert_eq!(load, LoadResult::Tampered);
    }

    #[test]
    fn r35_store_bad_key_is_tampered() {
        let tmp = tempfile::tempdir().expect("temp dir");
        {
            let (store, _) = Store::open(tmp.path()).expect("open");
            store.save(&seeded()).expect("save");
        }
        fs::write(tmp.path().join("key"), b"too short").expect("write a short key");
        let (_, load) = Store::open(tmp.path()).expect("reopen");
        assert_eq!(load, LoadResult::Tampered);
    }
}
