//! R43: the app and the service read a file's PE names the same way. A list entry recorded by
//! the app must match the running file the service reads, or an allowed app is closed.

use std::collections::HashMap;

use exile_client::{pe_string_tables, pick_pe_string};

/// A version block as a map of sub-block paths to strings. Like `VerQueryValueW`, the table
/// key compares without case (Store Notepad stores `040904B0`, the readers ask `040904b0`).
fn lookup(block: &HashMap<String, String>) -> impl FnMut(&str) -> Option<String> + '_ {
    move |sub: &str| block.get(&sub.to_lowercase()).cloned()
}

/// Store Notepad (Microsoft.WindowsNotepad 11.2609.11.0, read on the owner's laptop on 9 Dec
/// 2026): its Translation names language neutral (0x0000, 0x04b0), but its one string table
/// is `040904B0`. Before the fix the service read only the table the Translation names, got
/// no names, and closed Notepad although the allow list named it.
#[test]
fn r43_notepad_names_one_table_and_stores_another() {
    let block: HashMap<String, String> = [
        (
            "\\stringfileinfo\\040904b0\\originalfilename",
            "Notepad.exe",
        ),
        ("\\stringfileinfo\\040904b0\\productname", "Notepad"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let tables = pe_string_tables(&[(0x0000, 0x04b0)]);
    assert_eq!(
        pick_pe_string(&tables, "OriginalFilename", lookup(&block)).as_deref(),
        Some("Notepad.exe")
    );
    assert_eq!(
        pick_pe_string(&tables, "ProductName", lookup(&block)).as_deref(),
        Some("Notepad")
    );
}

/// A table only the Translation names (a British English build) is still read.
#[test]
fn r43_a_table_only_the_translation_names_is_read() {
    let block: HashMap<String, String> = [(
        "\\stringfileinfo\\080904b0\\originalfilename".to_string(),
        "Game.exe".to_string(),
    )]
    .into_iter()
    .collect();
    let tables = pe_string_tables(&[(0x0809, 0x04b0)]);
    assert_eq!(
        pick_pe_string(&tables, "OriginalFilename", lookup(&block)).as_deref(),
        Some("Game.exe")
    );
    assert_eq!(pick_pe_string(&tables, "ProductName", lookup(&block)), None);
}

/// The usual tables come first, in the order every stored entry was read with, and a pair the
/// Translation repeats is not tried twice.
#[test]
fn r43_usual_tables_first_without_repeats() {
    assert_eq!(
        pe_string_tables(&[(0x0000, 0x04b0), (0x0407, 0x04b0)]),
        ["040904b0", "040904e4", "000004b0", "040704b0"]
    );
    assert_eq!(pe_string_tables(&[]), ["040904b0", "040904e4", "000004b0"]);
}
