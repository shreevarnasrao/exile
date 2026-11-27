//! Tests for list import and export (R5, R6) and named lists (R15).

use lockdown_core::lists::{export_list, import_list, ListFileError};
use lockdown_core::model::{AppEntry, AppList, ListKind, State};

fn entry(
    path: &str,
    name: &str,
    original: Option<&str>,
    product: Option<&str>,
    sha: Option<&str>,
) -> AppEntry {
    AppEntry {
        path: path.to_string(),
        name: name.to_string(),
        original_filename: original.map(|s| s.to_string()),
        product_name: product.map(|s| s.to_string()),
        sha256: sha.map(|s| s.to_string()),
        size: None,
        signer: None,
    }
}

fn full_list(kind: ListKind) -> AppList {
    AppList {
        id: "list-1".to_string(),
        name: "Deep work".to_string(),
        kind,
        apps: vec![
            entry(
                r"C:\Program Files\Blizzard\code.exe",
                "code.exe",
                Some("Code.exe"),
                Some("Visual Studio Code"),
                Some("ab12cd"),
            ),
            entry(
                "/usr/bin/spotify",
                "spotify",
                None,
                Some("Spotify"),
                Some("ef34"),
            ),
            entry("/opt/games/game", "game", None, None, None),
        ],
    }
}

#[test]
fn r05_import_list() {
    let good = import_list(&export_list(&full_list(ListKind::Block))).unwrap();
    assert_eq!(good, full_list(ListKind::Block));

    assert_eq!(
        import_list("not json at all"),
        Err(ListFileError::BadFormat)
    );

    let wrong_format =
        r#"{"format":"wrong/9","list":{"id":"l","name":"X","kind":"block","apps":[]}}"#;
    assert_eq!(import_list(wrong_format), Err(ListFileError::BadFormat));

    let no_format = r#"{"list":{"id":"l","name":"X","kind":"block","apps":[]}}"#;
    assert_eq!(import_list(no_format), Err(ListFileError::BadFormat));

    let empty_name =
        r#"{"format":"lockdown-list/1","list":{"id":"l","name":"   ","kind":"block","apps":[]}}"#;
    assert_eq!(import_list(empty_name), Err(ListFileError::NoName));
}

#[test]
fn r06_export_round_trip() {
    let allow = full_list(ListKind::Allow);
    let block = full_list(ListKind::Block);
    assert_eq!(import_list(&export_list(&allow)), Ok(allow));
    let text = export_list(&block);
    assert_eq!(import_list(text.as_str()), Ok(block));
    assert!(text.contains(r#""format":"lockdown-list/1""#));
}

#[test]
fn r15_named_lists() {
    let state = State {
        lists: vec![
            AppList {
                id: "l1".to_string(),
                name: "Coding".to_string(),
                kind: ListKind::Block,
                apps: vec![entry("/usr/bin/code", "code", None, None, None)],
            },
            AppList {
                id: "l2".to_string(),
                name: "Study".to_string(),
                kind: ListKind::Allow,
                apps: vec![],
            },
            AppList {
                id: "l3".to_string(),
                name: "Deep work".to_string(),
                kind: ListKind::Block,
                apps: vec![],
            },
        ],
        ..Default::default()
    };
    let text = serde_json::to_string(&state).unwrap();
    let back: State = serde_json::from_str(&text).unwrap();
    assert_eq!(back.lists, state.lists);
    let names: Vec<&str> = back.lists.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, vec!["Coding", "Study", "Deep work"]);
}
