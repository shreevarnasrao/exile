//! The demo data of `--fake` and of the screenshots: no scan of the real computer, and times
//! around now, so every page shows live rows.

use lockdown_core::model::{
    AppEntry, AppList, Breaks, EndRule, ListKind, Repeat, Schedule, Settings, State,
};

use crate::installed;

pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The installed apps of `--fake` and the screenshots: no scan of the real computer.
pub fn demo_apps() -> Vec<installed::FoundApp> {
    [
        (
            "Discord",
            r"C:\Users\me\AppData\Local\Discord\app-1.0\Discord.exe",
        ),
        (
            "Google Chrome",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ),
        ("Notepad", r"C:\Windows\System32\notepad.exe"),
        (
            "Spotify",
            r"C:\Users\me\AppData\Roaming\Spotify\Spotify.exe",
        ),
        ("Steam", r"C:\Program Files (x86)\Steam\steam.exe"),
        (
            "T3 Code",
            r"C:\Users\me\AppData\Local\Programs\T3 Code\T3 Code.exe",
        ),
        (
            "Visual Studio Code",
            r"C:\Users\me\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        ),
        ("VLC media player", r"C:\Program Files\VideoLAN\VLC\vlc.exe"),
        (
            "WhatsApp",
            r"C:\Program Files\WindowsApps\WhatsApp\WhatsApp.exe",
        ),
    ]
    .into_iter()
    .map(|(name, path)| installed::FoundApp {
        name: name.into(),
        path: path.into(),
        icon: None,
    })
    .collect()
}

/// The demo data of `--fake`, and of the screenshots (T16B 8): two lists, a running block, a
/// repeating schedule, and a schedule with one break. The times sit around now, so every tab
/// shows live rows; the tips of the trusted time come from `last_trusted`.
pub fn demo_state() -> State {
    let now = now_millis();
    const MIN: i64 = 60_000;
    const DAY: i64 = 86_400_000;
    let app = |name: &str| AppEntry {
        path: format!("C:\\apps\\{name}"),
        name: name.into(),
        original_filename: None,
        product_name: None,
        sha256: None,
        size: None,
        signer: None,
    };
    State {
        generation: 3,
        settings: Settings {
            chrome_allowed: vec![app("chrome.exe")],
            ..Settings::default()
        },
        lists: vec![
            AppList {
                id: "l-focus".into(),
                name: "Focus".into(),
                kind: ListKind::Block,
                apps: vec![app("game.exe"), app("chrome.exe")],
            },
            AppList {
                id: "l-only".into(),
                name: "Only these".into(),
                kind: ListKind::Allow,
                apps: vec![app("code.exe")],
            },
            AppList {
                id: "l-deep".into(),
                name: "Deep work".into(),
                kind: ListKind::Block,
                apps: vec![app("solitaire.exe")],
            },
        ],
        schedules: vec![
            // The break demo (R9): 27 minutes into a 25-and-5 span, so the Status tab shows
            // the In break row at screenshot time.
            Schedule {
                id: "s-pause".into(),
                list_id: "l-deep".into(),
                start: now - 27 * MIN,
                end: EndRule::At {
                    end: now + 90 * MIN,
                },
                repeat: None,
                breaks: Some(Breaks {
                    work_min: 25,
                    break_min: 5,
                }),
                test_mode: false,
                cancelled: false,
                allowance_min: None,
                intention: None,
            },
            // The running block (R16): it started 15 minutes ago and ends 45 minutes from now.
            Schedule {
                id: "s-run".into(),
                list_id: "l-focus".into(),
                start: now - 15 * MIN,
                end: EndRule::At {
                    end: now + 45 * MIN,
                },
                repeat: None,
                breaks: None,
                test_mode: false,
                cancelled: false,
                allowance_min: Some(15),
                intention: None,
            },
            // The repeating schedule (R46): every weekday until four weeks from today.
            Schedule {
                id: "s-week".into(),
                list_id: "l-focus".into(),
                start: now + 2 * 60 * MIN,
                end: EndRule::At {
                    end: now + 2 * 60 * MIN + 90 * MIN,
                },
                repeat: Some(Repeat::Weekdays {
                    days: vec![0, 1, 2, 3, 4],
                    until: now + 28 * DAY,
                }),
                breaks: None,
                test_mode: false,
                cancelled: false,
                allowance_min: None,
                intention: None,
            },
            // One break (R9): the allow list runs with 25 minutes of work and 5 of break, so the
            // Status tab shows the frozen app with its Restart button (R32).
            Schedule {
                id: "s-brk".into(),
                list_id: "l-only".into(),
                start: now - 5 * MIN,
                end: EndRule::At {
                    end: now + 3 * 60 * MIN,
                },
                repeat: None,
                breaks: Some(Breaks {
                    work_min: 25,
                    break_min: 5,
                }),
                test_mode: false,
                cancelled: false,
                allowance_min: None,
                intention: Some("Write the chapter 3 draft".into()),
            },
        ],
        recent: vec![app("code.exe"), app("game.exe")],
        last_trusted: Some(now),
        allowance_use: Vec::new(),
    }
}
