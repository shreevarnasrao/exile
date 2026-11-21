//! `--fake --screenshot <dir>` (T16B 8): one picture of each page and state, at 1280 by 800
//! and at the window's smallest size, then the process ends at 0. Each scene builds its own
//! fake view-model; the view-model runs on the window's thread here (`Hub::Local`), so each
//! picture shows exactly the scene. One timer step sets a scene up and the next one takes
//! the picture, so the window has laid itself out in between. `take_snapshot` renders
//! offscreen; no paint event is waited for. Any failure ends the run with an error.

use std::{cell::RefCell, path::Path, rc::Rc, time::Duration};

use lockdown_core::{
    ipc::BlockedApp,
    model::{Breaks, EndRule, Schedule, State},
};
use slint::ComponentHandle;

use crate::{
    backend::FakeBackend,
    demo::{demo_apps, demo_state, now_millis},
    forget_shown,
    installed::FoundApp,
    snapshot::IconCache,
    vm::AppVM,
    wire, BlockedCard, Hub, LockdownUI,
};

const MIN: i64 = 60_000;
const HOUR: i64 = 60 * MIN;

/// The two sizes: the usual one, and the window's minimum (ui/lockdown.slint).
const SIZES: [(&str, f32, f32); 2] = [("", 1280.0, 800.0), ("-min", 780.0, 520.0)];

struct Scene {
    name: &'static str,
    make: fn() -> AppVM,
    /// What the scene does on the window itself: open a picker.
    window: fn(&LockdownUI),
}

fn nothing(_: &LockdownUI) {}

fn fake_vm(state: State, blocked: Vec<BlockedApp>) -> AppVM {
    let backend = FakeBackend {
        time_ok: true,
        blocked,
        ..Default::default()
    };
    let mut vm = AppVM::new(Box::new(backend), state);
    vm.installed = Some(demo_apps());
    vm.poll();
    vm.follow_last_block();
    vm
}

fn blocked_demo() -> Vec<BlockedApp> {
    let now = now_millis();
    let row = |name: &str, path: &str, ago: i64| BlockedApp {
        name: name.into(),
        path: path.into(),
        at: now - ago * MIN,
    };
    vec![
        row("steam.exe", r"C:\Program Files (x86)\Steam\steam.exe", 4),
        // A part of Windows the user never opened: Recently blocked leaves it out.
        row("SearchHost.exe", r"C:\Windows\SystemApps\SearchHost.exe", 6),
        row(
            "chrome.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            9,
        ),
        row("game.exe", r"C:\apps\game.exe", 11),
    ]
}

/// The apps with a window open now, as the Start summary reads them.
fn running_demo() -> Vec<FoundApp> {
    [
        (
            "Spotify",
            r"C:\Users\me\AppData\Roaming\Spotify\Spotify.exe",
        ),
        (
            "Discord",
            r"C:\Users\me\AppData\Local\Discord\app-1.0\Discord.exe",
        ),
        ("Code", r"C:\apps\code.exe"),
    ]
    .into_iter()
    .map(|(name, path)| FoundApp {
        name: name.into(),
        path: path.into(),
        icon: None,
    })
    .collect()
}

fn demo_vm(tab: i32) -> AppVM {
    let mut vm = fake_vm(demo_state(), blocked_demo());
    vm.push_notice("Focus started · Write the chapter 3 draft".into());
    vm.push_notice("Steam blocked · 41 min left · Write the chapter 3 draft".into());
    vm.open_tab(tab);
    vm
}

fn block(id: &str, list: &str, start: i64, end: i64) -> Schedule {
    Schedule {
        id: id.into(),
        list_id: list.into(),
        start,
        end: EndRule::At { end },
        repeat: None,
        breaks: None,
        test_mode: false,
        cancelled: false,
        allowance_min: None,
        intention: None,
    }
}

/// The demo lists with these blocks only.
fn with_blocks(blocks: Vec<Schedule>) -> State {
    State {
        schedules: blocks,
        ..demo_state()
    }
}

/// A block on a break: 27 minutes into a 25-and-5 span.
fn break_vm() -> AppVM {
    let now = now_millis();
    let mut b = block("s-pause", "l-deep", now - 27 * MIN, now + 90 * MIN);
    b.breaks = Some(Breaks {
        work_min: 25,
        break_min: 5,
    });
    b.intention = Some("Read chapter 4 and take notes".into());
    let mut vm = fake_vm(with_blocks(vec![b]), Vec::new());
    vm.open_tab(6);
    vm
}

/// No block now; two blocks done today, so the numbers and Focus again show.
fn idle_vm() -> AppVM {
    let now = now_millis();
    let mut a = block("s-a", "l-focus", now - 5 * HOUR, now - 4 * HOUR);
    a.intention = Some("Inbox to zero".into());
    let mut b = block("s-b", "l-focus", now - 3 * HOUR, now - HOUR);
    b.breaks = Some(Breaks {
        work_min: 25,
        break_min: 5,
    });
    b.intention = Some("Write the chapter 3 draft".into());
    let mut vm = fake_vm(with_blocks(vec![a, b]), blocked_demo());
    vm.open_tab(6);
    vm
}

/// A test block (R31): it ends early on request.
fn test_vm() -> AppVM {
    let now = now_millis();
    let mut t = block("s-test", "l-focus", now - 2 * MIN, now + 6 * MIN);
    t.test_mode = true;
    let mut vm = fake_vm(with_blocks(vec![t]), Vec::new());
    vm.open_tab(6);
    vm
}

/// New block on the allow list, with an intention and open apps that will close.
fn allow_vm() -> AppVM {
    let mut vm = demo_vm(4);
    vm.set_start_list(1);
    vm.running_apps = running_demo();
    vm.set_intention("Finish the tax form".into());
    vm
}

fn empty_vm(tab: i32) -> AppVM {
    let mut vm = fake_vm(State::default(), Vec::new());
    vm.open_tab(tab);
    vm
}

/// The window before the first answer of the service.
fn connecting_vm() -> AppVM {
    let mut vm = AppVM::new(Box::new(FakeBackend::default()), State::default());
    vm.open_tab(4);
    vm
}

fn scenes() -> Vec<Scene> {
    vec![
        Scene {
            name: "status",
            make: || demo_vm(6),
            window: nothing,
        },
        Scene {
            name: "status-break",
            make: break_vm,
            window: nothing,
        },
        Scene {
            name: "status-idle",
            make: idle_vm,
            window: nothing,
        },
        Scene {
            name: "status-test",
            make: test_vm,
            window: nothing,
        },
        Scene {
            name: "new-block",
            make: || {
                let mut vm = demo_vm(4);
                vm.set_intention("Write the chapter 3 draft".into());
                vm
            },
            window: nothing,
        },
        Scene {
            name: "new-block-allow",
            make: allow_vm,
            window: nothing,
        },
        Scene {
            name: "confirm",
            make: || {
                let mut vm = allow_vm();
                vm.start_now();
                vm
            },
            window: nothing,
        },
        Scene {
            name: "focus-again",
            make: || {
                let mut vm = idle_vm();
                vm.running_apps = running_demo();
                vm.focus_again();
                vm
            },
            window: nothing,
        },
        Scene {
            name: "date-picker",
            make: || demo_vm(4),
            window: |ui| ui.invoke_open_date("start-end".into()),
        },
        Scene {
            name: "time-picker",
            make: || demo_vm(4),
            window: |ui| ui.invoke_open_time("start-end".into()),
        },
        Scene {
            name: "lists",
            make: || demo_vm(1),
            window: nothing,
        },
        Scene {
            name: "add-apps",
            make: || {
                let mut vm = demo_vm(1);
                vm.open_picker();
                vm.toggle_pick(1);
                vm.toggle_pick(5);
                vm
            },
            window: nothing,
        },
        Scene {
            name: "schedules",
            make: || {
                let mut vm = demo_vm(5);
                vm.set_repeat_kind(2);
                vm
            },
            window: nothing,
        },
        Scene {
            name: "settings",
            make: || demo_vm(0),
            window: nothing,
        },
        Scene {
            name: "message",
            make: || {
                let mut vm = demo_vm(1);
                vm.message = Some("A block uses this list. The change waits until it ends.".into());
                vm
            },
            window: nothing,
        },
        Scene {
            name: "connecting",
            make: connecting_vm,
            window: nothing,
        },
        Scene {
            name: "service-down",
            make: || {
                let mut vm = connecting_vm();
                vm.service_down = true;
                vm.open_tab(6);
                vm
            },
            window: nothing,
        },
        Scene {
            name: "empty-new-block",
            make: || empty_vm(4),
            window: nothing,
        },
        Scene {
            name: "empty-lists",
            make: || empty_vm(1),
            window: nothing,
        },
        Scene {
            name: "empty-status",
            make: || empty_vm(6),
            window: nothing,
        },
    ]
}

pub fn run(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    let ui = LockdownUI::new()?;
    let cell = Rc::new(RefCell::new((connecting_vm(), IconCache::default())));
    let hub = Hub::Local(cell.clone(), ui.as_weak());
    wire(&ui, &hub);
    hub.run(|_| {});
    ui.window()
        .set_size(slint::LogicalSize::new(SIZES[0].1, SIZES[0].2));
    ui.show()?;

    let card = BlockedCard::new()?;
    let scenes = scenes();
    let failure: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    // Step 3k sets picture k up (size and view-model), step 3k+1 opens what the scene opens
    // on the window (a picker places itself from the window's size, so the resize must land
    // first), step 3k+2 takes the picture; the card comes last.
    let pictures = scenes.len() * SIZES.len();
    let step = Rc::new(RefCell::new(0usize));
    let timer = slint::Timer::default();
    {
        let weak = ui.as_weak();
        let card = card.clone_strong();
        let failure = failure.clone();
        let dir = dir.to_path_buf();
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(150),
            move || {
                let Some(ui) = weak.upgrade() else { return };
                let n = {
                    let mut s = step.borrow_mut();
                    *s += 1;
                    *s - 1
                };
                let pic = n / 3;
                let done = |e: String| {
                    *failure.borrow_mut() = Some(e);
                    let _ = slint::quit_event_loop();
                };
                if pic < pictures {
                    let scene = &scenes[pic / SIZES.len()];
                    let (suffix, w, h) = SIZES[pic % SIZES.len()];
                    if n % 3 == 0 {
                        ui.invoke_close_pickers();
                        ui.window().set_size(slint::LogicalSize::new(w, h));
                        cell.borrow_mut().0 = (scene.make)();
                        forget_shown();
                        hub.run(|_| {});
                    } else if n % 3 == 1 {
                        (scene.window)(&ui);
                    } else {
                        let file = dir.join(format!("{:02}-{}{suffix}.png", pic / 2, scene.name));
                        if let Err(e) = snap(&ui.window().take_snapshot(), &file) {
                            done(e);
                        }
                    }
                    return;
                }
                // The blocked-app card of the background process.
                if n == 3 * pictures {
                    card.set_heading("Chrome blocked".into());
                    card.set_detail("22 min left · Write the chapter 3 draft".into());
                    if let Err(e) = card.show() {
                        done(e.to_string());
                    }
                    return;
                }
                let file = dir.join(format!("{:02}-blocked-card.png", scenes.len()));
                if let Err(e) = snap(&card.window().take_snapshot(), &file) {
                    done(e);
                    return;
                }
                let _ = card.hide();
                let _ = ui.hide();
                let _ = slint::quit_event_loop();
            },
        );
    }
    slint::run_event_loop()?;
    if let Some(e) = failure.borrow_mut().take() {
        return Err(e.into());
    }
    Ok(())
}

fn snap(
    shot: &Result<slint::SharedPixelBuffer<slint::Rgba8Pixel>, slint::PlatformError>,
    file: &Path,
) -> Result<(), String> {
    let shot = shot
        .as_ref()
        .map_err(|e| format!("{}: {e}", file.display()))?;
    write_png(file, shot).map_err(|e| format!("{}: {e}", file.display()))
}

/// One PNG out of a snapshot buffer: 8-bit RGBA, with the `png` crate (T16B 8).
fn write_png(
    path: &Path,
    shot: &slint::SharedPixelBuffer<slint::Rgba8Pixel>,
) -> Result<(), Box<dyn std::error::Error>> {
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut out = png::Encoder::new(file, shot.width(), shot.height());
    out.set_color(png::ColorType::Rgba);
    out.set_depth(png::BitDepth::Eight);
    let mut writer = out.write_header()?;
    writer.write_image_data(shot.as_bytes())?;
    Ok(())
}
