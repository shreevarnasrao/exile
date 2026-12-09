//! `--background` (R14, R37): no window. The 2 s poll and its notices run until the process
//! is stopped; a pipe that stays down retries with the same cadence and never busy loops.
//!
//! On Windows the process also keeps (spec addendum of 21 Nov 2026):
//! - a tray icon whose tooltip says the time left, with the menu Open Exile and Focus
//!   again (each starts the window; Focus again still asks for the confirm, R19);
//! - the blocked-app card: a small window over the others for about 4 seconds, when the
//!   service blocks an app during a block. The OS notice stays for the other notices.
//!
//! The poll runs on its own thread; the tray and the card live on the event loop's thread.

use exile_core::model::State;

use crate::make_backend;
use crate::notices;
use crate::vm::AppVM;

#[cfg(not(windows))]
pub fn run(fake: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut vm = AppVM::new(make_backend(fake), State::default());
    vm.os_notices = notices::claim_os_notices();
    loop {
        vm.poll();
        // The card is a Windows window; elsewhere the OS notice says it.
        vm.cards.clear();
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

#[cfg(windows)]
pub fn run(fake: bool) -> Result<(), Box<dyn std::error::Error>> {
    win::run(fake)
}

#[cfg(windows)]
mod win {
    use std::{cell::RefCell, time::Duration};

    use slint::ComponentHandle;
    use tray_icon::{
        menu::{Menu, MenuEvent, MenuItem},
        MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    use super::*;
    use crate::focus::CardNote;
    use crate::BlockedCard;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GetForegroundWindow, GetWindowLongPtrW, SetForegroundWindow,
        SetWindowLongPtrW, ShowWindow, GWL_EXSTYLE, SW_HIDE, SW_SHOWNOACTIVATE, WS_EX_APPWINDOW,
        WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    };

    /// How long one card stays.
    const CARD_SHOWN: Duration = Duration::from_secs(4);
    /// The gap between the card and the screen's edge, in pixels at 100 %.
    const CARD_MARGIN: f32 = 16.0;

    thread_local! {
        static TRAY: RefCell<Option<TrayIcon>> = const { RefCell::new(None) };
        static CARD: RefCell<Option<BlockedCard>> = const { RefCell::new(None) };
        static CARD_TIMER: slint::Timer = slint::Timer::default();
    }

    /// One answer of the poll thread: the tray's words and the new cards with their icons.
    struct Update {
        tooltip: String,
        cards: Vec<(CardNote, Option<crate::icons::Icon>)>,
    }

    pub fn run(fake: bool) -> Result<(), Box<dyn std::error::Error>> {
        let menu = Menu::new();
        let open = MenuItem::new("Open Exile", true, None);
        let again = MenuItem::new("Focus again", true, None);
        menu.append(&open)?;
        menu.append(&again)?;
        // `1 ICON` of exile.rc: the padlock of exile.exe.
        let tray = TrayIconBuilder::new()
            .with_tooltip("Exile")
            .with_menu(Box::new(menu))
            .with_icon(tray_icon::Icon::from_resource(1, None)?)
            .build()?;
        TRAY.with(|t| *t.borrow_mut() = Some(tray));

        // The tray's clicks: a left click or Open starts the window, Focus again starts it
        // on the confirm of the last block.
        let (open_id, again_id) = (open.id().clone(), again.id().clone());
        let events = slint::Timer::default();
        events.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(200),
            move || {
                while let Ok(e) = MenuEvent::receiver().try_recv() {
                    if e.id == open_id {
                        start_window(&[]);
                    } else if e.id == again_id {
                        start_window(&["--focus-again"]);
                    }
                }
                while let Ok(e) = TrayIconEvent::receiver().try_recv() {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = e
                    {
                        start_window(&[]);
                    }
                }
            },
        );

        std::thread::Builder::new()
            .name("exile-poll".into())
            .spawn(move || poll_loop(fake))?;
        if !fake {
            std::thread::Builder::new()
                .name("exile-windows".into())
                .spawn(report_loop)?;
        }
        slint::run_event_loop_until_quit()?;
        Ok(())
    }

    /// The service runs in session 0 and sees none of this desktop's windows. Every second,
    /// tell it which pids own one, for the allow-list background rule. When this stops, the
    /// service stops trusting the last report after 5 s and treats every process as an app.
    /// Nor can the service minimize the user's windows: the answer names the pids to
    /// minimize (Block action Minimize, R12 addendum), and the next report says which of them
    /// had no window, so the service closes those.
    fn report_loop() {
        use exile_core::ipc::{Request, Response};
        loop {
            // A link that worked and then broke (the service closed it after a sleep) is
            // opened again at once: the service trusts the last report for only 5 s.
            let mut worked = false;
            if let Ok(token) = crate::backend::read_token() {
                if let Ok(mut client) = exile_client::Client::connect(&token) {
                    let mut minimize_failed: Vec<u32> = Vec::new();
                    loop {
                        let req = Request::ReportWindows {
                            pids: crate::installed::desktop_window_pids(),
                            minimize_failed: std::mem::take(&mut minimize_failed),
                        };
                        match client.call(&req) {
                            Ok(Response::Minimize { pids }) => {
                                worked = true;
                                minimize_failed = crate::minimize::minimize_pids(&pids);
                            }
                            Ok(_) => worked = true,
                            Err(_) => break,
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
            let pause = if worked { 200 } else { 2_000 };
            std::thread::sleep(Duration::from_millis(pause));
        }
    }

    fn poll_loop(fake: bool) {
        let mut vm = AppVM::new(make_backend(fake), State::default());
        vm.os_notices = notices::claim_os_notices();
        let mut last_tip = String::new();
        loop {
            vm.poll();
            let tooltip = vm.tray_tooltip();
            let cards: Vec<_> = vm
                .cards
                .drain(..)
                .map(|mut c| {
                    let icon = crate::icons::of_file(&c.path);
                    // The name the app gives itself (Paint, not Mspaint), when it has one.
                    if let Some(name) = crate::icons::program_name(&c.path) {
                        c.title = format!("{name} blocked");
                    }
                    (c, icon)
                })
                .collect();
            if tooltip != last_tip || !cards.is_empty() {
                last_tip = tooltip.clone();
                let up = Update { tooltip, cards };
                if slint::invoke_from_event_loop(move || show(up)).is_err() {
                    return;
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    fn show(up: Update) {
        TRAY.with(|t| {
            if let Some(t) = t.borrow().as_ref() {
                let _ = t.set_tooltip(Some(&up.tooltip));
            }
        });
        // The newest card wins: a second block in the same poll replaces the first.
        if let Some((note, icon)) = up.cards.into_iter().last() {
            show_card(&note, icon);
        }
    }

    fn show_card(note: &CardNote, icon: Option<crate::icons::Icon>) {
        let made = CARD.with(|c| {
            if c.borrow().is_none() {
                let card = BlockedCard::new().ok()?;
                let weak = card.as_weak();
                card.on_back(move || {
                    if let Some(c) = weak.upgrade() {
                        let _ = c.hide();
                    }
                });
                *c.borrow_mut() = Some(card);
            }
            let c = c.borrow();
            let card = c.as_ref()?;
            card.set_heading(note.title.as_str().into());
            card.set_detail(note.detail.as_str().into());
            card.set_app_icon(
                icon.map(|i| {
                    slint::Image::from_rgba8(slint::SharedPixelBuffer::clone_from_slice(
                        &i.rgba, i.w, i.h,
                    ))
                })
                .unwrap_or_default(),
            );
            place(card);
            // SAFETY: plain reads of the window that has the keyboard now.
            let before = unsafe { GetForegroundWindow() };
            card.show().ok()?;
            place(card);
            quiet(before);
            Some(())
        });
        if made.is_none() {
            return;
        }
        // Windows may make the card's window a moment after show(): style it again then, so
        // it never keeps a taskbar button.
        for ms in [60u64, 250, 800] {
            slint::Timer::single_shot(Duration::from_millis(ms), || quiet(std::ptr::null_mut()));
        }
        CARD_TIMER.with(|t| {
            t.start(slint::TimerMode::SingleShot, CARD_SHOWN, || {
                CARD.with(|c| {
                    if let Some(card) = c.borrow().as_ref() {
                        let _ = card.hide();
                    }
                });
            });
        });
    }

    /// Keep the card off the taskbar and out of the way: a tool window that never takes the
    /// keyboard, and the window the user worked in gets it back.
    fn quiet(before: HWND) {
        let title: Vec<u16> = "Exile card".encode_utf16().chain(Some(0)).collect();
        // SAFETY: the title is NUL-terminated; every call below takes the handle found here
        // or the one read before the card showed, and a stale handle only fails the call.
        unsafe {
            let h = FindWindowW(std::ptr::null(), title.as_ptr());
            if h.is_null() {
                return;
            }
            let old = GetWindowLongPtrW(h, GWL_EXSTYLE);
            let ex = (old | WS_EX_TOOLWINDOW as isize | WS_EX_NOACTIVATE as isize)
                & !(WS_EX_APPWINDOW as isize);
            if ex != old {
                SetWindowLongPtrW(h, GWL_EXSTYLE, ex);
                // The taskbar reads the style when a window shows: show it again, no focus.
                ShowWindow(h, SW_HIDE);
                ShowWindow(h, SW_SHOWNOACTIVATE);
            }
            if !before.is_null() && before != h {
                SetForegroundWindow(before);
            }
        }
    }

    /// The card's place: the bottom right corner of the work area, above the taskbar.
    fn place(card: &BlockedCard) {
        use windows_sys::Win32::Foundation::RECT;
        use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETWORKAREA};
        let mut area = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        // SAFETY: SPI_GETWORKAREA writes one RECT into the pointer it is given.
        let ok = unsafe {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut area as *mut RECT).cast(), 0)
        };
        if ok == 0 {
            return;
        }
        let w = card.window();
        let size = w.size();
        let margin = (CARD_MARGIN * w.scale_factor()) as i32;
        let x = area.right - size.width as i32 - margin;
        let y = area.bottom - size.height as i32 - margin;
        w.set_position(slint::PhysicalPosition::new(
            x.max(area.left),
            y.max(area.top),
        ));
    }

    /// Start the window: the same exile.exe, with `args`.
    fn start_window(args: &[&str]) {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe).args(args).spawn();
        }
    }
}
