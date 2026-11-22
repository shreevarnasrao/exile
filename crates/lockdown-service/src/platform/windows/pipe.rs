//! The UI <-> service named pipe (R34) and the per-boot token file (R35).
//!
//! `serve` listens on a byte-mode, duplex named pipe with the DACL from SDDL
//! `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)`: SYSTEM and admins may do everything,
//! every authenticated user may read the pipe and send data on it (FILE_GENERIC_READ plus
//! FILE_WRITE_DATA, FILE_WRITE_EA and FILE_WRITE_ATTRIBUTES, 0x12019b: no
//! FILE_CREATE_PIPE_INSTANCE, 0x4), and the DACL is protected (P), so a caller cannot
//! change it. Without 0x4 a user cannot open more listening instances of the pipe (RT5W-02),
//! so no other process can squat the pipe past the first, first-instance-flag-protected one.
//!
//! Every connection must hand over `Request::Hello` with the protocol version and the
//! per-boot token before anything else, within 5 s (R34). The token compare is
//! constant-time. A caller without a good hello gets `Response::Error("bad hello")` and
//! the pipe closes. After the hello, a connection that sends no complete line for 30 s
//! is closed, so an idle client frees its slot (RT1-07, lead decision 5). A line longer
//! than 1 MiB closes the connection. JSON that is not a known `Request` gets
//! `Response::Error("bad request")`.
//!
//! The pipe instances are overlapped, so a read can wait for bytes and for the idle
//! window at the same time; each client waits on its own event.
//!
//! The engine does not exist in this task's scope, so `serve` takes the handler closure
//! from its caller.

#![allow(dead_code)] // wired by the engine task once it merges

use std::fs::OpenOptions;
use std::io;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use lockdown_core::ipc::{self, Request, Response};
use lockdown_core::model::SESSION_UNKNOWN;

use crate::engine::Caller;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
    FALSE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

/// One request answered by the engine, with who sent it (read from the OS at connect time,
/// R45 addendum, 22 Nov 2026).
pub type Handler = Arc<dyn Fn(Request, &Caller) -> Response + Send + Sync>;

/// At most this many client connections are served at once; extra clients are closed.
const MAX_CLIENTS: usize = 16;

/// A single line may not be longer than 1 MiB; a longer line closes the connection.
const MAX_LINE: usize = 1024 * 1024;

/// Bytes pulled from the pipe per ReadFile call.
const READ_CHUNK: usize = 8192;

/// Size of each pipe direction buffer.
const PIPE_BUFFER: u32 = 65536;

/// The pipe DACL (R34, RT5W-02): authenticated users hold data-only rights (0x12019b:
/// FILE_GENERIC_READ plus FILE_WRITE_DATA/EA/ATTRIBUTES, no FILE_CREATE_PIPE_INSTANCE 0x4),
/// so only SYSTEM and admins can add listening pipe instances.
const SDDL_UI_PIPE: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)";

/// The Hello must land within this window; else the connection closes (R34, lead decision 5).
pub(crate) const HELLO_WINDOW: Duration = Duration::from_secs(5);

/// A client that sends no complete line for this long is closed; it frees its slot (R34,
/// lead decision 5: RT1-07).
pub(crate) const IDLE_WINDOW: Duration = Duration::from_secs(30);

/// How often the pending waits check `stop` (R34).
const WAIT_SLICE: u32 = 100;

/// Run the pipe server for the UI (R34) until `stop` is set.
///
/// Creates one listening pipe instance after the other, hands every accepted client to its
/// own thread, and refuses clients beyond [`MAX_CLIENTS`] by closing their connection. The
/// first instance on `pipe_name` is claimed with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a
/// second server on the same name fails instead of sharing it.
pub fn serve(
    pipe_name: &str,
    token: String,
    handler: Handler,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    serve_counted(
        pipe_name,
        token,
        handler,
        stop,
        Arc::new(AtomicUsize::new(0)),
    )
}

/// [`serve`], with `watchers` counting the live stop-watcher threads, so a test can check
/// that every listening instance releases its watcher on every path.
fn serve_counted(
    pipe_name: &str,
    token: String,
    handler: Handler,
    stop: Arc<AtomicBool>,
    watchers: Arc<AtomicUsize>,
) -> io::Result<()> {
    let sd = make_security_descriptor()?;
    let _sd = LocalFreeOnDrop(sd);
    let name: Vec<u16> = pipe_name.encode_utf16().chain([0]).collect();
    let sec = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let clients = Arc::new(AtomicUsize::new(0));
    let mut first = true;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let handle = make_instance(&name, &sec, first)?;
        first = false;
        // When `stop` fires while we block in ConnectNamedPipe, the watcher opens one dummy
        // client connection, which ends the block. The guard releases the watcher when this
        // instance is served and on every early exit (`continue`, `return`), so no watcher
        // outlives its instance.
        let watcher = spawn_stop_watcher(&stop, pipe_name, &watchers);
        let connect_ev = match create_event() {
            Ok(ev) => ev,
            Err(e) => {
                close_instance(handle);
                return Err(e);
            }
        };
        // Connect with an overlapped wait (RT1-07): the wait returns when a client
        // arrives; between 100 ms slices it also notices `stop`.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = connect_ev;
        let connected = unsafe { ConnectNamedPipe(handle, &mut ov) } != 0;
        if !connected {
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                // The client arrived between create and connect: it is connected.
            } else if err == ERROR_IO_PENDING {
                loop {
                    if stop.load(Ordering::Relaxed) {
                        unsafe { CancelIoEx(handle, std::ptr::null()) };
                        unsafe { CloseHandle(connect_ev) };
                        close_instance(handle);
                        return Ok(());
                    }
                    match unsafe { WaitForSingleObject(connect_ev, WAIT_SLICE) } {
                        WAIT_OBJECT_0 => break,
                        WAIT_TIMEOUT => {}
                        _ => {
                            let err = unsafe { GetLastError() };
                            unsafe { CancelIoEx(handle, std::ptr::null()) };
                            unsafe { CloseHandle(connect_ev) };
                            close_instance(handle);
                            return Err(io::Error::from_raw_os_error(err as i32));
                        }
                    }
                }
            } else {
                unsafe { CloseHandle(connect_ev) };
                close_instance(handle);
                if err == ERROR_NO_DATA {
                    // The client went away before we could serve it.
                    continue;
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        unsafe { CloseHandle(connect_ev) };
        drop(watcher);
        if stop.load(Ordering::Relaxed) {
            close_instance(handle);
            return Ok(());
        }
        if clients.load(Ordering::Relaxed) >= MAX_CLIENTS {
            close_instance(handle);
            continue;
        }
        // The client's own events: reads append to the buffer until a line is complete,
        // writes push responses; each waits with its window (R34, lead decision 5).
        let read_ev = match create_event() {
            Ok(ev) => ev,
            Err(e) => {
                close_instance(handle);
                return Err(e);
            }
        };
        let write_ev = match create_event() {
            Ok(ev) => ev,
            Err(e) => {
                unsafe { CloseHandle(read_ev) };
                close_instance(handle);
                return Err(e);
            }
        };
        // Who connected, read once from the OS now (R45 addendum, 22 Nov 2026): the engine
        // takes window reports only from the desktop app in the install folder.
        let caller = caller_of(handle);
        clients.fetch_add(1, Ordering::Relaxed);
        let clients = Arc::clone(&clients);
        let token = token.clone();
        let handler = Arc::clone(&handler);
        let session = ClientIo {
            handle,
            read_ev,
            write_ev,
        };
        thread::spawn(move || {
            client_session(session, &token, &handler, &caller);
            clients.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

/// The pid of the process at the other end of the pipe.
pub fn client_pid(handle: HANDLE) -> Option<u32> {
    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut pid) };
    (ok != 0).then_some(pid)
}

/// The client process's image path (long form) and session, from its pid (R45 addendum,
/// 22 Nov 2026). Unknown parts stay `None`, and such a caller may not report windows.
fn caller_of(handle: HANDLE) -> Caller {
    let Some(pid) = client_pid(handle) else {
        return Caller::default();
    };
    let session = super::procs::process_session(pid);
    Caller {
        path: super::procs::process_path(pid),
        session: (session != SESSION_UNKNOWN).then_some(session),
    }
}

/// 32 random bytes as lower-case hex: the per-boot token (R34).
pub fn new_token() -> String {
    use rand::RngCore;

    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Save the token for the UI to read; the file ACLs are set by T20B (R35).
pub fn write_token(path: &Path, token: &str) -> io::Result<()> {
    std::fs::write(path, token)
}

/// Convert the SDDL string once per `serve` call.
fn make_security_descriptor() -> io::Result<PSECURITY_DESCRIPTOR> {
    let sddl: Vec<u16> = SDDL_UI_PIPE.encode_utf16().chain([0]).collect();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sd)
}

/// Free the security descriptor when `serve` is done, on every path.
struct LocalFreeOnDrop(PSECURITY_DESCRIPTOR);

impl Drop for LocalFreeOnDrop {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// One client's pipe handle and its two events, moved to the client thread. A raw handle
/// is not `Send`, but Windows pipe handles have no thread affinity, and each handle and
/// event here has one owner from here on, so the move is sound (R34).
#[derive(Clone, Copy)]
pub(crate) struct ClientIo {
    /// The connected pipe instance.
    handle: HANDLE,
    /// Signals when an overlapped read has bytes (or the peer went away).
    read_ev: HANDLE,
    /// Signals when an overlapped write is done.
    write_ev: HANDLE,
}

unsafe impl Send for ClientIo {}

/// A fresh auto-reset event for one kind of overlapped wait (R34).
fn create_event() -> io::Result<HANDLE> {
    let ev = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    if ev.is_null() || ev == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(ev)
}

fn make_instance(name: &[u16], sec: &SECURITY_ATTRIBUTES, first: bool) -> io::Result<HANDLE> {
    // FILE_FLAG_FIRST_PIPE_INSTANCE only on the first call: later calls make more instances
    // of the pipe that now exists, and the flag would fail them with ERROR_ACCESS_DENIED.
    // FILE_FLAG_OVERLAPPED makes ConnectNamedPipe and ReadFile interruptible by an event,
    // so a read can wait for bytes and for the idle window at once (lead decision 5).
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            sec,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

fn close_instance(handle: HANDLE) {
    unsafe {
        DisconnectNamedPipe(handle);
        CloseHandle(handle);
    }
}

/// Sets the watcher's `served` flag when dropped, so the watcher of one listening instance
/// exits on every path that leaves the instance.
struct WatcherRelease(Arc<AtomicBool>);

impl Drop for WatcherRelease {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Start the stop watcher for one listening instance; `watchers` counts it while it lives.
fn spawn_stop_watcher(
    stop: &Arc<AtomicBool>,
    pipe_name: &str,
    watchers: &Arc<AtomicUsize>,
) -> WatcherRelease {
    let served = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(stop);
    let flag = Arc::clone(&served);
    let name = pipe_name.to_string();
    let watchers = Arc::clone(watchers);
    watchers.fetch_add(1, Ordering::Relaxed);
    thread::spawn(move || {
        stop_watcher(stop, flag, name);
        watchers.fetch_sub(1, Ordering::Relaxed);
    });
    WatcherRelease(served)
}

/// Wait for `stop`; then open one dummy client connection so the blocked
/// `ConnectNamedPipe` in the server returns. Exits at once when the instance is served.
fn stop_watcher(stop: Arc<AtomicBool>, served: Arc<AtomicBool>, name: String) {
    loop {
        if served.load(Ordering::Relaxed) {
            return;
        }
        if stop.load(Ordering::Relaxed) {
            let _ = OpenOptions::new().read(true).write(true).open(&name);
            return;
        }
        thread::sleep(Duration::from_millis(15));
    }
}

/// Talk to one client until it goes away or misbehaves, then close the pipe.
fn client_session(session: ClientIo, token: &str, handler: &Handler, caller: &Caller) {
    client_talk(&session, token, handler, caller, HELLO_WINDOW, IDLE_WINDOW);
    // No FlushFileBuffers here (RT9L-01): the flush waits until a client has read every
    // buffered byte, and a client that never reads would hold this thread for ever. The
    // writes already carry the idle window in client_talk; what is still buffered when the
    // talk ends is dropped by the disconnect, like on the Linux socket.
    unsafe { CloseHandle(session.read_ev) };
    unsafe { CloseHandle(session.write_ev) };
    close_instance(session.handle);
}

/// Serve the connected handle until the peer goes away or sends a bad hello. The Hello
/// must land within `hello_window`; after each complete line the client has
/// `idle_window` for the next one (R34, lead decision 5: RT1-07). The windows are
/// parameters so tests can shrink them.
pub(crate) fn client_talk(
    io: &ClientIo,
    token: &str,
    handler: &Handler,
    caller: &Caller,
    hello_window: Duration,
    idle_window: Duration,
) {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];

    let first = match next_line(io, &mut pending, &mut chunk, hello_window) {
        NextLine::Line(line) => line,
        NextLine::Gone => return,
    };
    if !is_good_hello(&first, token.as_bytes()) {
        let _ = write_line(io, encode_error("bad hello"));
        return;
    }
    if write_line(io, ipc::encode(&Response::Ok)).is_err() {
        return;
    }
    loop {
        let line = match next_line(io, &mut pending, &mut chunk, idle_window) {
            NextLine::Line(line) => line,
            NextLine::Gone => return,
        };
        let response = match decode_request(&line) {
            Ok(request) => handler(request, caller),
            Err(()) => Response::Error {
                message: "bad request".to_string(),
            },
        };
        if write_line(io, ipc::encode(&response)).is_err() {
            return;
        }
    }
}

enum NextLine {
    Line(Vec<u8>),
    Gone,
}

/// Read from the pipe until one line (without the newline) is complete, the connection
/// ends, or `window` passes with no complete line (R34, lead decision 5).
fn next_line(io: &ClientIo, pending: &mut Vec<u8>, chunk: &mut [u8], window: Duration) -> NextLine {
    // Only a complete line (newline seen) resets the window; a partial line does not.
    let until = Instant::now() + window;
    loop {
        if let Some(end) = pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = pending.drain(..end).collect();
            pending.remove(0);
            if line.len() > MAX_LINE {
                return NextLine::Gone;
            }
            return NextLine::Line(line);
        }
        if pending.len() > MAX_LINE {
            return NextLine::Gone;
        }
        match read_chunk(io, chunk, until) {
            Ok(0) => return NextLine::Gone,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
            Err(_) => return NextLine::Gone,
        }
    }
}

/// One overlapped read that waits for bytes or the deadline, whichever comes first (R34).
fn read_chunk(io: &ClientIo, chunk: &mut [u8], until: Instant) -> io::Result<usize> {
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = io.read_ev;
    let ok = unsafe {
        ReadFile(
            io.handle,
            chunk.as_mut_ptr(),
            chunk.len() as u32,
            std::ptr::null_mut(),
            &mut ov,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        // Only a pending operation signals the event; one that completes at once has
        // its result ready for GetOverlappedResult below.
        loop {
            let wait = unsafe { WaitForSingleObject(io.read_ev, wait_ms(until)) };
            if wait == WAIT_OBJECT_0 {
                break;
            }
            if wait == WAIT_TIMEOUT {
                // The client sent nothing in the window: drop it and free the slot (RT1-07).
                unsafe { CancelIoEx(io.handle, std::ptr::null()) };
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the client went idle",
                ));
            }
            if unsafe { GetLastError() } == ERROR_IO_PENDING {
                continue;
            }
            return Err(io::Error::last_os_error());
        }
    }
    let mut read: u32 = 0;
    if unsafe { GetOverlappedResult(io.handle, &ov, &mut read, FALSE) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(read as usize)
}

/// Milliseconds to wait until `until`, at least 1 so a wait never spins (R34).
fn wait_ms(until: Instant) -> u32 {
    let now = Instant::now();
    if now >= until {
        return 1;
    }
    let ms = (until - now).as_millis();
    if ms < 1 {
        1
    } else {
        ms.min(u32::MAX as u128) as u32
    }
}

fn write_line(io: &ClientIo, line: String) -> io::Result<()> {
    write_all(io, line.as_bytes())
}

/// Overlapped write in a loop; the wait gives a stalled reader the idle window, then the
/// connection is dropped (R34, lead decision 5).
fn write_all(io: &ClientIo, mut data: &[u8]) -> io::Result<()> {
    let until = Instant::now() + IDLE_WINDOW;
    while !data.is_empty() {
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = io.write_ev;
        let ok = unsafe {
            WriteFile(
                io.handle,
                data.as_ptr(),
                data.len() as u32,
                std::ptr::null_mut(),
                &mut ov,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            // Only a pending operation signals the event; one that completes at once
            // has its result ready for GetOverlappedResult below.
            loop {
                let wait = unsafe { WaitForSingleObject(io.write_ev, wait_ms(until)) };
                if wait == WAIT_OBJECT_0 {
                    break;
                }
                if wait == WAIT_TIMEOUT {
                    unsafe { CancelIoEx(io.handle, std::ptr::null()) };
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the client stopped reading responses",
                    ));
                }
                if unsafe { GetLastError() } == ERROR_IO_PENDING {
                    continue;
                }
                return Err(io::Error::last_os_error());
            }
        }
        let mut written: u32 = 0;
        let ok = unsafe { GetOverlappedResult(io.handle, &ov, &mut written, FALSE) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "pipe write made no progress",
            ));
        }
        data = &data[written as usize..];
    }
    Ok(())
}

fn decode_request(line: &[u8]) -> Result<Request, ()> {
    match std::str::from_utf8(line) {
        Ok(text) => ipc::decode::<Request>(text).map_err(|_| ()),
        Err(_) => Err(()),
    }
}

fn encode_error(message: &str) -> String {
    ipc::encode(&Response::Error {
        message: message.to_string(),
    })
}

/// The first line must say `Request::Hello` with the protocol version and the right token.
fn is_good_hello(line: &[u8], token: &[u8]) -> bool {
    let text = match std::str::from_utf8(line) {
        Ok(text) => text,
        Err(_) => return false,
    };
    let request = match ipc::decode::<Request>(text) {
        Ok(request) => request,
        Err(_) => return false,
    };
    match request {
        Request::Hello {
            protocol,
            token: given,
        } => protocol == ipc::PROTOCOL && token_equal(given.as_bytes(), token),
        _ => false,
    }
}

/// Constant-time compare for the token: fold XOR over the bytes; the lengths must be equal.
fn token_equal(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= (*x ^ *y) as usize;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::mpsc;
    use std::time::Instant;

    use super::*;

    const TOKEN: &str = "boot-token-0123456789abcdef";

    fn handled() -> Handler {
        Arc::new(|request, _caller| match request {
            Request::GetStatus => Response::Error {
                message: "handled".to_string(),
            },
            _ => Response::Ok,
        })
    }

    fn unique_pipe() -> String {
        format!(r"\\.\pipe\lockdown-test-{}", &new_token()[..16])
    }

    fn start_serve(name: &str) -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let name = name.to_string();
        let token = TOKEN.to_string();
        thread::spawn(move || serve(&name, token, handled(), stop2).expect("serve runs"));
        stop
    }

    /// Open the pipe as a client, waiting until the server has a listening instance.
    fn connect(name: &str) -> File {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new().read(true).write(true).open(name) {
                Ok(file) => return file,
                Err(e) => {
                    assert!(Instant::now() < deadline, "pipe {name} never opened: {e}");
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    fn reader_of(file: &File) -> BufReader<File> {
        BufReader::new(file.try_clone().expect("can clone the pipe handle"))
    }

    fn read_response(reader: &mut BufReader<File>) -> Response {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read a response line");
        assert!(n > 0, "the server closed the connection before answering");
        ipc::decode::<Response>(line.trim_end()).expect("the response decodes")
    }

    /// `Ok(0)` (EOF) or an io error (broken pipe) both count as "the connection closed".
    fn assert_closed(reader: &mut BufReader<File>) {
        let mut extra = String::new();
        assert!(
            matches!(reader.read_line(&mut extra), Ok(0) | Err(_)),
            "the server kept the connection open, line: {extra:?}"
        );
    }

    /// Run `body` on its own thread; fail when it does not end within 60 s, so a test can
    /// never block the laptop's test run.
    fn with_deadline<F>(body: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            body();
            let _ = tx.send(());
        });
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(()) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the test body panicked"),
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("the test timed out after 60 s"),
        }
    }

    #[test]
    fn r34_ui_pipe_hello_ok_then_handler_answers() {
        with_deadline(|| {
            let name = unique_pipe();
            start_serve(&name);
            let mut file = connect(&name);
            let mut reader = reader_of(&file);
            file.write_all(hello(TOKEN).as_bytes()).expect("hello sent");
            assert_eq!(read_response(&mut reader), Response::Ok);
            file.write_all(b"not json\n").expect("bad line sent");
            assert_eq!(
                read_response(&mut reader),
                Response::Error {
                    message: "bad request".to_string()
                }
            );
            file.write_all(ipc::encode(&Request::GetStatus).as_bytes())
                .expect("request sent");
            assert_eq!(
                read_response(&mut reader),
                Response::Error {
                    message: "handled".to_string()
                }
            );
        });
    }

    #[test]
    fn r34_ui_pipe_wrong_token_gets_bad_hello_and_close() {
        with_deadline(|| {
            let name = unique_pipe();
            start_serve(&name);
            let mut file = connect(&name);
            let mut reader = reader_of(&file);
            file.write_all(hello("wrong-token").as_bytes())
                .expect("hello sent");
            assert_eq!(
                read_response(&mut reader),
                Response::Error {
                    message: "bad hello".to_string()
                }
            );
            assert_closed(&mut reader);
        });
    }

    #[test]
    fn r34_ui_pipe_first_line_must_be_hello() {
        with_deadline(|| {
            let name = unique_pipe();
            start_serve(&name);
            let mut file = connect(&name);
            let mut reader = reader_of(&file);
            file.write_all(ipc::encode(&Request::GetStatus).as_bytes())
                .expect("first line sent");
            assert_eq!(
                read_response(&mut reader),
                Response::Error {
                    message: "bad hello".to_string()
                }
            );
            assert_closed(&mut reader);
        });
    }

    #[test]
    fn r34_ui_pipe_two_mib_line_closes() {
        with_deadline(|| {
            let name = unique_pipe();
            start_serve(&name);
            let mut file = connect(&name);
            let mut reader = reader_of(&file);
            file.write_all(hello(TOKEN).as_bytes()).expect("hello sent");
            assert_eq!(read_response(&mut reader), Response::Ok);
            let big = vec![b'x'; 2 * 1024 * 1024];
            // The server may drop the pipe while we are still writing; both endings are fine.
            let _ = file.write_all(&big);
            assert_closed(&mut reader);
        });
    }

    #[test]
    fn r34_ui_pipe_two_clients_at_once() {
        with_deadline(|| {
            let name = unique_pipe();
            start_serve(&name);
            let mut a = connect(&name);
            let mut b = connect(&name);
            let mut ra = reader_of(&a);
            let mut rb = reader_of(&b);
            a.write_all(hello(TOKEN).as_bytes()).expect("a hello");
            b.write_all(hello(TOKEN).as_bytes()).expect("b hello");
            assert_eq!(read_response(&mut ra), Response::Ok);
            assert_eq!(read_response(&mut rb), Response::Ok);
            a.write_all(ipc::encode(&Request::GetStatus).as_bytes())
                .expect("a request");
            b.write_all(ipc::encode(&Request::GetStatus).as_bytes())
                .expect("b request");
            let answer = Response::Error {
                message: "handled".to_string(),
            };
            assert_eq!(read_response(&mut ra), answer);
            assert_eq!(read_response(&mut rb), answer);
        });
    }

    #[test]
    fn r34_ui_pipe_stop_ends_serve() {
        with_deadline(|| {
            let name = unique_pipe();
            let stop = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::channel();
            {
                let stop = Arc::clone(&stop);
                let name = name.clone();
                thread::spawn(move || {
                    let r = serve(&name, TOKEN.to_string(), handled(), stop);
                    let _ = tx.send(r);
                });
            }
            stop.store(true, Ordering::Relaxed);
            let ended = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("serve ended within 2 s after stop");
            ended.expect("serve returned Ok on stop");
        });
    }

    /// Wait up to 3 s for `count` to drop to `at_most`; answer the last value seen.
    fn settle(count: &AtomicUsize, at_most: usize) -> usize {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let now = count.load(Ordering::Relaxed);
            if now <= at_most || Instant::now() >= deadline {
                return now;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn r34_stop_watcher_released_on_drop() {
        // Service finding 3 (22 Nov 2026): dropping the release guard ends the watcher,
        // so an early exit from a listening instance frees its thread.
        let stop = Arc::new(AtomicBool::new(false));
        let watchers = Arc::new(AtomicUsize::new(0));
        let guards: Vec<WatcherRelease> = (0..8)
            .map(|_| spawn_stop_watcher(&stop, &unique_pipe(), &watchers))
            .collect();
        assert_eq!(watchers.load(Ordering::Relaxed), 8);
        drop(guards);
        assert_eq!(
            settle(&watchers, 0),
            0,
            "every watcher ended after its release"
        );
    }

    #[test]
    fn r34_clients_that_hang_up_leave_no_watchers() {
        // Service finding 3 (22 Nov 2026): clients that open the pipe and close it at once
        // (some of them before the connect completes, the ERROR_NO_DATA path) leave only
        // the watcher of the one instance that is listening now.
        with_deadline(|| {
            let name = unique_pipe();
            let stop = Arc::new(AtomicBool::new(false));
            let watchers = Arc::new(AtomicUsize::new(0));
            {
                let (name, stop, watchers) =
                    (name.clone(), Arc::clone(&stop), Arc::clone(&watchers));
                thread::spawn(move || {
                    serve_counted(&name, TOKEN.to_string(), handled(), stop, watchers)
                        .expect("serve runs")
                });
            }
            for _ in 0..300 {
                drop(connect(&name));
            }
            assert!(
                settle(&watchers, 1) <= 1,
                "stop watchers leaked: {}",
                watchers.load(Ordering::Relaxed)
            );
            stop.store(true, Ordering::Relaxed);
            assert_eq!(settle(&watchers, 0), 0, "the last watcher ends on stop");
        });
    }

    fn hello(token: &str) -> String {
        ipc::encode(&Request::Hello {
            protocol: ipc::PROTOCOL,
            token: token.to_string(),
        })
    }

    #[test]
    fn r35_token_new_is_32_bytes_of_lower_case_hex() {
        let a = new_token();
        let b = new_token();
        assert_eq!(a.len(), 64, "32 bytes as hex");
        assert!(
            a.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "lower-case hex: {a}"
        );
        assert_ne!(a, b, "two tokens differ");
    }

    #[test]
    fn r35_token_file_writes_and_truncates() {
        let dir = std::env::temp_dir().join(format!("lockdown-test-{}", &new_token()[..12]));
        std::fs::create_dir_all(&dir).expect("temp dir made");
        let path = dir.join("token");
        write_token(&path, TOKEN).expect("token written");
        assert_eq!(
            std::fs::read_to_string(&path).expect("token read back"),
            TOKEN
        );
        write_token(&path, "shorter").expect("token rewritten");
        assert_eq!(
            std::fs::read_to_string(&path).expect("token read back"),
            "shorter",
            "the old bytes are gone"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r34_idle_client_closed_after_30s() {
        with_deadline(|| {
            // Lead decision 5 (RT1-07): a connected client that sends no complete line in
            // the idle window is closed. The windows are parameters of client_talk, so the
            // test shrinks the 30 s production value to 300 ms (R34).
            let idle = Duration::from_millis(300);
            let hello_window = Duration::from_secs(2);
            let name = unique_pipe();
            let name_bytes: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let sd = make_security_descriptor().expect("the SDDL string converts");
            let _keep = LocalFreeOnDrop(sd);
            let sec = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let handle = make_instance(&name_bytes, &sec, true).expect("the pipe instance makes");
            let read_ev = create_event().expect("the read event makes");
            let write_ev = create_event().expect("the write event makes");

            // The client half: open the pipe while the server connect is pending.
            let name2 = name.clone();
            let client_open = thread::spawn(move || {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(name2)
                    .expect("the client opens the pipe")
            });
            let connect_ev = create_event().expect("the connect event makes");
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = connect_ev;
            let mut connected = unsafe { ConnectNamedPipe(handle, &mut ov) } != 0;
            // The last error is read once, right after the call: anything between the
            // call and the reading can overwrite it.
            let err = unsafe { GetLastError() };
            if !connected {
                if err == ERROR_IO_PENDING {
                    // The connect completes when the client's open arrives (R34).
                    connected = unsafe { WaitForSingleObject(connect_ev, 5000) } == WAIT_OBJECT_0;
                } else if err == ERROR_PIPE_CONNECTED {
                    // The client arrived between make_instance and the connect call.
                    connected = true;
                }
            }
            assert!(connected, "the test client connects (last error {err})");
            let _ = unsafe { CloseHandle(connect_ev) };
            let mut file = client_open.join().expect("the client open ends");
            let io = ClientIo {
                handle,
                read_ev,
                write_ev,
            };
            let token = TOKEN.to_string();
            let handler = handled();
            // The server thread mirrors client_session: when the talk ends, it closes
            // the handles, which is what the client sees as the disconnect (R34).
            let session = thread::spawn(move || {
                client_talk(
                    &io,
                    &token,
                    &handler,
                    &Caller::default(),
                    hello_window,
                    idle,
                );
                unsafe {
                    let _ = CloseHandle(io.read_ev);
                    let _ = CloseHandle(io.write_ev);
                }
                close_instance(io.handle);
            });

            let mut reader = reader_of(&file);
            file.write_all(hello(TOKEN).as_bytes())
                .expect("hello writes");
            assert_eq!(read_response(&mut reader), Response::Ok);
            // The clock starts before the last request: the server's idle window runs
            // from its response, so the close must land at least a window later (R34).
            let started = Instant::now();
            file.write_all(ipc::encode(&Request::GetStatus).as_bytes())
                .expect("request writes");
            assert_eq!(
                read_response(&mut reader),
                Response::Error {
                    message: "handled".to_string()
                }
            );

            // Now idle: the server closes the connection within the window (R34).
            assert_closed(&mut reader);
            let closed = started.elapsed();
            // The close must come after a real wait, not on the spot: an instant close
            // measures near 0, so 15 ms of cross-thread measurement slack keeps the
            // claim (the failing traces all show the full idle wait had run).
            assert!(
                closed >= idle - Duration::from_millis(15),
                "the close came from the idle window, not on the spot"
            );
            assert!(
                closed < Duration::from_secs(5),
                "the close came within the idle window, not much later"
            );
            let _ = session.join();
        });
    }
}
