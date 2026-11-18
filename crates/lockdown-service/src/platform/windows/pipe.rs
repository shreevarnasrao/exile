//! The UI <-> service named pipe (R34) and the per-boot token file (R35).
//!
//! `serve` listens on a byte-mode, duplex named pipe with the DACL from SDDL
//! `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)`: SYSTEM and admins may do everything,
//! every authenticated user may read and write, and the DACL is protected (P), so a caller
//! cannot change it. `FILE_FLAG_FIRST_PIPE_INSTANCE` makes a second listener on the same
//! name fail, so no other process can squat the pipe.
//!
//! Every connection must hand over `Request::Hello` with the protocol version and the
//! per-boot token before anything else. The token compare is constant-time. A caller
//! without a good hello gets `Response::Error("bad hello")` and the pipe closes. A line
//! longer than 1 MiB closes the connection. JSON that is not a known `Request` gets
//! `Response::Error("bad request")`.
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
use std::time::Duration;

use lockdown_core::ipc::{self, Request, Response};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};

/// One request answered by the engine.
pub type Handler = Arc<dyn Fn(Request) -> Response + Send + Sync>;

/// At most this many client connections are served at once; extra clients are closed.
const MAX_CLIENTS: usize = 16;

/// A single line may not be longer than 1 MiB; a longer line closes the connection.
const MAX_LINE: usize = 1024 * 1024;

/// Bytes pulled from the pipe per ReadFile call.
const READ_CHUNK: usize = 8192;

/// Size of each pipe direction buffer.
const PIPE_BUFFER: u32 = 65536;

/// The pipe DACL (R34).
const SDDL_UI_PIPE: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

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
        // client connection, which ends the block.
        let served = Arc::new(AtomicBool::new(false));
        {
            let stop = Arc::clone(&stop);
            let served = Arc::clone(&served);
            let name = pipe_name.to_string();
            thread::spawn(move || stop_watcher(stop, served, name));
        }
        let connected = unsafe { ConnectNamedPipe(handle, null_mut()) };
        served.store(true, Ordering::Relaxed);
        if stop.load(Ordering::Relaxed) {
            close_instance(handle);
            return Ok(());
        }
        if connected == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_PIPE_CONNECTED {
                close_instance(handle);
                if err == ERROR_NO_DATA {
                    // The client went away before we could serve it.
                    continue;
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            // The client arrived between create and connect: it is connected.
        }
        if clients.load(Ordering::Relaxed) >= MAX_CLIENTS {
            close_instance(handle);
            continue;
        }
        clients.fetch_add(1, Ordering::Relaxed);
        let clients = Arc::clone(&clients);
        let token = token.clone();
        let handler = Arc::clone(&handler);
        let session = PipeHandle(handle);
        thread::spawn(move || {
            client_session(session, &token, &handler);
            clients.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

/// The pid of the process at the other end of the pipe, for the log.
pub fn client_pid(handle: HANDLE) -> Option<u32> {
    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut pid) };
    (ok != 0).then_some(pid)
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

/// A pipe handle moved to its client thread. A raw pointer is not `Send`, but a Windows
/// pipe handle has no thread affinity, and this handle has one owner from here on, so the
/// move is sound.
#[derive(Clone, Copy)]
struct PipeHandle(HANDLE);

unsafe impl Send for PipeHandle {}

fn make_instance(name: &[u16], sec: &SECURITY_ATTRIBUTES, first: bool) -> io::Result<HANDLE> {
    // FILE_FLAG_FIRST_PIPE_INSTANCE only on the first call: later calls make more instances
    // of the pipe that now exists, and the flag would fail them with ERROR_ACCESS_DENIED.
    let mut open_mode = PIPE_ACCESS_DUPLEX;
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
fn client_session(session: PipeHandle, token: &str, handler: &Handler) {
    let handle = session.0;
    client_talk(handle, token, handler);
    // Push any response still in the out-buffer to the client before the disconnect
    // drops it. The client reads every response, so this does not wait for long.
    unsafe {
        let _ = FlushFileBuffers(handle);
    }
    close_instance(handle);
}

/// Serve the connected handle until the peer goes away or sends a bad hello.
fn client_talk(handle: HANDLE, token: &str, handler: &Handler) {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];

    let first = match next_line(handle, &mut pending, &mut chunk) {
        NextLine::Line(line) => line,
        NextLine::Gone => return,
    };
    if !is_good_hello(&first, token.as_bytes()) {
        let _ = write_line(handle, encode_error("bad hello"));
        return;
    }
    if write_line(handle, ipc::encode(&Response::Ok)).is_err() {
        return;
    }
    loop {
        let line = match next_line(handle, &mut pending, &mut chunk) {
            NextLine::Line(line) => line,
            NextLine::Gone => return,
        };
        let response = match decode_request(&line) {
            Ok(request) => handler(request),
            Err(()) => Response::Error {
                message: "bad request".to_string(),
            },
        };
        if write_line(handle, ipc::encode(&response)).is_err() {
            return;
        }
    }
}

enum NextLine {
    Line(Vec<u8>),
    Gone,
}

/// Read from the pipe until one line (without the newline) is complete, the connection
/// ends, or the line grows past [`MAX_LINE`].
fn next_line(handle: HANDLE, pending: &mut Vec<u8>, chunk: &mut [u8]) -> NextLine {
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
        match read_chunk(handle, chunk) {
            Ok(0) => return NextLine::Gone,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
            Err(_) => return NextLine::Gone,
        }
    }
}

fn read_chunk(handle: HANDLE, chunk: &mut [u8]) -> io::Result<usize> {
    let mut read: u32 = 0;
    let ok = unsafe {
        ReadFile(
            handle,
            chunk.as_mut_ptr(),
            chunk.len() as u32,
            &mut read,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(read as usize)
}

fn write_line(handle: HANDLE, line: String) -> io::Result<()> {
    write_all(handle, line.as_bytes())
}

fn write_all(handle: HANDLE, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                data.as_ptr(),
                data.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if written == 0 || written as usize > data.len() {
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
        Arc::new(|request| match request {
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
}
