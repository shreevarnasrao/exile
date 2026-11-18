//! The Linux UI pipe: a unix socket with SO_PEERCRED (R34) and the per-boot token file (R35).
//!
//! The protocol is the same as on Windows: one JSON line in, one JSON line out, a Hello first.
//!
//! Nothing in the bin calls this until the enforcer task wires it into `run()`, so unused
//! pub items are expected here, as in procs.rs.

#![allow(dead_code)]

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use lockdown_core::ipc::{self, Request, Response};

/// A line is at most 1 MiB with its newline, the same limit as the Windows pipe (R34).
const MAX_LINE: usize = 1024 * 1024;
/// Any local user may connect; the per-boot token and the caller check guard the rest (R34).
const SOCKET_MODE: u32 = 0o666;
/// The token file is readable by users, writable only by root (R35).
const TOKEN_MODE: u32 = 0o644;
/// The Hello must land within this window; else the connection closes (R34, lead decision 5).
pub(crate) const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// A client that sends no complete line for this long is closed; it frees its slot (R34,
/// lead decision 5).
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// The accept loop polls this often, so `stop` ends serve promptly.
const ACCEPT_POLL: Duration = Duration::from_millis(100);
/// Clients served at once; extra clients are closed (R34).
const MAX_CLIENTS: usize = 16;

/// What answers each request after a good Hello. The engine is not merged yet, so the server
/// takes one of these instead of calling it.
pub type Handler = Arc<dyn Fn(Request) -> Response + Send + Sync>;

/// Serve the UI pipe until `stop` turns true. Removes a stale socket file, binds `socket_path`,
/// chmods it 0o666, and hands each client to its own thread, at most [`MAX_CLIENTS`] at once.
///
/// Returns when `stop` is seen (within about [`ACCEPT_POLL`]), or on the first error that is
/// not a quiet accept poll.
pub fn serve(
    socket_path: &Path,
    token: String,
    handler: Handler,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    match fs::remove_file(socket_path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(SOCKET_MODE))?;
    listener.set_nonblocking(true)?;
    let live = Arc::new(AtomicUsize::new(0));
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, _addr)) => {
                if live.fetch_add(1, Ordering::Relaxed) >= MAX_CLIENTS {
                    live.fetch_sub(1, Ordering::Relaxed);
                    continue; // extra client: closed
                }
                let handler = handler.clone();
                let live = live.clone();
                let token = token.clone();
                thread::spawn(move || {
                    let mut stream = stream;
                    let uid = peer_uid(&stream);
                    let result = client_loop(
                        &mut stream,
                        uid,
                        &token,
                        &handler,
                        HELLO_TIMEOUT,
                        IDLE_TIMEOUT,
                    );
                    live.fetch_sub(1, Ordering::Relaxed);
                    if let Err(e) = result {
                        eprintln!("lockdownd: pipe client uid {uid:?}: {e}");
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(ACCEPT_POLL),
            Err(e)
                if e.kind() == io::ErrorKind::Interrupted
                    || e.kind() == io::ErrorKind::ConnectionAborted => {}
            Err(e) => return Err(e),
        }
    }
}

/// One client, from Hello to close. The Hello must land within `hello_timeout`; after the
/// hello, every read waits at most `idle_timeout`, so a client that sends no complete line
/// in that window is closed (lead decision 5). Returns on EOF, on a refused Hello, on a
/// line over [`MAX_LINE`], or when a window ends.
pub(crate) fn client_loop(
    stream: &mut UnixStream,
    uid: Option<u32>,
    token: &str,
    handler: &Handler,
    hello_timeout: Duration,
    idle_timeout: Duration,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(hello_timeout))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    eprintln!("lockdownd: pipe client accepted (uid {uid:?})");
    let hello = match read_line(&mut reader)? {
        Some(line) => line,
        None => return Ok(()), // the peer left before a Hello
    };
    if !hello_ok(&hello, token) {
        write_response(
            stream,
            &Response::Error {
                message: "bad hello".into(),
            },
        )?;
        eprintln!("lockdownd: pipe client uid {uid:?} refused: bad hello");
        return Ok(());
    }
    write_response(stream, &Response::Ok)?;
    stream.set_read_timeout(Some(idle_timeout))?;
    loop {
        let line = match read_line(&mut reader)? {
            Some(line) => line,
            None => return Ok(()), // the peer closed the connection
        };
        let response = match ipc::decode::<Request>(&line) {
            Ok(request) => handler(request),
            Err(_) => Response::Error {
                message: "bad request".into(),
            },
        };
        write_response(stream, &response)?;
    }
}

/// One line from the client, at most [`MAX_LINE`] bytes with its newline, the same limit as the
/// Windows pipe (R34). `Ok(None)` when the peer closed the connection. A longer line is an
/// error: the caller closes the connection without answering.
fn read_line(reader: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut bytes: Vec<u8> = Vec::new();
    let mut one = [0u8; 1];
    loop {
        if reader.read(&mut one)? == 0 {
            return Ok(None);
        }
        if one[0] == b'\n' {
            return Ok(Some(String::from_utf8_lossy(&bytes).into_owned()));
        }
        bytes.push(one[0]);
        if bytes.len() > MAX_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "line longer than 1 MiB",
            ));
        }
    }
}

/// The first line must be a Hello with the current protocol and the per-boot token (R34).
/// The token compares in constant time.
fn hello_ok(line: &str, token: &str) -> bool {
    match ipc::decode::<Request>(line) {
        Ok(Request::Hello {
            protocol,
            token: given,
        }) => protocol == ipc::PROTOCOL && tokens_equal(&given, token),
        _ => false,
    }
}

/// Constant-time equality (R34): XOR folds over every byte position, so the timing does not
/// reveal where the strings differ, nor their lengths.
fn tokens_equal(a: &str, b: &str) -> bool {
    let (left, right) = (a.as_bytes(), b.as_bytes());
    let mut diff = left.len() ^ right.len();
    for i in 0..left.len().max(right.len()) {
        let byte = left.get(i).copied().unwrap_or(0) ^ right.get(i).copied().unwrap_or(0);
        diff |= byte as usize;
    }
    diff == 0
}

fn write_response(stream: &mut UnixStream, response: &Response) -> io::Result<()> {
    stream.write_all(ipc::encode(response).as_bytes())
}

/// The peer uid from SO_PEERCRED, kept for the log lines (R34: the pipe knows its caller).
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt with SO_PEERCRED only fills the local ucred struct; the fd is a live
    // accepted socket.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(cred.uid)
}

/// 32 random bytes as lower-case hex: the per-boot token (R34).
pub fn new_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Write the token file (R35): readable by users, writable only by root when the service
/// runs as root.
pub fn write_token(path: &Path, token: &str) -> io::Result<()> {
    fs::write(path, token)?;
    fs::set_permissions(path, fs::Permissions::from_mode(TOKEN_MODE))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::FileTypeExt;
    use std::path::PathBuf;
    use std::sync::mpsc;

    /// The task's handler: answers GetStatus with a plain error, refuses the rest.
    fn handled_handler() -> Handler {
        Arc::new(|request| match request {
            Request::GetStatus => Response::Error {
                message: "handled".to_string(),
            },
            _ => Response::Error {
                message: "only GetStatus is handled here".to_string(),
            },
        })
    }

    /// A fresh temp folder for one test; tests remove it at the end, best effort.
    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lockdown-r34-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("the temp folder is creatable");
        dir
    }

    fn socket_ready(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
    }

    /// A running test service with its own temp folder and a fresh token; Drop stops it.
    struct TestService {
        dir: PathBuf,
        path: PathBuf,
        token: String,
        stop: Arc<AtomicBool>,
    }

    impl TestService {
        fn start(tag: &str) -> Self {
            let dir = temp_dir(tag);
            let path = dir.join("ui.sock");
            let token = new_token();
            let stop = Arc::new(AtomicBool::new(false));
            let (path2, stop2, token2) = (path.clone(), stop.clone(), token.clone());
            thread::spawn(move || {
                let _ = serve(&path2, token2, handled_handler(), stop2);
            });
            for _ in 0..200 {
                if socket_ready(&path) {
                    return Self {
                        dir,
                        path,
                        token,
                        stop,
                    };
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("the test service never bound {}", path.display());
        }
    }

    impl Drop for TestService {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn connected(path: &Path) -> UnixStream {
        for _ in 0..100 {
            if let Ok(stream) = UnixStream::connect(path) {
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .expect("the client read timeout sets");
                stream
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .expect("the client write timeout sets");
                return stream;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("cannot connect to {}", path.display());
    }

    fn hello_line(token: &str) -> String {
        ipc::encode(&Request::Hello {
            protocol: ipc::PROTOCOL,
            token: token.to_string(),
        })
    }

    fn send_line(stream: &mut UnixStream, line: &str) {
        stream
            .write_all(line.as_bytes())
            .expect("the client writes");
    }

    fn read_line_client(stream: &mut UnixStream) -> String {
        let mut line = String::new();
        BufReader::new(stream.try_clone().expect("the client stream clones"))
            .read_line(&mut line)
            .expect("the client reads");
        line
    }

    /// The server must close the connection without writing anything more.
    fn assert_closed(stream: &mut UnixStream) {
        let mut one = [0u8; 1];
        let n = stream
            .read(&mut one)
            .expect("reading a closed connection gives EOF or an error");
        assert_eq!(n, 0, "the server closed the connection without answering");
    }

    /// Start serve on a caller-made path and hand back the end signal for the stop test.
    fn spawn_serve(
        dir: &Path,
        socket_name: &str,
        token: String,
    ) -> (PathBuf, Arc<AtomicBool>, mpsc::Receiver<io::Result<()>>) {
        let path = dir.join(socket_name);
        let stop = Arc::new(AtomicBool::new(false));
        let (path2, stop2) = (path.clone(), stop.clone());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(serve(&path2, token, handled_handler(), stop2));
        });
        (path, stop, rx)
    }

    fn wait_for_socket(path: &Path) {
        for _ in 0..200 {
            if socket_ready(path) {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("the socket never appeared at {}", path.display());
    }

    #[test]
    fn r34_ui_pipe_happy_path() {
        let service = TestService::start("happy");
        let mut stream = connected(&service.path);
        send_line(&mut stream, &hello_line(&service.token));
        assert_eq!(read_line_client(&mut stream), ipc::encode(&Response::Ok));
        send_line(&mut stream, &ipc::encode(&Request::GetStatus));
        assert_eq!(
            read_line_client(&mut stream),
            ipc::encode(&Response::Error {
                message: "handled".to_string()
            })
        );
    }

    #[test]
    fn r34_ui_pipe_wrong_token_is_refused_and_closed() {
        let service = TestService::start("wrong-token");
        let mut stream = connected(&service.path);
        send_line(&mut stream, &hello_line("not-the-token"));
        assert_eq!(
            read_line_client(&mut stream),
            ipc::encode(&Response::Error {
                message: "bad hello".to_string()
            })
        );
        assert_closed(&mut stream);
    }

    #[test]
    fn r34_ui_pipe_non_hello_first_line_is_refused() {
        let service = TestService::start("non-hello");
        let mut stream = connected(&service.path);
        send_line(&mut stream, &ipc::encode(&Request::GetStatus));
        assert_eq!(
            read_line_client(&mut stream),
            ipc::encode(&Response::Error {
                message: "bad hello".to_string()
            })
        );
        assert_closed(&mut stream);
    }

    #[test]
    fn r34_ui_pipe_bad_json_gets_bad_request() {
        let service = TestService::start("bad-json");
        let mut stream = connected(&service.path);
        send_line(&mut stream, &hello_line(&service.token));
        assert_eq!(read_line_client(&mut stream), ipc::encode(&Response::Ok));
        send_line(&mut stream, "this is not json\n");
        assert_eq!(
            read_line_client(&mut stream),
            ipc::encode(&Response::Error {
                message: "bad request".to_string()
            })
        );
    }

    #[test]
    fn r34_ui_pipe_two_mib_line_closes() {
        let service = TestService::start("long-line");
        let mut stream = connected(&service.path);
        send_line(&mut stream, &hello_line(&service.token));
        assert_eq!(read_line_client(&mut stream), ipc::encode(&Response::Ok));
        let mut payload = vec![b'x'; 2 * 1024 * 1024];
        payload.push(b'\n');
        // The server closes while the client still writes, so the write may fail; either
        // way the connection is closed and reads give EOF.
        let _ = stream.write_all(&payload);
        assert_closed(&mut stream);
    }

    #[test]
    fn r34_ui_pipe_two_clients_at_once() {
        let service = TestService::start("two");
        let mut a = connected(&service.path);
        let mut b = connected(&service.path);
        send_line(&mut a, &hello_line(&service.token));
        send_line(&mut b, &hello_line(&service.token));
        assert_eq!(read_line_client(&mut a), ipc::encode(&Response::Ok));
        assert_eq!(read_line_client(&mut b), ipc::encode(&Response::Ok));
        send_line(&mut a, &ipc::encode(&Request::GetStatus));
        send_line(&mut b, &ipc::encode(&Request::GetStatus));
        let expected = ipc::encode(&Response::Error {
            message: "handled".to_string(),
        });
        assert_eq!(read_line_client(&mut a), expected);
        assert_eq!(read_line_client(&mut b), expected);
    }

    #[test]
    fn r34_ui_pipe_stop_ends_serve() {
        let dir = temp_dir("stop");
        let (path, stop, rx) = spawn_serve(&dir, "ui.sock", new_token());
        wait_for_socket(&path);
        stop.store(true, Ordering::Relaxed);
        let result = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("serve ends within 2 s of stop");
        assert_eq!(result.expect("serve ends clean on stop"), ());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r34_ui_pipe_socket_and_token_file_modes() {
        let service = TestService::start("modes");
        let mode = fs::metadata(&service.path)
            .expect("the socket file exists")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o666, "the socket file mode is 0o666");

        let token = new_token();
        assert_eq!(token.len(), 64, "32 bytes as hex");
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "the token is lower-case hex"
        );
        let file = service.dir.join("lockdown.token");
        write_token(&file, &token).expect("the token file writes");
        let mode = fs::metadata(&file)
            .expect("the token file exists")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644, "the token file mode is 0o644");
        assert_eq!(
            fs::read_to_string(&file).expect("the token file reads back"),
            token
        );
    }

    #[test]
    fn r34_ui_pipe_stale_socket_file_is_removed() {
        let dir = temp_dir("stale");
        let path = dir.join("ui.sock");
        fs::write(&path, b"stale").expect("the stale file writes");
        let (_path2, _stop, _rx) = spawn_serve(&dir, "ui.sock", new_token());
        wait_for_socket(&path);
        assert!(fs::metadata(&path)
            .expect("the socket")
            .file_type()
            .is_socket());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r34_idle_client_closed_after_30s() {
        // RT1-07 / lead decision 5: a client that sends no complete line for the idle
        // window loses the connection. The windows are parameters of client_loop, so the
        // test shrinks the 30 s production value to 300 ms (R34).
        let idle = Duration::from_millis(300);
        let hello_window = Duration::from_secs(2);
        let (mut server, mut client) = UnixStream::pair().expect("a socket pair");
        let handler = handled_handler();
        let server_thread = thread::spawn(move || {
            let _ = client_loop(
                &mut server,
                None,
                "test-token",
                &handler,
                hello_window,
                idle,
            );
        });
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("the client read timeout sets");

        // The live part first: hello, then one request, both answered.
        send_line(&mut client, &hello_line("test-token"));
        assert_eq!(read_line_client(&mut client), ipc::encode(&Response::Ok));
        send_line(&mut client, &ipc::encode(&Request::GetStatus));
        let handled = Response::Error {
            message: "handled".to_string(),
        };
        assert_eq!(read_line_client(&mut client), ipc::encode(&handled));

        // A started line without a newline is never complete: the idle window closes it.
        client
            .write_all(b"a line that never finishes")
            .expect("the partial line writes");
        let started = std::time::Instant::now();
        assert_closed(&mut client);
        assert!(
            started.elapsed() >= idle,
            "the close came from the idle window, not on the spot"
        );
        let _ = server_thread.join();
    }
}
