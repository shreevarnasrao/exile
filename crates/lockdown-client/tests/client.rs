//! R34, client part. On Linux (the test VM): a fake in-process server answers on a temp unix
//! socket — the client sends `Hello`, the server answers `Ok`, then `GetStatus` is answered with
//! `Status` and a one-word change with `Ok`; the client reads every reply. A reply line longer
//! than 1 MiB is refused (r34_ui_pipe). Windows: this module builds, but the fake server is
//! Linux-only; the Windows side of the pipe is checked by build
//! (`scripts/win-run.sh t15-client 'cargo build -p lockdown-ctl'`).
//! Fix 7 adds the timeout tests: a silent fake server on Linux, a silent named pipe on Windows.

#[cfg(unix)]
mod fake {
    use lockdown_core::ipc::{self, Request, Response, Status};
    use lockdown_core::model::State;

    /// A temporary socket path. The caller removes the file after the test.
    pub fn socket_path(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "lockdown-client-r34-{}-{tag}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    pub fn status() -> Response {
        Response::Status {
            status: Box::new(Status {
                state: State::default(),
                trusted_now: None,
                locked: false,
                enforcing_ids: Vec::new(),
                in_break_ids: Vec::new(),
                time_ok: true,
                tampered: false,
                allowance: Vec::new(),
                recent_blocked: Vec::new(),
            }),
        }
    }

    /// Serve one connection: read one request line at a time and answer it. `Hello` is answered
    /// with `Ok` and `GetStatus` with `Status`; any other request gets `Ok`; a line the client
    /// cannot parse ends the loop. The replies are this test's own constants, not outside input.
    pub fn serve(listener: std::os::unix::net::UnixListener, status: Response) {
        let _ = std::thread::spawn(move || {
            let Ok((conn, _)) = listener.accept() else {
                return;
            };
            let Ok(mut write) = conn.try_clone() else {
                return;
            };
            let mut read = std::io::BufReader::new(conn);
            loop {
                let mut line = String::new();
                match std::io::BufRead::read_line(&mut read, &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let reply = match ipc::decode::<Request>(&line) {
                    Ok(Request::Hello { .. }) => Response::Ok,
                    Ok(Request::GetStatus) => status.clone(),
                    Ok(_) => Response::Ok,
                    Err(_) => break,
                };
                if std::io::Write::write_all(&mut write, ipc::encode(&reply).as_bytes()).is_err() {
                    break;
                }
            }
        });
    }

    /// Serve one connection: the client's `Hello` is answered with `Ok`, and the reply to the
    /// request after it is one line of `len` bytes, longer than 1 MiB, then the line feed.
    pub fn start_overlong(listener: std::os::unix::net::UnixListener, len: usize) {
        let _ = std::thread::spawn(move || {
            let Ok((conn, _)) = listener.accept() else {
                return;
            };
            let Ok(mut write) = conn.try_clone() else {
                return;
            };
            let mut read = std::io::BufReader::new(conn);
            let mut line = String::new();
            match std::io::BufRead::read_line(&mut read, &mut line) {
                Ok(_) if ipc::decode::<Request>(&line).is_ok() => {}
                _ => return,
            }
            if std::io::Write::write_all(&mut write, ipc::encode(&Response::Ok).as_bytes()).is_err()
            {
                return;
            }
            let junk = format!(
                "{{\"res\":\"error\",\"message\":\"{}\"}}\n",
                "x".repeat(len)
            );
            let _ = std::io::Write::write_all(&mut write, junk.as_bytes());
        });
    }
}

#[cfg(unix)]
#[test]
fn r34_fake_server_answers_hello_and_status() {
    let path = fake::socket_path("basic");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind fake server");
    let server = std::thread::spawn(move || fake::serve(listener, fake::status()));
    let mut client = lockdown_client::Client::connect_at(&path.to_string_lossy(), "tok")
        .expect("connect sends hello and reads ok");
    let reply = client
        .call(&lockdown_core::ipc::Request::GetStatus)
        .expect("the client reads the status reply");
    let lockdown_core::ipc::Response::Status { status } = &reply else {
        panic!("expected status, got {reply:?}");
    };
    assert_eq!(status.state.generation, 0);
    assert!(!status.locked);
    assert!(status.enforcing_ids.is_empty());
    assert!(status.time_ok);
    // One more request over the same line: a one-word change is answered with `Ok`.
    let reply = client
        .call(&lockdown_core::ipc::Request::Change {
            change: lockdown_core::lock::Change::CancelTest { id: "abc".into() },
        })
        .expect("the client reads the ok reply");
    assert_eq!(reply, lockdown_core::ipc::Response::Ok);
    drop(client);
    server.join().ok();
    let _ = std::fs::remove_file(&path);
}

/// R34: a reply line longer than 1 MiB is refused.
#[cfg(unix)]
#[test]
fn r34_ui_pipe() {
    let path = fake::socket_path("overlong");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind fake server");
    let server =
        std::thread::spawn(move || fake::start_overlong(listener, lockdown_client::MAX_LINE + 1));
    let mut client = lockdown_client::Client::connect_at(&path.to_string_lossy(), "tok")
        .expect("connect sends hello and reads ok");
    let err = client
        .call(&lockdown_core::ipc::Request::GetStatus)
        .expect_err("the overlong reply is refused");
    assert!(
        matches!(err, lockdown_client::ClientError::Protocol(_)),
        "expected a protocol error, got {err}"
    );
    drop(client);
    server.join().ok();
    let _ = std::fs::remove_file(&path);
}

/// Run `f` on its own thread and wait at most `limit` for its answer; `None` when it is
/// still waiting then (the thread is left behind, the test fails on the `None`).
fn within<T: Send + 'static>(
    limit: std::time::Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit).ok()
}

/// Fix 7 (21 Nov 2026, R52): a service that takes the connection but never answers used to
/// freeze the caller for ever. Now `connect_at` gives up after `IO_TIMEOUT` (3 s) with
/// `ClientError::Timeout`, whose text is "The Lockdown service does not answer".
#[cfg(unix)]
#[test]
fn fix7_client_times_out_when_the_service_does_not_answer() {
    let path = fake::socket_path("silent");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind fake server");
    // Accept and hold the connection, but never read or write.
    let (keep_tx, keep_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let held = listener.accept();
        let _ = keep_rx.recv();
        drop(held);
    });
    let target = path.to_string_lossy().into_owned();
    let started = std::time::Instant::now();
    let result = within(std::time::Duration::from_secs(10), move || {
        lockdown_client::Client::connect_at(&target, "tok").map(|_| ())
    })
    .expect("connect_at returned within 10 s");
    let took = started.elapsed();
    let err = result.expect_err("a silent service is an error");
    assert!(
        matches!(err, lockdown_client::ClientError::Timeout),
        "expected a timeout, got {err}"
    );
    assert_eq!(err.to_string(), lockdown_client::NO_ANSWER_TEXT);
    assert!(
        took >= std::time::Duration::from_millis(2_500),
        "the timeout is about 3 s, took {took:?}"
    );
    let _ = keep_tx.send(());
    let _ = std::fs::remove_file(&path);
}

/// Fix 7: the same for a request after a good hello: the reply never comes, so `call`
/// returns `ClientError::Timeout` after the timeout instead of waiting for ever.
#[cfg(unix)]
#[test]
fn fix7_call_times_out_when_the_reply_never_comes() {
    let path = fake::socket_path("hello-only");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind fake server");
    let (keep_tx, keep_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let Ok((conn, _)) = listener.accept() else {
            return;
        };
        let Ok(mut write) = conn.try_clone() else {
            return;
        };
        let mut read = std::io::BufReader::new(conn);
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut read, &mut line).is_err() {
            return;
        }
        let ok = lockdown_core::ipc::encode(&lockdown_core::ipc::Response::Ok);
        let _ = std::io::Write::write_all(&mut write, ok.as_bytes());
        let _ = keep_rx.recv(); // answer nothing more
    });
    let target = path.to_string_lossy().into_owned();
    let result = within(std::time::Duration::from_secs(10), move || {
        let mut client = lockdown_client::Client::connect_at_with_timeout(
            &target,
            "tok",
            std::time::Duration::from_millis(500),
        )?;
        client
            .call(&lockdown_core::ipc::Request::GetStatus)
            .map(|_| ())
    })
    .expect("call returned within 10 s");
    let err = result.expect_err("no reply is an error");
    assert!(
        matches!(err, lockdown_client::ClientError::Timeout),
        "expected a timeout, got {err}"
    );
    let _ = keep_tx.send(());
    let _ = std::fs::remove_file(&path);
}

/// Fix 7 on Windows (R52): a named pipe whose server never answers. The client opens it,
/// writes its hello into the pipe buffer, and gives up on the reply after the timeout with
/// `ClientError::Timeout`. Before the fix the read waited for ever.
#[cfg(windows)]
#[test]
fn fix7_pipe_client_times_out_when_the_service_does_not_answer() {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let name = format!(r"\\.\pipe\lockdown-client-fix7-{}", std::process::id());
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    // SAFETY: a plain pipe instance with default security; closed at the end of the test.
    let server = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            std::ptr::null(),
        )
    };
    assert!(server != INVALID_HANDLE_VALUE, "the test pipe is created");
    let started = std::time::Instant::now();
    let target = name.clone();
    let result = within(std::time::Duration::from_secs(10), move || {
        lockdown_client::Client::connect_at(&target, "tok").map(|_| ())
    })
    .expect("connect_at returned within 10 s");
    let took = started.elapsed();
    let err = result.expect_err("a silent service is an error");
    assert!(
        matches!(err, lockdown_client::ClientError::Timeout),
        "expected a timeout, got {err}"
    );
    assert!(
        took >= std::time::Duration::from_millis(2_500),
        "the timeout is about 3 s, took {took:?}"
    );
    unsafe { CloseHandle(server) };
}
