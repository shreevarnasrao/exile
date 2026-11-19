//! R34, client part. On Linux (the test VM): a fake in-process server answers on a temp unix
//! socket — the client sends `Hello`, the server answers `Ok`, then `GetStatus` is answered with
//! `Status` and a one-word change with `Ok`; the client reads every reply. A reply line longer
//! than 1 MiB is refused (r34_ui_pipe). Windows: this module builds, but the fake server is
//! Linux-only; the Windows side of the pipe is checked by build
//! (`scripts/win-run.sh t15-client 'cargo build -p lockdown-ctl'`).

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
