//! T15: the client side of the pipe (R34). `Client::connect(token)` opens `ipc::WINDOWS_PIPE`
//! (Windows) or `ipc::LINUX_SOCKET` (Linux), sends `Request::Hello` with `ipc::PROTOCOL`, and
//! reads `Response::Ok`. Then `Client::call(&Request)` writes one JSON line and reads one JSON
//! line back; a reply line longer than 1 MiB is refused (R34). `read_token()` reads the token
//! file the service wrote. `app_entry()` builds an `AppEntry` from a path: the file name, its
//! lower-case SHA-256 (R43), and on Windows the PE `OriginalFilename`/`ProductName` strings.

use std::fmt;
use std::io::{Read, Write};
use std::time::Duration;

use exile_core::ipc::{self, Request, Response};
use exile_core::model::AppEntry;
use sha2::{Digest, Sha256};

/// 1 MiB. A longer reply line is refused before it is read in full (R34).
pub const MAX_LINE: usize = 1 << 20;

/// Fix 7 (21 Nov 2026): how long a connect, one write or one read may wait for the service.
/// Before, a service that did not answer froze the caller for ever.
pub const IO_TIMEOUT: Duration = Duration::from_secs(3);

/// The text of [`ClientError::Timeout`]; the window shows it like any other pipe error.
pub const NO_ANSWER_TEXT: &str = "The Exile service does not answer";

#[derive(Debug)]
pub enum ClientError {
    Io(std::io::Error),
    /// The reply broke the protocol: not UTF-8, bad JSON, not `Ok` at hello, or over 1 MiB.
    Protocol(String),
    /// The service did not accept the connection, take the request, or reply within
    /// [`IO_TIMEOUT`] (fix 7).
    Timeout,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Io(e) => write!(f, "{e}"),
            ClientError::Protocol(m) => write!(f, "{m}"),
            ClientError::Timeout => write!(f, "{NO_ANSWER_TEXT}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ClientError::Io(e) => Some(e),
            ClientError::Protocol(_) | ClientError::Timeout => None,
        }
    }
}

impl From<std::io::Error> for ClientError {
    /// A timed-out read, write or connect is [`ClientError::Timeout`] (a Unix socket read past
    /// its timeout reports `WouldBlock`); every other I/O error stays `Io`.
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => ClientError::Timeout,
            _ => ClientError::Io(e),
        }
    }
}

/// One end of the pipe: a Unix stream on Linux, a named pipe in byte mode on Windows.
enum Conn {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    Pipe(pipe::Pipe),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Conn::Unix(s) => s.read(buf),
            #[cfg(windows)]
            Conn::Pipe(p) => p.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Conn::Unix(s) => s.write(buf),
            #[cfg(windows)]
            Conn::Pipe(p) => p.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Conn::Unix(s) => s.flush(),
            #[cfg(windows)]
            Conn::Pipe(_) => Ok(()),
        }
    }
}

impl Conn {
    fn set_timeout(&mut self, timeout: Duration) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Conn::Unix(s) => {
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))
            }
            #[cfg(windows)]
            Conn::Pipe(p) => {
                p.set_timeout(timeout);
                Ok(())
            }
        }
    }
}

/// The Windows pipe with timeouts (fix 7): opened for overlapped I/O, every read and write
/// waits on its event for at most the timeout, then cancels and reports `TimedOut`.
#[cfg(windows)]
mod pipe {
    use std::io;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, FALSE,
        HANDLE, INVALID_HANDLE_VALUE, TRUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
        FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::{
        SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_BYTE,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    pub struct Pipe {
        handle: HANDLE,
        event: HANDLE,
        timeout_ms: u32,
    }

    // SAFETY: the two handles are owned by this value alone and closed once in Drop; Windows
    // handles may be used from any thread, so the client can move to a worker thread.
    unsafe impl Send for Pipe {}

    impl Drop for Pipe {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.event);
                CloseHandle(self.handle);
            }
        }
    }

    fn millis(d: Duration) -> u32 {
        d.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32
    }

    impl Pipe {
        /// Open `path`. A busy pipe (every instance taken) is waited for until `timeout`.
        pub fn open(path: &str, timeout: Duration) -> io::Result<Pipe> {
            let mut wide: Vec<u16> = path.encode_utf16().collect();
            wide.push(0);
            let deadline = Instant::now() + timeout;
            let handle = loop {
                // Read and write data, existing only: the pipe is already there (R34). Share
                // mode 0 keeps the pipe to one client; no security attributes are given.
                // Exactly these rights, never GENERIC_WRITE: that carries
                // FILE_CREATE_PIPE_INSTANCE (0x4), which the pipe's data-only user ACE (R34,
                // RT5W-02) no longer grants, so asking for it would fail the open for an
                // un-elevated UI. Overlapped, so every read and write can time out (fix 7).
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES,
                        0,
                        std::ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED,
                        std::ptr::null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    break handle;
                }
                let err = unsafe { GetLastError() };
                if err != ERROR_PIPE_BUSY {
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "the pipe is busy"));
                }
                // Wait for a free instance; then try the open again (another client may win).
                unsafe { WaitNamedPipeW(wide.as_ptr(), millis(left)) };
            };
            let event = unsafe { CreateEventW(std::ptr::null(), TRUE, FALSE, std::ptr::null()) };
            if event.is_null() {
                let err = io::Error::last_os_error();
                unsafe { CloseHandle(handle) };
                return Err(err);
            }
            let pipe = Pipe {
                handle,
                event,
                timeout_ms: millis(timeout),
            };
            // Byte mode: the client reads one JSON object per line, never a message block.
            let mode = PIPE_READMODE_BYTE;
            if unsafe { SetNamedPipeHandleState(handle, &mode, std::ptr::null(), std::ptr::null()) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(pipe)
        }

        pub fn set_timeout(&mut self, timeout: Duration) {
            self.timeout_ms = millis(timeout);
        }

        /// Wait for the overlapped call that `started` began, at most the timeout. On a
        /// timeout the call is cancelled and waited out, so `ov` and the buffer are free
        /// again when this returns.
        fn finish(&mut self, started: i32, ov: &mut OVERLAPPED) -> io::Result<usize> {
            if started == FALSE {
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE {
                    return Ok(0); // the service closed its end: end of stream
                }
                if err != ERROR_IO_PENDING {
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
            }
            let mut n: u32 = 0;
            let waited = unsafe { WaitForSingleObject(self.event, self.timeout_ms) };
            if waited == WAIT_TIMEOUT {
                unsafe {
                    CancelIoEx(self.handle, ov);
                    GetOverlappedResult(self.handle, ov, &mut n, TRUE);
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the service did not answer in time",
                ));
            }
            if waited != WAIT_OBJECT_0 {
                let err = io::Error::last_os_error();
                unsafe {
                    CancelIoEx(self.handle, ov);
                    GetOverlappedResult(self.handle, ov, &mut n, TRUE);
                }
                return Err(err);
            }
            if unsafe { GetOverlappedResult(self.handle, ov, &mut n, FALSE) } == FALSE {
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            Ok(n as usize)
        }

        fn overlapped(&self) -> OVERLAPPED {
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = self.event;
            ov
        }

        pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(u32::MAX as usize) as u32;
            let mut ov = self.overlapped();
            let started = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    len,
                    std::ptr::null_mut(),
                    &mut ov,
                )
            };
            self.finish(started, &mut ov)
        }

        pub fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let len = buf.len().min(u32::MAX as usize) as u32;
            let mut ov = self.overlapped();
            let started = unsafe {
                WriteFile(
                    self.handle,
                    buf.as_ptr(),
                    len,
                    std::ptr::null_mut(),
                    &mut ov,
                )
            };
            match self.finish(started, &mut ov)? {
                0 if !buf.is_empty() => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "the service closed the pipe",
                )),
                n => Ok(n),
            }
        }
    }
}

#[cfg(windows)]
fn open_path(path: &str, timeout: Duration) -> std::io::Result<Conn> {
    Ok(Conn::Pipe(pipe::Pipe::open(path, timeout)?))
}

/// Connect with a timeout (fix 7): std has no connect timeout for a Unix stream, so the
/// connect runs on a helper thread; a connect that outlives the timeout ends on its own.
#[cfg(not(windows))]
fn open_path(path: &str, timeout: Duration) -> std::io::Result<Conn> {
    use std::os::unix::net::UnixStream;
    let (tx, rx) = std::sync::mpsc::channel();
    let target = path.to_string();
    std::thread::spawn(move || {
        let _ = tx.send(UnixStream::connect(target));
    });
    match rx.recv_timeout(timeout) {
        Ok(stream) => Ok(Conn::Unix(stream?)),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the service did not accept the connection in time",
        )),
    }
}

pub struct Client {
    conn: std::io::BufReader<Conn>,
}

impl Client {
    /// Connect to `ipc::LINUX_SOCKET` (Linux) or `ipc::WINDOWS_PIPE` (Windows), send `Hello`
    /// with `ipc::PROTOCOL`, and read `Response::Ok` before any other call. Every step waits
    /// at most [`IO_TIMEOUT`].
    pub fn connect(token: &str) -> Result<Client, ClientError> {
        #[cfg(windows)]
        {
            Client::connect_at(ipc::WINDOWS_PIPE, token)
        }
        #[cfg(not(windows))]
        {
            Client::connect_at(ipc::LINUX_SOCKET, token)
        }
    }

    /// Like `connect`, but on a path of the caller's choice, for tests.
    pub fn connect_at(path: &str, token: &str) -> Result<Client, ClientError> {
        Client::connect_at_with_timeout(path, token, IO_TIMEOUT)
    }

    /// Like `connect_at`, with the connect, write and read timeout of the caller's choice.
    pub fn connect_at_with_timeout(
        path: &str,
        token: &str,
        timeout: Duration,
    ) -> Result<Client, ClientError> {
        let mut conn = open_path(path, timeout)?;
        conn.set_timeout(timeout)?;
        let mut client = Client {
            conn: std::io::BufReader::new(conn),
        };
        client.send(&Request::Hello {
            protocol: ipc::PROTOCOL,
            token: token.to_string(),
        })?;
        match client.read_reply()? {
            Response::Ok => Ok(client),
            Response::Error { message } => Err(ClientError::Protocol(format!(
                "the service refused hello: {message}"
            ))),
            other => Err(ClientError::Protocol(format!(
                "hello was answered {other:?}, expected ok"
            ))),
        }
    }

    /// Change the write and read timeout of this connection (default [`IO_TIMEOUT`]), for a
    /// request the caller knows takes longer.
    pub fn set_timeout(&mut self, timeout: Duration) -> Result<(), ClientError> {
        self.conn.get_mut().set_timeout(timeout)?;
        Ok(())
    }

    /// Send one request, read one reply.
    pub fn call(&mut self, request: &Request) -> Result<Response, ClientError> {
        self.send(request)?;
        self.read_reply()
    }

    fn send(&mut self, request: &Request) -> Result<(), ClientError> {
        let line = ipc::encode(request);
        self.conn.get_mut().write_all(line.as_bytes())?;
        self.conn.get_mut().flush()?;
        Ok(())
    }

    fn read_reply(&mut self) -> Result<Response, ClientError> {
        let line = self.read_line()?;
        ipc::decode(&line).map_err(|e| ClientError::Protocol(format!("bad reply: {e}")))
    }

    /// One line, at most [`MAX_LINE`] bytes. The line is refused as soon as it grows past the
    /// limit, so the client never holds more than about 1 MiB for one reply (R34).
    fn read_line(&mut self) -> Result<String, ClientError> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let b = match self.conn.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => byte[0],
                Err(e) => return Err(ClientError::from(e)),
            };
            if b == b'\n' {
                break;
            }
            line.push(b);
            if line.len() > MAX_LINE {
                return Err(ClientError::Protocol(format!(
                    "reply line is longer than {MAX_LINE} bytes"
                )));
            }
        }
        String::from_utf8(line).map_err(|_| ClientError::Protocol("reply is not UTF-8".into()))
    }
}

fn token_path() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        // %ProgramData%\Exile\token. ProgramData is the standard share place; the directory is
        // the service's, not the caller's.
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        std::path::Path::new(&base).join("Exile").join("token")
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from("/run/exile/token")
    }
}

/// Read the token the service wrote: `%ProgramData%\Exile\token` (Windows) or
/// `/run/exile/token` (Linux). Trailing whitespace is dropped.
pub fn read_token() -> std::io::Result<String> {
    let text = std::fs::read_to_string(token_path())?;
    Ok(text.trim().to_string())
}

/// Build one `AppEntry` for `path`: the file name, its lower-case SHA-256 (R43), its
/// size in bytes (RTF8), and on Windows the PE `OriginalFilename`/`ProductName` strings
/// when the file carries them. A file with no version block still gets a name and a hash.
pub fn app_entry(path: &str) -> std::io::Result<AppEntry> {
    let name = file_name(path);
    let sha256 = sha256_file(path)?;
    let size = std::fs::metadata(path).ok().map(|meta| meta.len());
    #[cfg(windows)]
    let (original_filename, product_name) = pe_strings(path);
    #[cfg(not(windows))]
    let (original_filename, product_name) = (None, None);
    #[cfg(windows)]
    let signer = trusted_signer(path);
    #[cfg(not(windows))]
    let signer = None;
    Ok(AppEntry {
        path: path.to_string(),
        name,
        original_filename,
        product_name,
        sha256: Some(sha256),
        size,
        signer,
    })
}

/// R43 addendum (27 Nov 2026): the publisher of `path`, when the file has a valid embedded
/// Authenticode signature and the signer's chain ends in a root of the machine's own Root
/// store. A normal user can add a root only to the user's store, so a self-made "Microsoft
/// Corporation" certificate never passes. The answer is the signer certificate's full
/// subject (`CN=..., O=..., L=..., S=..., C=...`). No revocation check and no network fetch,
/// so the service's snapshot never waits on the network. `None` for an unsigned file, a bad
/// signature, or a root outside the machine store.
#[cfg(windows)]
pub fn trusted_signer(path: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::{FALSE, HWND, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertNameToStrW,
        CertOpenStore, CERT_CONTEXT, CERT_FIND_EXISTING, CERT_STORE_PROV_SYSTEM_W,
        CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_LOCAL_MACHINE, CERT_X500_NAME_STR,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let mut wide: Vec<u16> = path.encode_utf16().collect();
    wide.push(0);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE as HWND,
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    let mut answer = None;
    if status == 0 {
        // Safety: the provider data, the signer and its chain live until the CLOSE call
        // below; every pointer is checked before it is read.
        unsafe {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            let signer = if prov.is_null() {
                std::ptr::null_mut()
            } else {
                WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0)
            };
            let chain = if signer.is_null() {
                std::ptr::null_mut()
            } else {
                (*signer).pChainContext
            };
            if !chain.is_null() && (*chain).cChain > 0 && !(*chain).rgpChain.is_null() {
                let simple = *(*chain).rgpChain;
                if !simple.is_null() && (*simple).cElement > 0 && !(*simple).rgpElement.is_null() {
                    let count = (*simple).cElement as usize;
                    let leaf = *(*simple).rgpElement;
                    let root = *(*simple).rgpElement.add(count - 1);
                    if !leaf.is_null() && !root.is_null() {
                        let leaf_cert: *const CERT_CONTEXT = (*leaf).pCertContext;
                        let root_cert: *const CERT_CONTEXT = (*root).pCertContext;
                        if !leaf_cert.is_null()
                            && !root_cert.is_null()
                            && in_machine_root(root_cert)
                        {
                            answer = subject_of(leaf_cert);
                        }
                    }
                }
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE as HWND,
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    return answer;

    /// True when `cert` is in the local machine's Root store (read only).
    unsafe fn in_machine_root(cert: *const CERT_CONTEXT) -> bool {
        unsafe {
            let name: Vec<u16> = "ROOT\0".encode_utf16().collect();
            let store = CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG,
                name.as_ptr() as *const core::ffi::c_void,
            );
            if store.is_null() {
                return false;
            }
            let found = CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_EXISTING,
                cert as *const core::ffi::c_void,
                std::ptr::null(),
            );
            let ok = !found.is_null();
            if ok {
                CertFreeCertificateContext(found);
            }
            CertCloseStore(store, 0);
            ok
        }
    }

    /// The subject of `cert` as an X.500 string, `None` when it cannot be read or is empty.
    unsafe fn subject_of(cert: *const CERT_CONTEXT) -> Option<String> {
        unsafe {
            let info = (*cert).pCertInfo;
            if info.is_null() {
                return None;
            }
            let blob = &(*info).Subject;
            let len = CertNameToStrW(
                X509_ASN_ENCODING,
                blob,
                CERT_X500_NAME_STR,
                std::ptr::null_mut(),
                0,
            );
            if len <= 1 {
                return None;
            }
            let mut buf = vec![0u16; len as usize];
            let got = CertNameToStrW(
                X509_ASN_ENCODING,
                blob,
                CERT_X500_NAME_STR,
                buf.as_mut_ptr(),
                len,
            );
            if got <= 1 {
                return None;
            }
            let text = String::from_utf16_lossy(&buf[..(got as usize - 1)]);
            (!text.is_empty()).then_some(text)
        }
    }
}

/// The piece of `path` after the last `/` or `\`.
fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .find(|part| !part.is_empty())
        .unwrap_or("")
        .to_string()
}

fn sha256_file(path: &str) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buf)? {
            0 => break,
            n => hash.update(&buf[..n]),
        }
    }
    Ok(hex::encode(hash.finalize()))
}

/// The usual version-string tables (US English with the Unicode or the Western code page, and
/// language neutral), tried first because every stored list entry was read in this order.
const PE_USUAL_TABLES: [&str; 3] = ["040904b0", "040904e4", "000004b0"];

/// The `\StringFileInfo` tables to try for one file, in order: the usual tables, then each
/// language and code page pair of the file's `\VarFileInfo\Translation`. Some files name one
/// table there and store another: Store Notepad names `000004b0` and stores `040904B0`. The
/// app (which records a list entry) and the service (which reads the running file) both use
/// this order through [`pe_strings`], so they read the same names from the same file.
pub fn pe_string_tables(translations: &[(u16, u16)]) -> Vec<String> {
    let mut tables: Vec<String> = PE_USUAL_TABLES.iter().map(|t| t.to_string()).collect();
    for (lang, cp) in translations {
        let t = format!("{lang:04x}{cp:04x}");
        if !tables.contains(&t) {
            tables.push(t);
        }
    }
    tables
}

/// One version string: the first of `tables` where `lookup` finds `key`. `lookup` gets the
/// full sub-block path (`\StringFileInfo\040904b0\OriginalFilename`).
pub fn pick_pe_string(
    tables: &[String],
    key: &str,
    mut lookup: impl FnMut(&str) -> Option<String>,
) -> Option<String> {
    tables
        .iter()
        .find_map(|t| lookup(&format!("\\StringFileInfo\\{t}\\{key}")))
}

/// The PE `OriginalFilename` and `ProductName` of `path`, `None` for each one the file does not
/// carry. The one reader for the app and the service (R43): a list entry and the running file
/// must be read the same way, or an allowed app stops matching.
#[cfg(windows)]
pub fn pe_strings(path: &str) -> (Option<String>, Option<String>) {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    let mut wide: Vec<u16> = path.encode_utf16().collect();
    wide.push(0);
    // SAFETY: `wide` is NUL-terminated.
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), std::ptr::null_mut()) };
    if size == 0 {
        return (None, None);
    }
    // u16 backing keeps the buffer 2-byte aligned for the version structs.
    let block = vec![0u16; (size as usize).div_ceil(2)];
    // SAFETY: `block` holds at least `size` bytes.
    if unsafe { GetFileVersionInfoW(wide.as_ptr(), 0, size, block.as_ptr().cast_mut().cast()) } == 0
    {
        return (None, None);
    }
    let block_end = block.as_ptr_range().end as usize;
    // One sub-block as (pointer, length in the API's units), `None` when it is absent or empty.
    let query = |sub: &str| -> Option<(*const u16, usize)> {
        let mut sub_w: Vec<u16> = sub.encode_utf16().collect();
        sub_w.push(0);
        let mut value: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: `block` is the version block filled above; `value` points into it.
        let ok =
            unsafe { VerQueryValueW(block.as_ptr().cast(), sub_w.as_ptr(), &mut value, &mut len) };
        (ok != 0 && !value.is_null() && len > 0).then_some((value as *const u16, len as usize))
    };
    let translations: Vec<(u16, u16)> = match query("\\VarFileInfo\\Translation") {
        Some((ptr, bytes)) => {
            // Each pair is 4 bytes; the walk stays inside the fetched block (RT8W-01).
            let room = block_end.saturating_sub(ptr as usize);
            let pairs = bytes.min(room) / 4;
            // SAFETY: `pairs` u16 pairs lie inside `block`, checked above.
            (0..pairs)
                .map(|i| unsafe {
                    (
                        ptr.add(2 * i).read_unaligned(),
                        ptr.add(2 * i + 1).read_unaligned(),
                    )
                })
                .collect()
        }
        None => Vec::new(),
    };
    let tables = pe_string_tables(&translations);
    let text = |sub: &str| -> Option<String> {
        let (ptr, chars) = query(sub)?;
        // A UTF-16 string inside the version block. The walk stops at the NUL, at the length
        // the API gave, and at the end of the fetched block (RT8W-01): a crafted version
        // resource with no NUL must not walk out of the buffer.
        let room = block_end.saturating_sub(ptr as usize) / 2;
        let max = chars.min(room);
        let mut n = 0usize;
        // SAFETY: `n < max` keeps every read inside `block`.
        while n < max && unsafe { *ptr.add(n) } != 0 {
            n += 1;
        }
        // SAFETY: the `n` units read above.
        Some(String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(ptr, n)
        }))
    };
    (
        pick_pe_string(&tables, "OriginalFilename", &text),
        pick_pe_string(&tables, "ProductName", &text),
    )
}
