//! Trusted time sources (R23): NTP over UDP, and the `Date` header of large HTTPS sites. `gather`
//! feeds the samples into `lockdown_core::time::combine`. This file never reads the PC clock (R25):
//! trusted UTC comes only from the network. Elapsed time comes from the caller's `mono` callback,
//! and inside `gather` from `std::time::Instant`, which is monotonic and never wall time.

#![allow(dead_code)] // used by the engine's time refresh (T19)

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use lockdown_core::time::{combine, parse_http_date, parse_ntp_reply, Anchor, Sample, SourceKind};

/// NTP servers asked on every refresh (R23: at least two).
pub const NTP_SERVERS: &[&str] = &[
    "time.google.com:123",
    "time.cloudflare.com:123",
    "0.pool.ntp.org:123",
    "time.windows.com:123",
];

/// HTTPS sites whose `Date` header is read on every refresh (R23: at least two).
pub const HTTPS_SITES: &[&str] = &[
    "https://www.google.com/",
    "https://www.cloudflare.com/",
    "https://www.microsoft.com/",
    "https://www.amazon.com/",
];

/// Ask one NTP server. Returns `None` on DNS failure, a failed send or receive (read timeout is
/// `timeout_ms`), or a reply that `parse_ntp_reply` rejects. The sample's `mono` is the time just
/// after the reply arrived; `rtt` is send to receive.
pub fn query_ntp(server: &str, mono: &dyn Fn() -> i64, timeout_ms: u64) -> Option<Sample> {
    let addr = resolve(server)?;
    // Bind a socket of the same family as the server address.
    let local: SocketAddr = if addr.is_ipv4() {
        ([0u8; 4], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(local).ok()?;
    let timeout = Some(Duration::from_millis(timeout_ms));
    socket.set_read_timeout(timeout).ok()?;
    socket.set_write_timeout(timeout).ok()?;
    let mut request = [0u8; 48];
    request[0] = 0x23; // LI 0, VN 4, mode 3 (client). The rest is zero.
    let t_send = mono();
    socket.send_to(&request, addr).ok()?;
    let mut reply = [0u8; 48];
    let (n, from) = socket.recv_from(&mut reply).ok()?;
    // Only the server we asked may answer (a stray datagram from elsewhere is not a time source).
    if from != addr {
        return None;
    }
    let t_recv = mono();
    let (utc, rtt) = parse_ntp_reply(&reply[..n], t_send, t_recv)?;
    Some(Sample {
        source: server.to_string(),
        kind: SourceKind::Ntp,
        utc,
        mono: t_recv,
        rtt,
    })
}

/// Resolve `host:port` to one socket address. Returns `None` on any failure.
/// The server's address, IPv4 first. Windows often lists IPv6 first, and many networks have no
/// IPv6 route, so taking the first answer made every NTP query fail on the laptop (lead fix).
fn resolve(server: &str) -> Option<SocketAddr> {
    let addrs: Vec<SocketAddr> = server.to_socket_addrs().ok()?.collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
}

/// Read the `Date` header of one HTTPS site. Sends HEAD first, GET when HEAD fails. The header has
/// whole seconds, so half a second is added. Returns `None` for any request failure, a missing or
/// unparsable header, or a round trip longer than `timeout_ms`.
pub fn query_https(url: &str, mono: &dyn Fn() -> i64, timeout_ms: u64) -> Option<Sample> {
    let agent = http_agent(timeout_ms);
    let t_send = mono();
    let response = match agent.head(url).call() {
        Ok(response) => response,
        Err(_) => agent.get(url).call().ok()?,
    };
    let t_recv = mono();
    let rtt = t_recv - t_send;
    if rtt > timeout_ms as i64 {
        return None;
    }
    let date = response.headers().get("date")?.to_str().ok()?;
    let utc = parse_http_date(date)?;
    Some(Sample {
        source: url.to_string(),
        kind: SourceKind::Https,
        utc: utc + 500,
        mono: t_recv,
        rtt,
    })
}

/// An agent for one HTTPS source: rustls TLS with no OpenSSL. The global timeout covers DNS, the
/// connection, TLS, and redirects.
fn http_agent(timeout_ms: u64) -> ureq::Agent {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_millis(timeout_ms)))
        .build()
        .into();
    agent
}

/// Ask every NTP server and every HTTPS site at once, in scoped threads (R23). Returns the samples
/// that answered. The caller's `mono` cannot move into the workers (`dyn Fn` is not `Send`), so it
/// is read once here; every worker rebuilds that clock from `Instant`, which is monotonic on its
/// own, and adds the offset back so all samples share the caller's monotonic scale.
pub fn gather(mono: &dyn Fn() -> i64, timeout_ms: u64) -> Vec<Sample> {
    let t0 = mono();
    let clock = Instant::now();
    let out = Mutex::new(Vec::new());
    thread::scope(|s| {
        for &server in NTP_SERVERS {
            s.spawn(|| {
                let mono = || t0 + elapsed_ms(clock);
                if let Some(sample) = query_ntp(server, &mono, timeout_ms) {
                    push(&out, sample);
                }
            });
        }
        for &url in HTTPS_SITES {
            s.spawn(|| {
                let mono = || t0 + elapsed_ms(clock);
                if let Some(sample) = query_https(url, &mono, timeout_ms) {
                    push(&out, sample);
                }
            });
        }
    });
    out.into_inner().unwrap_or_default()
}

/// Milliseconds since `clock`, rounded to the nearest ms.
fn elapsed_ms(clock: Instant) -> i64 {
    ((clock.elapsed().as_micros() + 500) / 1_000) as i64
}

/// Store one successful sample; a poisoned mutex loses the sample, never fails the refresh.
fn push(out: &Mutex<Vec<Sample>>, sample: Sample) {
    if let Ok(mut out) = out.lock() {
        out.push(sample);
    }
}

/// One refresh (R23): ask every source with a 3 s timeout, then keep the survivors as an anchor (R24).
pub fn refresh(mono: &dyn Fn() -> i64, boot_id: &str) -> Option<Anchor> {
    let samples = gather(mono, 3000);
    combine(&samples, mono(), boot_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A test clock: 10 ms more on every call.
    fn step_clock() -> impl Fn() -> i64 {
        let ms = Cell::new(0);
        move || {
            ms.set(ms.get() + 10);
            ms.get()
        }
    }

    /// UTC ms as a 32.32 NTP timestamp (same shape as the core tests use).
    fn ntp_ts(utc_ms: i64) -> [u8; 8] {
        let secs = (utc_ms.div_euclid(1000) + 2_208_988_800) as u64;
        let frac = (utc_ms.rem_euclid(1000) as u64 * (1u64 << 32)) / 1000;
        ((secs << 32) | frac).to_be_bytes()
    }

    /// One 48-byte NTP reply with the given stratum and t2 == t3 at a fixed instant.
    fn fake_reply(stratum: u8) -> [u8; 48] {
        let mut reply = [0u8; 48];
        reply[0] = 0x24; // LI 0, VN 4, mode 4 (server).
        reply[1] = stratum;
        let ts = ntp_ts(1_700_000_000_000);
        reply[32..40].copy_from_slice(&ts);
        reply[40..48].copy_from_slice(&ts);
        reply
    }

    /// Run `f` against a one-shot fake NTP server on 127.0.0.1 that answers with `reply`.
    fn with_fake_ntp(reply: [u8; 48], f: impl FnOnce(&str)) {
        thread::scope(|s| {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind fake server");
            let port = socket.local_addr().expect("local addr").port();
            s.spawn(move || {
                let mut buf = [0u8; 64];
                if let Ok((_, from)) = socket.recv_from(&mut buf) {
                    let _ = socket.send_to(&reply, from);
                }
            });
            f(&format!("127.0.0.1:{port}"));
        });
    }

    /// R23 live: on a machine with internet, gather must bring back at least 2 NTP and 2 HTTPS
    /// samples (one site failing is fine, the counts must hold), and they must give an anchor.
    #[test]
    fn r23_trusted_time_sources_live() {
        let t0 = Instant::now();
        let mono = move || t0.elapsed().as_millis() as i64;
        let samples = gather(&mono, 3000);
        let ntp = samples.iter().filter(|s| s.kind == SourceKind::Ntp).count();
        let https = samples
            .iter()
            .filter(|s| s.kind == SourceKind::Https)
            .count();
        assert!(
            ntp >= 2,
            "NTP answers: {ntp} of {} servers",
            NTP_SERVERS.len()
        );
        assert!(
            https >= 2,
            "HTTPS answers: {https} of {} sites",
            HTTPS_SITES.len()
        );
        assert!(
            refresh(&mono, "live-boot").is_some(),
            "good samples must give an anchor"
        );
    }

    /// R23: a fake server with a crafted packet gives the expected utc. The test clock steps 10 ms
    /// per call, so rtt is 10; with t2 == t3 the server spent no time, so utc = t3 + rtt / 2.
    #[test]
    fn r23_ntp_fake_server_crafted_utc() {
        with_fake_ntp(fake_reply(1), |addr| {
            let mono = step_clock();
            let sample = query_ntp(addr, &mono, 2000).expect("fake server answers");
            assert_eq!(sample.utc, 1_700_000_000_005);
            assert_eq!(sample.rtt, 10);
            assert_eq!(sample.kind, SourceKind::Ntp);
            assert_eq!(sample.source, addr);
        });
    }

    /// R23: stratum 0 means the server is not synced; the answer must be `None`.
    #[test]
    fn r23_ntp_stratum_zero_gives_none() {
        with_fake_ntp(fake_reply(0), |addr| {
            let mono = step_clock();
            assert!(query_ntp(addr, &mono, 2000).is_none());
        });
    }

    /// R23: a closed local port gives `None` inside the timeout (a refused datagram answers at
    /// once, a dropped one falls back to the read timeout).
    #[test]
    fn r23_ntp_closed_port_none_in_timeout() {
        let port = {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind closed port");
            socket.local_addr().expect("local addr").port()
        };
        let t0 = Instant::now();
        let mono = move || t0.elapsed().as_millis() as i64;
        assert!(query_ntp(&format!("127.0.0.1:{port}"), &mono, 2000).is_none());
        assert!(t0.elapsed() < Duration::from_millis(4_000));
    }

    /// R52 regression (lead review): `localhost` lists ::1 first on Windows; the query must still
    /// reach a fake server that listens on 127.0.0.1 only.
    #[test]
    fn r52_ntp_prefers_ipv4_address() {
        with_fake_ntp(fake_reply(1), |addr| {
            let port = addr.rsplit(':').next().expect("port");
            let mono = step_clock();
            assert!(query_ntp(&format!("localhost:{port}"), &mono, 2000).is_some());
        });
    }
}
