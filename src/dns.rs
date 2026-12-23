// SPDX-License-Identifier: Apache-2.0

//! Optional stub DNS listener.
//!
//! When `NSNCD_DNS_LISTEN` is set, nsncd also serves plain DNS over UDP and
//! TCP on that address. Every answer is obtained from systemd-resolved via
//! the `io.systemd.Resolve` Varlink interface, restricted to the interface
//! given by `SYSTEMD_NSS_RESOLVE_INTERFACE` (if set). This lets non-glibc
//! programs (musl, static Go/Rust, ...) which never talk to the nscd socket
//! still end up at the same per-interface resolution path as glibc programs.

use std::convert::TryFrom;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use slog::{debug, error, o, Logger};

use crate::config::Config;
use crate::resolved;
use crate::work_group::WorkGroup;

const QTYPE_A: u16 = 1;
const QTYPE_PTR: u16 = 12;
const QTYPE_AAAA: u16 = 28;
const QTYPE_CNAME: u16 = 5;
const CLASS_IN: u16 = 1;

const RCODE_NOERROR: u8 = 0;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NOTIMP: u8 = 4;

/// TTL for records synthesized out of the Varlink API (which does not expose
/// the real TTL for hostname lookups). Records of other types keep the TTL
/// that resolved returns, as they are passed through in wire format.
const SYNTHETIC_TTL: u32 = 30;

const MAX_UDP_RESPONSE: usize = 512;

struct Question {
    id: u16,
    rd: bool,
    /// Raw question section as received, echoed back in the response.
    raw_question: Vec<u8>,
    /// Wire-encoded QNAME, used as the owner name of resource records.
    qname_wire: Vec<u8>,
    qname: String,
    qtype: u16,
    qclass: u16,
}

fn parse_question(buf: &[u8]) -> Option<Question> {
    if buf.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if flags & 0x8000 != 0 || qdcount != 1 {
        return None;
    }

    let qname_start = 12;
    let mut pos = qname_start;
    let mut labels = Vec::new();
    loop {
        let len = *buf.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        let label = buf.get(pos..pos + len)?;
        labels.push(String::from_utf8_lossy(label).to_lowercase());
        pos += len;
    }
    let qname_end = pos;
    let qtype = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*buf.get(pos + 2)?, *buf.get(pos + 3)?]);
    pos += 4;

    Some(Question {
        id,
        rd: flags & 0x0100 != 0,
        raw_question: buf[qname_start..pos].to_vec(),
        qname_wire: buf[qname_start..qname_end].to_vec(),
        qname: labels.join("."),
        qtype,
        qclass,
    })
}

fn encode_name(name: &str) -> Option<Vec<u8>> {
    let trimmed = name.trim_end_matches('.');
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return None;
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    if out.len() > 255 {
        return None;
    }
    Some(out)
}

fn make_rr(name_wire: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name_wire.len() + 10 + rdata.len());
    out.extend_from_slice(name_wire);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn build_response(q: &Question, answers: &[Vec<u8>], rcode: u8) -> Vec<u8> {
    let mut flags: u16 = 0x8000 | 0x0080 | (rcode as u16 & 0x000f);
    if q.rd {
        flags |= 0x0100;
    }
    let mut out = Vec::with_capacity(12 + q.raw_question.len());
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len().min(u16::MAX as usize) as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&q.raw_question);
    for answer in answers {
        out.extend_from_slice(answer);
    }
    out
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(input).ok()
}

/// Map a Varlink error reply onto a DNS response code. Returns `None` if
/// the error does not carry a meaningful DNS status.
fn error_rcode(err: &varlink::Error) -> Option<u8> {
    match err.kind() {
        varlink::ErrorKind::VarlinkErrorReply(reply) => match reply.error.as_deref() {
            Some("io.systemd.Resolve.NoSuchResourceRecord") => Some(RCODE_NOERROR),
            Some("io.systemd.Resolve.DNSError") => reply
                .parameters
                .as_ref()
                .and_then(|p| p.get("rcode"))
                .and_then(|r| r.as_u64())
                .and_then(|r| u8::try_from(r).ok())
                .filter(|r| *r <= 15),
            _ => None,
        },
        _ => None,
    }
}

/// Parse the name of a reverse lookup (`in-addr.arpa` or `ip6.arpa`) into
/// the address family and the raw address bytes.
fn parse_reverse_name(name: &str) -> Option<(i32, Vec<u8>)> {
    let lower = name.to_ascii_lowercase();
    if let Some(prefix) = lower.strip_suffix(".in-addr.arpa") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        let mut bytes = Vec::with_capacity(4);
        for part in parts.iter().rev() {
            bytes.push(part.parse::<u8>().ok()?);
        }
        return Some((2, bytes));
    }
    if let Some(prefix) = lower.strip_suffix(".ip6.arpa") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() != 32 {
            return None;
        }
        let mut hex = String::with_capacity(32);
        for part in parts.iter().rev() {
            if part.len() != 1 || !part.chars().next()?.is_ascii_hexdigit() {
                return None;
            }
            hex.push_str(part);
        }
        let mut bytes = Vec::with_capacity(16);
        for i in (0..32).step_by(2) {
            bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
        }
        return Some((10, bytes));
    }
    None
}

fn lookup_hostname(log: &Logger, ifindex: Option<u32>, q: &Question) -> (Vec<Vec<u8>>, u8) {
    let family: i32 = if q.qtype == QTYPE_A { 2 } else { 10 };
    let reply = match resolved::resolve_hostname(ifindex, &q.qname, family) {
        Ok(reply) => reply,
        Err(err) => {
            if let Some(rcode) = error_rcode(&err) {
                return (Vec::new(), rcode);
            }
            error!(log, "resolving hostname failed"; "name" => &q.qname, "err" => %err);
            return (Vec::new(), RCODE_SERVFAIL);
        }
    };

    let mut answers = Vec::new();
    let mut owner_wire = q.qname_wire.clone();
    if !reply.name.eq_ignore_ascii_case(&q.qname) {
        if let Some(cname_wire) = encode_name(&reply.name) {
            answers.push(make_rr(
                &q.qname_wire,
                QTYPE_CNAME,
                SYNTHETIC_TTL,
                &cname_wire,
            ));
            owner_wire = cname_wire;
        }
    }

    for address in reply.addresses {
        if address.family != family {
            continue;
        }
        if (family == 2 && address.address.len() != 4)
            || (family == 10 && address.address.len() != 16)
        {
            continue;
        }
        answers.push(make_rr(
            &owner_wire,
            q.qtype,
            SYNTHETIC_TTL,
            &address.address,
        ));
    }

    (answers, RCODE_NOERROR)
}

fn lookup_address(log: &Logger, ifindex: Option<u32>, q: &Question) -> (Vec<Vec<u8>>, u8) {
    let (family, bytes) = match parse_reverse_name(&q.qname) {
        Some(parsed) => parsed,
        None => return (Vec::new(), RCODE_NOERROR),
    };
    let reply = match resolved::resolve_address(ifindex, family, bytes) {
        Ok(reply) => reply,
        Err(err) => {
            if let Some(rcode) = error_rcode(&err) {
                return (Vec::new(), rcode);
            }
            error!(log, "resolving address failed"; "name" => &q.qname, "err" => %err);
            return (Vec::new(), RCODE_SERVFAIL);
        }
    };

    let mut answers = Vec::new();
    for name in reply.names {
        if let Some(rdata) = encode_name(&name.name) {
            answers.push(make_rr(&q.qname_wire, QTYPE_PTR, SYNTHETIC_TTL, &rdata));
        }
    }
    (answers, RCODE_NOERROR)
}

fn lookup_record(log: &Logger, ifindex: Option<u32>, q: &Question) -> (Vec<Vec<u8>>, u8) {
    let reply = match resolved::resolve_record(ifindex, &q.qname, q.qclass, q.qtype) {
        Ok(reply) => reply,
        Err(err) => {
            if let Some(rcode) = error_rcode(&err) {
                return (Vec::new(), rcode);
            }
            error!(log, "resolving record failed"; "name" => &q.qname, "qtype" => q.qtype, "err" => %err);
            return (Vec::new(), RCODE_SERVFAIL);
        }
    };

    let mut answers = Vec::new();
    for record in reply.rrs {
        if let Some(raw) = decode_base64(&record.raw) {
            answers.push(raw);
        }
    }
    (answers, RCODE_NOERROR)
}

/// Resolve an interface name or index (as accepted by
/// `SYSTEMD_NSS_RESOLVE_INTERFACE`) into an interface index.
pub(crate) fn resolve_ifindex(interface: &str) -> Option<u32> {
    if let Ok(index) = interface.parse::<u32>() {
        return if index > 0 { Some(index) } else { None };
    }
    let name = std::ffi::CString::new(interface).ok()?;
    // SAFETY: `name` is a NUL-terminated C string.
    let index = unsafe { nix::libc::if_nametoindex(name.as_ptr()) };
    if index > 0 {
        Some(index)
    } else {
        None
    }
}

/// Handle one DNS query. Returns `None` if the packet is not a valid query.
fn handle_query(log: &Logger, config: &Config, buf: &[u8], is_tcp: bool) -> Option<Vec<u8>> {
    let q = parse_question(buf)?;
    if q.qclass != CLASS_IN {
        return Some(build_response(&q, &[], RCODE_NOTIMP));
    }

    let ifindex = match &config.dns_interface {
        None => None,
        Some(interface) => match resolve_ifindex(interface) {
            Some(index) => Some(index),
            None => {
                error!(log, "unknown interface in SYSTEMD_NSS_RESOLVE_INTERFACE"; "interface" => interface);
                return Some(build_response(&q, &[], RCODE_SERVFAIL));
            }
        },
    };

    let (answers, rcode) = match q.qtype {
        QTYPE_A | QTYPE_AAAA => lookup_hostname(log, ifindex, &q),
        QTYPE_PTR => lookup_address(log, ifindex, &q),
        _ => lookup_record(log, ifindex, &q),
    };

    let mut response = build_response(&q, &answers, rcode);
    if !is_tcp && response.len() > MAX_UDP_RESPONSE {
        // Truncate: keep header and question, set the TC bit, and let the
        // client retry over TCP.
        response.truncate(12 + q.raw_question.len());
        let flags = u16::from_be_bytes([response[2], response[3]]) | 0x0200;
        response[2..4].copy_from_slice(&flags.to_be_bytes());
        response[6..8].copy_from_slice(&0u16.to_be_bytes());
    }
    Some(response)
}

fn handle_tcp(log: &Logger, config: &Config, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    loop {
        let mut len_buf = [0u8; 2];
        if std::io::Read::read_exact(&mut stream, &mut len_buf).is_err() {
            break;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        if std::io::Read::read_exact(&mut stream, &mut buf).is_err() {
            break;
        }
        let response = match handle_query(log, config, &buf, true) {
            Some(response) => response,
            None => break,
        };
        let resp_len = (response.len().min(u16::MAX as usize) as u16).to_be_bytes();
        use std::io::Write;
        if stream.write_all(&resp_len).is_err() || stream.write_all(&response).is_err() {
            break;
        }
    }
}

/// Spawn the UDP and TCP DNS listeners described by `config.dns_listen`.
pub fn spawn(wg: &mut WorkGroup, log: &Logger, config: &Config) -> Result<()> {
    let listen = match config.dns_listen {
        Some(listen) => listen,
        None => return Ok(()),
    };

    let udp = UdpSocket::bind(listen)
        .with_context(|| format!("binding UDP DNS stub listener on {}", listen))?;
    let tcp = TcpListener::bind(listen)
        .with_context(|| format!("binding TCP DNS stub listener on {}", listen))?;

    spawn_udp(wg, log, config, udp);
    spawn_tcp(wg, log, config, tcp);
    Ok(())
}

fn spawn_udp(wg: &mut WorkGroup, log: &Logger, config: &Config, udp: UdpSocket) {
    let log = log.new(o!("thread" => "dns-udp"));
    let config = config.clone();

    wg.add(move |ctx| {
        let (tx, rx) = crossbeam_channel::bounded::<(Vec<u8>, SocketAddr)>(0);

        for worker_id in 0..config.worker_count {
            let rx = rx.clone();
            let config = config.clone();
            let log = log.new(o!("thread" => format!("dns-udp-worker_{}", worker_id)));
            let socket = match udp.try_clone() {
                Ok(socket) => socket,
                Err(err) => {
                    error!(log, "cloning UDP socket"; "err" => %err);
                    return;
                }
            };
            std::thread::spawn(move || {
                while let Ok((buf, peer)) = rx.recv() {
                    if let Some(response) = handle_query(&log, &config, &buf, false) {
                        if let Err(err) = socket.send_to(&response, peer) {
                            debug!(log, "sending UDP response"; "err" => %err);
                        }
                    }
                }
            });
        }

        let mut buf = [0u8; 4096];
        loop {
            if ctx.is_shutdown() {
                break;
            }
            match udp.recv_from(&mut buf) {
                Ok((len, peer)) => {
                    if tx.send((buf[..len].to_vec(), peer)).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    error!(log, "receiving UDP datagram"; "err" => %err);
                    break;
                }
            }
        }
    });
}

fn spawn_tcp(wg: &mut WorkGroup, log: &Logger, config: &Config, tcp: TcpListener) {
    let log = log.new(o!("thread" => "dns-tcp"));
    let config = config.clone();

    wg.add(move |ctx| {
        for stream in tcp.incoming() {
            if ctx.is_shutdown() {
                break;
            }
            match stream {
                Ok(stream) => {
                    let log = log.clone();
                    let config = config.clone();
                    std::thread::spawn(move || handle_tcp(&log, &config, stream));
                }
                Err(err) => {
                    error!(log, "accepting TCP connection"; "err" => %err);
                    break;
                }
            }
        }
    });
}

#[cfg(test)]
mod test {
    use super::*;

    fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&encode_name(name).unwrap());
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&CLASS_IN.to_be_bytes());
        buf
    }

    #[test]
    fn parse_simple_query() {
        let query = build_query(0x1234, "Example.COM", QTYPE_A);
        let q = parse_question(&query).unwrap();
        assert_eq!(q.id, 0x1234);
        assert!(q.rd);
        assert_eq!(q.qname, "example.com");
        assert_eq!(q.qtype, QTYPE_A);
        assert_eq!(q.qclass, CLASS_IN);
    }

    #[test]
    fn parse_rejects_response() {
        let mut query = build_query(1, "example.com", QTYPE_A);
        query[2] |= 0x80;
        assert!(parse_question(&query).is_none());
    }

    #[test]
    fn name_encoding_roundtrip() {
        let wire = encode_name("example.com").unwrap();
        assert_eq!(wire, b"\x07example\x03com\x00");
        assert_eq!(encode_name("example.com.").unwrap(), wire);
        assert_eq!(encode_name(".").unwrap(), b"\x00");
    }

    #[test]
    fn reverse_names() {
        assert_eq!(
            parse_reverse_name("4.3.2.1.in-addr.arpa"),
            Some((2, vec![1, 2, 3, 4]))
        );
        let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
        let (family, bytes) = parse_reverse_name(v6).unwrap();
        assert_eq!(family, 10);
        assert_eq!(
            bytes,
            vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]
        );
        assert!(parse_reverse_name("example.com").is_none());
    }

    #[test]
    fn response_header() {
        let query = build_query(0x4242, "example.com", QTYPE_A);
        let q = parse_question(&query).unwrap();
        let rr = make_rr(&q.qname_wire, QTYPE_A, 30, &[1, 2, 3, 4]);
        let response = build_response(&q, &[rr], RCODE_NOERROR);
        assert_eq!(&response[0..2], &[0x42, 0x42]);
        assert_eq!(response[2], 0x81); // QR + RD
        assert_eq!(response[3], 0x80); // RA
        assert_eq!(&response[6..8], &[0, 1]); // ancount = 1
        assert_eq!(
            &response[12..12 + q.raw_question.len()],
            &q.raw_question[..]
        );
    }

    use std::sync::atomic::{AtomicUsize, Ordering};

    static MOCK_ID: AtomicUsize = AtomicUsize::new(0);

    /// Start a one-shot Varlink server answering `reply` and return its
    /// socket path plus a handle yielding the request it received.
    fn mock_varlink(
        reply: serde_json::Value,
    ) -> (String, std::thread::JoinHandle<serde_json::Value>) {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let path = std::env::temp_dir().join(format!(
            "nsncd-dns-test-{}-{}.sock",
            std::process::id(),
            MOCK_ID.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let path_for_thread = path.clone();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                if stream.read_exact(&mut byte).is_err() || byte[0] == 0 {
                    break;
                }
                buf.push(byte[0]);
            }
            let request: serde_json::Value = serde_json::from_slice(&buf).unwrap();
            let mut out = serde_json::to_vec(&reply).unwrap();
            out.push(0);
            stream.write_all(&out).unwrap();
            let _ = std::fs::remove_file(&path_for_thread);
            request
        });
        (path.to_string_lossy().into_owned(), handle)
    }

    fn test_config() -> Config {
        Config {
            dns_interface: Some("7".to_string()),
            ..Config::default()
        }
    }

    fn test_log() -> Logger {
        Logger::root(slog::Discard, o!())
    }

    #[test]
    fn hostname_lookup_answers_a() {
        let (path, handle) = mock_varlink(serde_json::json!({
            "parameters": {
                "addresses": [{ "ifindex": 7, "family": 2, "address": [192, 0, 2, 1] }],
                "name": "example.com",
                "flags": 0,
            }
        }));

        let config = test_config();
        resolved::set_test_path(Some(path));
        let query = build_query(0x4242, "example.com", QTYPE_A);
        let response = handle_query(&test_log(), &config, &query, false).unwrap();

        let request = handle.join().unwrap();
        assert_eq!(request["method"], "io.systemd.Resolve.ResolveHostname");
        assert_eq!(request["parameters"]["name"], "example.com");
        assert_eq!(request["parameters"]["ifindex"], 7);
        assert_eq!(request["parameters"]["family"], 2);

        assert_eq!(&response[0..2], &[0x42, 0x42]);
        assert_eq!(&response[6..8], &[0, 1]); // one answer
        let answer = &response[12 + parse_question(&query).unwrap().raw_question.len()..];
        let q = parse_question(&query).unwrap();
        assert_eq!(&answer[..q.qname_wire.len()], &q.qname_wire[..]);
        assert_eq!(&answer[q.qname_wire.len()..q.qname_wire.len() + 2], &[0, 1]);
        let rdata_start = q.qname_wire.len() + 10;
        assert_eq!(&answer[rdata_start..rdata_start + 4], &[192, 0, 2, 1]);
    }

    #[test]
    fn hostname_lookup_not_found() {
        let (path, handle) = mock_varlink(serde_json::json!({
            "error": "io.systemd.Resolve.NoSuchResourceRecord"
        }));

        let config = test_config();
        resolved::set_test_path(Some(path));
        let query = build_query(1, "nonexistent.example.com", QTYPE_AAAA);
        let response = handle_query(&test_log(), &config, &query, false).unwrap();
        let _ = handle.join().unwrap();

        assert_eq!(&response[6..8], &[0, 0]); // no answers
        assert_eq!(response[3] & 0x0f, RCODE_NOERROR);
    }

    #[test]
    fn hostname_lookup_dns_error_rcode() {
        let (path, handle) = mock_varlink(serde_json::json!({
            "error": "io.systemd.Resolve.DNSError",
            "parameters": { "rcode": 3 },
        }));

        let config = test_config();
        resolved::set_test_path(Some(path));
        let query = build_query(1, "nxdomain.example.com", QTYPE_A);
        let response = handle_query(&test_log(), &config, &query, false).unwrap();
        let _ = handle.join().unwrap();

        assert_eq!(&response[6..8], &[0, 0]); // no answers
        assert_eq!(response[3] & 0x0f, 3); // NXDOMAIN
    }

    #[test]
    fn record_lookup_passes_through_raw_rr() {
        // A TXT record in wire format: example.com. IN TXT 60 "hello"
        let mut rr = Vec::new();
        rr.extend_from_slice(&encode_name("example.com").unwrap());
        rr.extend_from_slice(&16u16.to_be_bytes());
        rr.extend_from_slice(&CLASS_IN.to_be_bytes());
        rr.extend_from_slice(&60u32.to_be_bytes());
        rr.extend_from_slice(&6u16.to_be_bytes());
        rr.extend_from_slice(b"\x05hello");
        let raw = base64::engine::general_purpose::STANDARD.encode(&rr);

        let (path, handle) = mock_varlink(serde_json::json!({
            "parameters": { "rrs": [{ "raw": raw }], "flags": 0 }
        }));

        let config = test_config();
        resolved::set_test_path(Some(path));
        let query = build_query(2, "example.com", 16);
        let response = handle_query(&test_log(), &config, &query, false).unwrap();

        let request = handle.join().unwrap();
        assert_eq!(request["method"], "io.systemd.Resolve.ResolveRecord");
        assert_eq!(request["parameters"]["type"], 16);
        assert_eq!(request["parameters"]["ifindex"], 7);

        let q = parse_question(&query).unwrap();
        let answer = &response[12 + q.raw_question.len()..];
        assert_eq!(answer, &rr[..]);
    }
}
