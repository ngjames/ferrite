// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2026 James Ng

//! Cross-platform **Send to TV** peer discovery, local file HTTP Range streamer,
//! and browser drag-and-drop transfer portal (`:8765`), shared by macOS, iOS, tvOS,
//! Android/Android TV, Windows, and Linux.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::http_client::{execute_http_request, HttpRequestSpec};
use crate::json::{parse_json, push_json_opt_str, push_json_str};
use crate::store::CatalogStore;

pub const SEND_TO_TV_DEFAULT_PORT: u16 = 8765;
pub const SEND_TO_TV_DISCOVERY_PORT: u16 = 8766;

const SESSION_COOKIE_NAME: &str = "ferrite_session";
const PAIR_MAX_FAILURES: u32 = 5;
const PAIR_FAILURE_WINDOW: Duration = Duration::from_secs(300);
const MAX_PAIRED_SESSIONS: usize = 64;

/// Pairing/session state shared by every portal connection thread.
struct PairingState {
    /// Six-digit code displayed on the TV that a browser must enter before the portal unlocks.
    code: String,
    /// Active paired browser session tokens (also used as the per-session CSRF token).
    sessions: Vec<String>,
    /// Recent failed pairing attempts per client IP: (failure count, first failure time).
    failures: HashMap<IpAddr, (u32, Instant)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendToTvPeer {
    pub id: String,
    pub name: String,
    pub endpoint_url: String,
    pub platform: String,
}

impl SendToTvPeer {
    pub fn to_json(&self, out: &mut String) {
        out.push_str("{\"id\":");
        push_json_str(out, &self.id);
        out.push_str(",\"name\":");
        push_json_str(out, &self.name);
        out.push_str(",\"endpointUrl\":");
        push_json_str(out, &self.endpoint_url);
        out.push_str(",\"platform\":");
        push_json_str(out, &self.platform);
        out.push('}');
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendToTvCommand {
    pub kind: String, // "play_url" | "reload_catalog" | "reload_library" | "restore_backup" | "toast"
    pub url: Option<String>,
    pub title: Option<String>,
    pub subtitle_url: Option<String>,
    pub position_ms: i64,
    pub message: Option<String>,
}

impl SendToTvCommand {
    pub fn to_json(&self, out: &mut String) {
        out.push_str("{\"kind\":");
        push_json_str(out, &self.kind);
        out.push_str(",\"url\":");
        push_json_opt_str(out, self.url.as_deref());
        out.push_str(",\"title\":");
        push_json_opt_str(out, self.title.as_deref());
        out.push_str(",\"subtitleUrl\":");
        push_json_opt_str(out, self.subtitle_url.as_deref());
        out.push_str(",\"positionMs\":");
        out.push_str(&self.position_ms.to_string());
        out.push_str(",\"message\":");
        push_json_opt_str(out, self.message.as_deref());
        out.push('}');
    }
}

pub struct SendToTvServer {
    stop_flag: Arc<AtomicBool>,
    actual_port: u16,
    pairing_code: String,
    commands: Arc<Mutex<VecDeque<SendToTvCommand>>>,
    shared_files: Arc<Mutex<HashMap<String, PathBuf>>>,
    http_thread: Option<JoinHandle<()>>,
    udp_thread: Option<JoinHandle<()>>,
}

impl SendToTvServer {
    pub fn start(
        store: Arc<Mutex<CatalogStore>>,
        port: u16,
        inbox_dir: PathBuf,
        device_name: String,
    ) -> Result<Self, String> {
        let _ = std::fs::create_dir_all(&inbox_dir);
        let listener = TcpListener::bind(("0.0.0.0", port))
            .or_else(|_| TcpListener::bind(("0.0.0.0", 0)))
            .map_err(|e| format!("Send-to-TV bind failed: {}", e))?;
        let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        let _ = listener.set_nonblocking(true);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let commands = Arc::new(Mutex::new(VecDeque::new()));
        let shared_files = Arc::new(Mutex::new(HashMap::new()));
        let active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pairing_code = generate_pairing_code();
        let pairing = Arc::new(Mutex::new(PairingState {
            code: pairing_code.clone(),
            sessions: Vec::new(),
            failures: HashMap::new(),
        }));
        const MAX_SEND_TO_TV_CONNS: usize = 16;

        let sf_http = stop_flag.clone();
        let cmd_http = commands.clone();
        let files_http = shared_files.clone();
        let inbox_http = inbox_dir.clone();
        let store_http = store.clone();
        let conns_http = active_conns.clone();
        let pairing_http = pairing.clone();

        let http_thread = thread::Builder::new()
            .name("ferrite-send-to-tv-http".to_string())
            .spawn(move || {
                while !sf_http.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let prev = conns_http.fetch_add(1, Ordering::AcqRel);
                            if prev >= MAX_SEND_TO_TV_CONNS {
                                conns_http.fetch_sub(1, Ordering::AcqRel);
                                drop(stream);
                                continue;
                            }
                            let s_store = store_http.clone();
                            let s_cmd = cmd_http.clone();
                            let s_files = files_http.clone();
                            let s_inbox = inbox_http.clone();
                            let s_conns = conns_http.clone();
                            let s_pairing = pairing_http.clone();
                            let peer_ip = peer.ip();
                            if thread::Builder::new()
                                .name("ferrite-send-to-tv-conn".to_string())
                                .spawn(move || {
                                    let _ = handle_client(
                                        stream,
                                        peer_ip,
                                        s_store,
                                        s_cmd,
                                        s_files,
                                        &s_inbox,
                                        &s_pairing,
                                    );
                                    s_conns.fetch_sub(1, Ordering::AcqRel);
                                })
                                .is_err()
                            {
                                conns_http.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(60));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            })
            .map_err(|e| format!("Failed spawning Send-to-TV HTTP thread: {}", e))?;

        let sf_udp = stop_flag.clone();
        let udp_thread = thread::Builder::new()
            .name("ferrite-send-to-tv-udp".to_string())
            .spawn(move || {
                let Ok(sock) = UdpSocket::bind(("0.0.0.0", SEND_TO_TV_DISCOVERY_PORT)) else {
                    return;
                };
                let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                let mut buf = [0u8; 512];
                while !sf_udp.load(Ordering::Relaxed) {
                    if let Ok((n, src)) = sock.recv_from(&mut buf) {
                        if buf[..n].starts_with(b"FERRITE_DISCOVER_V1") {
                            let reply = format!(
                                "{{\"id\":\"ferrite-{}\",\"name\":{},\"port\":{},\"platform\":{}}}",
                                actual_port,
                                json_quote(&device_name),
                                actual_port,
                                json_quote(std::env::consts::OS)
                            );
                            let _ = sock.send_to(reply.as_bytes(), src);
                        }
                    }
                }
            })
            .ok();

        Ok(Self {
            stop_flag,
            actual_port,
            pairing_code,
            commands,
            shared_files,
            http_thread: Some(http_thread),
            udp_thread,
        })
    }

    pub fn port(&self) -> u16 {
        self.actual_port
    }

    /// Six-digit pairing code a browser must enter on the portal before any state-changing API
    /// call is accepted. Show this on the TV so only someone with local access can pair.
    pub fn pairing_code(&self) -> &str {
        &self.pairing_code
    }

    pub fn register_local_file_for_streaming(&self, file_path: &Path) -> String {
        let token = generate_random_hex_token();
        if let Ok(mut g) = self.shared_files.lock() {
            if g.len() >= 128 {
                if let Some(first_key) = g.keys().next().cloned() {
                    g.remove(&first_key);
                }
            }
            g.insert(token.clone(), file_path.to_path_buf());
        }
        format!("/stream/{}", token)
    }

    pub fn poll_commands(&self) -> Vec<SendToTvCommand> {
        let Ok(mut q) = self.commands.lock() else {
            return Vec::new();
        };
        q.drain(..).collect()
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = self.http_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.udp_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for SendToTvServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Discovers other Ferrite TV/Desktop/Mobile instances on the LAN via UDP broadcast.
pub fn discover_ferrite_peers(timeout_ms: u32) -> Vec<SendToTvPeer> {
    let mut peers = Vec::new();
    let Ok(sock) = UdpSocket::bind(("0.0.0.0", 0)) else {
        return peers;
    };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms.clamp(200, 3_000) as u64)));
    let _ = sock.send_to(
        b"FERRITE_DISCOVER_V1",
        ("255.255.255.255", SEND_TO_TV_DISCOVERY_PORT),
    );
    let deadline = SystemTime::now() + Duration::from_millis(timeout_ms.clamp(200, 3_000) as u64);
    let mut buf = [0u8; 1024];
    while SystemTime::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                let txt = String::from_utf8_lossy(&buf[..n]);
                if let Ok(val) = parse_json(&txt) {
                    if let Some(obj) = val.as_object() {
                        let port = obj.get("port").and_then(|v| v.as_flexible_i64()).unwrap_or(8765) as u16;
                        let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("Ferrite TV").to_string();
                        let platform = obj.get("platform").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
                        let ep = format!("http://{}:{}", src.ip(), port);
                        if !peers.iter().any(|p: &SendToTvPeer| p.endpoint_url == ep) {
                            peers.push(SendToTvPeer {
                                id: format!("peer-{}:{}", src.ip(), port),
                                name,
                                endpoint_url: ep,
                                platform,
                            });
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    peers
}

const MAX_SEND_TO_TV_COMMANDS: usize = 256;

fn push_bounded_command(commands: &Mutex<VecDeque<SendToTvCommand>>, cmd: SendToTvCommand) {
    if let Ok(mut q) = commands.lock() {
        while q.len() >= MAX_SEND_TO_TV_COMMANDS {
            q.pop_front();
        }
        q.push_back(cmd);
    }
}

/// Pushes a stream/media item, playlist, or backup payload directly to a target Ferrite TV peer.
///
/// Prefer [`push_payload_to_tv_with_code`]: the target portal requires the six-digit pairing
/// code shown on the TV before it accepts state-changing requests.
pub fn push_payload_to_tv(
    store: &CatalogStore,
    target_endpoint: &str,
    payload_json: &str,
) -> Result<String, String> {
    push_payload_to_tv_with_code(store, target_endpoint, payload_json, None)
}

/// Pushes a payload to a target Ferrite TV peer, pairing with its six-digit on-screen code first.
pub fn push_payload_to_tv_with_code(
    store: &CatalogStore,
    target_endpoint: &str,
    payload_json: &str,
    pairing_code: Option<&str>,
) -> Result<String, String> {
    let base = target_endpoint.trim().trim_end_matches('/');
    let _parsed = crate::network::ParsedHttpUrl::parse(base)?;
    let policy = store.get_settings().map_err(|e| e.to_string())?.network_policy();

    let mut csrf_token: Option<String> = None;
    let mut session_token: Option<String> = None;

    if let Some(code) = pairing_code.map(str::trim).filter(|c| !c.is_empty()) {
        let pair_body = format!("{{\"code\":{}}}", json_quote(code));
        let pair_req = HttpRequestSpec {
            method: "POST".to_string(),
            url: format!("{}/api/pair", base),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: pair_body.into_bytes(),
            timeout_ms: 6_000,
        };
        let pair_resp = execute_http_request(&pair_req, &policy)?;
        if pair_resp.is_success() {
            let set_cookie = pair_resp.header("set-cookie").unwrap_or("");
            session_token = extract_cookie_value(set_cookie, SESSION_COOKIE_NAME);
            if let Ok(val) = parse_json(&pair_resp.text_utf8()) {
                if let Some(obj) = val.as_object() {
                    csrf_token = obj.get("csrf").and_then(|v| v.as_str()).map(str::to_string);
                }
            }
            if session_token.is_none() {
                session_token = csrf_token.clone();
            }
        } else if pair_resp.status == 403 || pair_resp.status == 429 {
            return Err(
                "Target TV rejected the pairing code (check the 6-digit code shown on the TV)"
                    .to_string(),
            );
        } else {
            return Err(format!(
                "Target TV pairing failed with HTTP {}",
                pair_resp.status
            ));
        }
    }

    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    if let Some(ref tok) = session_token {
        headers.push((
            "Cookie".to_string(),
            format!("{}={}", SESSION_COOKIE_NAME, tok),
        ));
    }
    if let Some(ref tok) = csrf_token {
        headers.push(("X-Ferrite-Csrf".to_string(), tok.clone()));
    }
    let url = format!("{}/api/play-now", base);
    let req = HttpRequestSpec {
        method: "POST".to_string(),
        url,
        headers,
        body: payload_json.as_bytes().to_vec(),
        timeout_ms: 8_000,
    };
    let resp = execute_http_request(&req, &policy)?;
    if resp.status == 403 {
        return Err(
            "Target TV requires pairing: enter the 6-digit code shown on the TV".to_string(),
        );
    }
    if !resp.is_success() {
        return Err(format!("Target TV returned HTTP {}", resp.status));
    }
    Ok(resp.text_utf8())
}

fn extract_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() && !val.contains(['\r', '\n', '\0', ';']) {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn handle_client(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    store: Arc<Mutex<CatalogStore>>,
    commands: Arc<Mutex<VecDeque<SendToTvCommand>>>,
    shared_files: Arc<Mutex<HashMap<String, PathBuf>>>,
    inbox_dir: &Path,
    pairing: &Mutex<PairingState>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut header_buf = Vec::with_capacity(4096);
    let mut byte = [0u8; 1024];
    let mut header_end = None;

    while header_buf.len() < 65_536 {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            break;
        }
        header_buf.extend_from_slice(&byte[..n]);
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
    }
    let Some(hend) = header_end else {
        return Ok(());
    };
    let hdr_str = String::from_utf8_lossy(&header_buf[..hend]).to_string();
    let first_line = hdr_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut content_len: usize = 0;
    let mut range_hdr: Option<String> = None;
    let mut file_name_hdr: Option<String> = None;
    let mut host_hdr: Option<String> = None;
    let mut origin_hdr: Option<String> = None;
    let mut csrf_hdr: Option<String> = None;
    let mut cookie_hdr: Option<String> = None;
    for line in hdr_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("range") {
                range_hdr = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("x-filename") {
                file_name_hdr = Some(sanitize_filename(v.trim()));
            } else if k.eq_ignore_ascii_case("host") {
                host_hdr = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("origin") {
                origin_hdr = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("x-ferrite-csrf") {
                csrf_hdr = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("cookie") {
                cookie_hdr = Some(v.trim().to_string());
            }
        }
    }

    // Reject DNS-rebinding style requests whose Host header is not an IP literal or localhost.
    if !is_allowed_host_header(host_hdr.as_deref()) {
        return write_response(
            &mut stream,
            400,
            "application/json",
            br#"{"error":"invalid_host"}"#,
        );
    }

    // Reject cross-origin browser CSRF attempts on state-changing endpoints.
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        if let Some(ref origin) = origin_hdr {
            if !is_same_origin(origin, host_hdr.as_deref()) {
                return write_response(
                    &mut stream,
                    403,
                    "application/json",
                    br#"{"error":"cross_origin_forbidden"}"#,
                );
            }
        }
    }

    // Handle local Range-capable file stream (`GET /stream/<token>`)
    if method == "GET" && path.starts_with("/stream/") {
        let token = &path["/stream/".len()..];
        let target = shared_files
            .lock()
            .ok()
            .and_then(|g| g.get(token).cloned());
        if let Some(fpath) = target {
            return serve_file_with_range(&mut stream, &fpath, range_hdr.as_deref());
        }
        return write_response(&mut stream, 404, "text/plain", b"Stream token not found");
    }

    if method == "GET" && (path == "/" || path == "/index.html") {
        return write_response(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            PORTAL_HTML.as_bytes(),
        );
    }

    let session_token = cookie_hdr
        .as_deref()
        .and_then(|c| extract_cookie_value(c, SESSION_COOKIE_NAME));
    let session_valid = |token: &str| -> bool {
        pairing.lock().ok().is_some_and(|g| {
            g.sessions.iter().any(|s| {
                crate::sha256::constant_time_eq(s.as_bytes(), token.as_bytes())
            })
        })
    };

    // Reports whether this browser holds a paired session and returns the CSRF token to use.
    if method == "GET" && path == "/api/session" {
        let body = match session_token.as_deref().filter(|t| session_valid(t)) {
            Some(tok) => format!("{{\"paired\":true,\"csrf\":{}}}", json_quote(tok)),
            None => "{\"paired\":false}".to_string(),
        };
        return write_response(&mut stream, 200, "application/json", body.as_bytes());
    }

    // Require a paired browser session (cookie + matching CSRF header) on ALL state-changing API
    // endpoints before reading bodies.
    if matches!(
        path,
        "/api/play-now" | "/api/upload" | "/api/restore-backup" | "/api/import-m3u"
    ) {
        let cookie_ok = session_token.as_deref().is_some_and(|t| session_valid(t));
        let csrf_ok = match (session_token.as_deref(), csrf_hdr.as_deref()) {
            (Some(cookie_tok), Some(hdr)) => {
                crate::sha256::constant_time_eq(cookie_tok.as_bytes(), hdr.as_bytes())
            }
            _ => false,
        };
        if !cookie_ok || !csrf_ok {
            return write_response(
                &mut stream,
                403,
                "application/json",
                br#"{"error":"pairing_required"}"#,
            );
        }
    }

    // Reject oversized bodies cleanly instead of silently truncating.
    const MAX_PORTAL_BODY_BYTES: usize = 64 * 1024 * 1024;
    if content_len > MAX_PORTAL_BODY_BYTES {
        return write_response(
            &mut stream,
            413,
            "application/json",
            br#"{"error":"payload_too_large"}"#,
        );
    }

    // Read request body
    let mut body = header_buf[hend + 4..].to_vec();
    let want = content_len;
    while body.len() < want {
        let mut chunk = vec![0u8; (want - body.len()).min(65_536)];
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(want);

    match (method, path) {
        ("POST", "/api/pair") => {
            let now = Instant::now();
            let blocked = pairing.lock().ok().is_some_and(|g| {
                g.failures.get(&peer_ip).is_some_and(|&(count, first)| {
                    count >= PAIR_MAX_FAILURES && now.duration_since(first) <= PAIR_FAILURE_WINDOW
                })
            });
            if blocked {
                return write_response(
                    &mut stream,
                    429,
                    "application/json",
                    br#"{"error":"too_many_pairing_attempts"}"#,
                );
            }
            let candidate = parse_json(&String::from_utf8_lossy(&body))
                .ok()
                .and_then(|val| {
                    val.as_object()
                        .and_then(|o| o.get("code"))
                        .and_then(|c| c.as_str())
                        .map(|s| s.trim().to_string())
                });
            let matched = match pairing.lock() {
                Ok(g) => candidate
                    .as_deref()
                    .is_some_and(|c| crate::sha256::constant_time_eq(c.as_bytes(), g.code.as_bytes())),
                Err(_) => false,
            };
            if !matched {
                if let Ok(mut g) = pairing.lock() {
                    let entry = g.failures.entry(peer_ip).or_insert((0, now));
                    if now.duration_since(entry.1) > PAIR_FAILURE_WINDOW {
                        *entry = (0, now);
                    }
                    entry.0 = entry.0.saturating_add(1);
                }
                return write_response(
                    &mut stream,
                    403,
                    "application/json",
                    br#"{"error":"invalid_pairing_code"}"#,
                );
            }
            let new_token = generate_random_hex_token();
            if let Ok(mut g) = pairing.lock() {
                g.failures.remove(&peer_ip);
                if g.sessions.len() >= MAX_PAIRED_SESSIONS {
                    g.sessions.remove(0);
                }
                g.sessions.push(new_token.clone());
            }
            let cookie = format!(
                "{}={}; HttpOnly; SameSite=Strict; Path=/",
                SESSION_COOKIE_NAME, new_token
            );
            let resp_body = format!("{{\"ok\":true,\"csrf\":{}}}", json_quote(&new_token));
            write_response_with_headers(
                &mut stream,
                200,
                "application/json",
                resp_body.as_bytes(),
                &[("Set-Cookie", cookie.as_str())],
            )
        }
        ("POST", "/api/play-now") => {
            let txt = String::from_utf8_lossy(&body);
            if let Ok(val) = parse_json(&txt) {
                if let Some(obj) = val.as_object() {
                    let url = obj.get("url").and_then(|v| v.as_str()).map(str::to_string);
                    if let Some(ref u) = url {
                        let lower = u.trim().to_ascii_lowercase();
                        let allowed_scheme = lower.starts_with("http://")
                            || lower.starts_with("https://")
                            || lower.starts_with("udp://")
                            || lower.starts_with("rtp://");
                        if !allowed_scheme || u.contains(['\r', '\n', '\0']) {
                            return write_response(
                                &mut stream,
                                400,
                                "application/json",
                                br#"{"error":"invalid_stream_url"}"#,
                            );
                        }
                    }
                    let title = obj.get("title").and_then(|v| v.as_str()).map(str::to_string);
                    let subtitle_url = obj
                        .get("subtitleUrl")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    if let Some(ref su) = subtitle_url {
                        let lower = su.to_ascii_lowercase();
                        let allowed_sub = lower.starts_with("http://") || lower.starts_with("https://");
                        if !allowed_sub || su.contains(['\r', '\n', '\0']) {
                            return write_response(
                                &mut stream,
                                400,
                                "application/json",
                                br#"{"error":"invalid_subtitle_url"}"#,
                            );
                        }
                    }
                    let position_ms = obj.get("positionMs").and_then(|v| v.as_flexible_i64()).unwrap_or(0);
                    push_bounded_command(
                        &commands,
                        SendToTvCommand {
                            kind: "play_url".to_string(),
                            url,
                            title,
                            subtitle_url,
                            position_ms,
                            message: Some("Received stream from Send to TV".to_string()),
                        },
                    );
                    return write_response(&mut stream, 200, "application/json", br#"{"ok":true}"#);
                }
            }
            write_response(&mut stream, 400, "application/json", br#"{"error":"invalid_json"}"#)
        }
        ("POST", "/api/import-m3u") => {
            let txt = String::from_utf8_lossy(&body).to_string();
            let res = store.lock().ok().and_then(|mut s| {
                s.import_playlist_text(None, "Send-to-TV Playlist", None, &txt).ok()
            });
            if res.is_some() {
                push_bounded_command(
                    &commands,
                    SendToTvCommand {
                        kind: "reload_catalog".to_string(),
                        url: None,
                        title: None,
                        subtitle_url: None,
                        position_ms: 0,
                        message: Some("Playlist imported via Send to TV".to_string()),
                    },
                );
                write_response(&mut stream, 200, "application/json", br#"{"ok":true}"#)
            } else {
                write_response(&mut stream, 500, "application/json", br#"{"error":"import_failed"}"#)
            }
        }
        ("POST", "/api/restore-backup") => {
            let txt = String::from_utf8_lossy(&body).to_string();
            let res = store
                .lock()
                .ok()
                .and_then(|mut s| s.import_backup_json(&txt, true).ok());
            if res.is_some() {
                push_bounded_command(
                    &commands,
                    SendToTvCommand {
                        kind: "restore_backup".to_string(),
                        url: None,
                        title: None,
                        subtitle_url: None,
                        position_ms: 0,
                        message: Some("Backup restored via Web Portal".to_string()),
                    },
                );
                write_response(&mut stream, 200, "application/json", br#"{"ok":true}"#)
            } else {
                write_response(&mut stream, 400, "application/json", br#"{"error":"invalid_backup"}"#)
            }
        }
        ("POST", "/api/upload") => {
            let raw_fname = file_name_hdr.unwrap_or_else(|| "upload.mp4".to_string());
            if !is_allowed_upload_filename(&raw_fname) {
                return write_response(
                    &mut stream,
                    400,
                    "application/json",
                    br#"{"error":"unsupported_file_type"}"#,
                );
            }
            const MAX_INBOX_QUOTA_BYTES: u64 = 256 * 1024 * 1024;
            let current_used = inbox_dir_usage_bytes(inbox_dir);
            if current_used.saturating_add(body.len() as u64) > MAX_INBOX_QUOTA_BYTES {
                return write_response(
                    &mut stream,
                    507,
                    "application/json",
                    br#"{"error":"inbox_quota_exceeded"}"#,
                );
            }
            let (fname, dest) = create_unique_inbox_file(inbox_dir, &raw_fname, &body)?;
            let lower = fname.to_ascii_lowercase();
            if lower.ends_with(".m3u") || lower.ends_with(".m3u8") {
                let raw = String::from_utf8_lossy(&body).to_string();
                if let Ok(mut s) = store.lock() {
                    let _ = s.import_playlist_text(None, &fname, None, &raw);
                }
                push_bounded_command(
                    &commands,
                    SendToTvCommand {
                        kind: "reload_catalog".to_string(),
                        url: None,
                        title: Some(fname),
                        subtitle_url: None,
                        position_ms: 0,
                        message: Some("Playlist uploaded".to_string()),
                    },
                );
            } else if lower.ends_with(".ferritebackup.json") || lower.ends_with(".json") {
                let raw = String::from_utf8_lossy(&body).to_string();
                if let Ok(mut s) = store.lock() {
                    let _ = s.import_backup_json(&raw, true);
                }
                push_bounded_command(
                    &commands,
                    SendToTvCommand {
                        kind: "restore_backup".to_string(),
                        url: None,
                        title: Some(fname),
                        subtitle_url: None,
                        position_ms: 0,
                        message: Some("Backup imported".to_string()),
                    },
                );
            } else {
                let path_str = dest.to_string_lossy().to_string();
                if let Ok(s) = store.lock() {
                    let _ = s.import_local_media_path(&path_str, Some(&fname));
                }
                push_bounded_command(
                    &commands,
                    SendToTvCommand {
                        kind: "reload_library".to_string(),
                        url: Some(path_str),
                        title: Some(fname),
                        subtitle_url: None,
                        position_ms: 0,
                        message: Some("Media file uploaded".to_string()),
                    },
                );
            }
            write_response(&mut stream, 200, "application/json", br#"{"ok":true}"#)
        }
        _ => write_response(&mut stream, 404, "text/plain", b"Not found"),
    }
}

fn serve_file_with_range(
    stream: &mut TcpStream,
    path: &Path,
    range_hdr: Option<&str>,
) -> std::io::Result<()> {
    let mut file = File::open(path)?;
    let total = file.metadata()?.len();
    if total == 0 && range_hdr.is_some() {
        let hdr = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(hdr.as_bytes())?;
        return stream.flush();
    }
    let (start, end, is_partial) = if let Some(rh) = range_hdr.and_then(|r| r.strip_prefix("bytes=")) {
        let (s_str, e_str) = rh.split_once('-').unwrap_or((rh, ""));
        let s = s_str.trim().parse::<u64>().unwrap_or(0).min(total.saturating_sub(1));
        let e = e_str
            .trim()
            .parse::<u64>()
            .ok()
            .map(|v| v.min(total.saturating_sub(1)))
            .unwrap_or(total.saturating_sub(1));
        (s, e.max(s), true)
    } else {
        (0, total.saturating_sub(1), false)
    };

    let len = if total == 0 { 0 } else { end - start + 1 };
    let hdr = if is_partial {
        format!(
            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
            start, end, total, len
        )
    } else {
        format!(
            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
            len
        )
    };
    stream.write_all(hdr.as_bytes())?;
    file.seek(SeekFrom::Start(start))?;
    let mut remaining = len;
    let mut buf = [0u8; 32_768];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        stream.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    stream.flush()
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write_response_with_headers(stream, status, content_type, body, &[])
}

fn write_response_with_headers(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        507 => "Insufficient Storage",
        _ => "Error",
    };
    let mut hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(k);
        hdr.push_str(": ");
        hdr.push_str(v);
        hdr.push_str("\r\n");
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Returns `true` when the Host header is an IP literal (with optional port) or `localhost`,
/// blocking DNS-rebinding requests that reach the portal through an attacker-controlled name.
fn is_allowed_host_header(host: Option<&str>) -> bool {
    let Some(raw) = host.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    if raw.contains(|c: char| c.is_whitespace() || c.is_control() || c == '/' || c == '@') {
        return false;
    }
    let (host_part, port_part) = if let Some(rest) = raw.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return false;
        };
        let h = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            Some(p)
        } else {
            return false;
        };
        (h, port)
    } else if let Some((h, p)) = raw.rsplit_once(':') {
        if h.contains(':') || p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        (h, Some(p))
    } else {
        (raw, None)
    };
    if let Some(p) = port_part {
        if p.parse::<u16>().is_err() {
            return false;
        }
    }
    host_part.eq_ignore_ascii_case("localhost") || host_part.parse::<IpAddr>().is_ok()
}

fn is_same_origin(origin: &str, host: Option<&str>) -> bool {
    let Some(host_val) = host.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    let origin_host = origin
        .trim()
        .strip_prefix("http://")
        .or_else(|| origin.trim().strip_prefix("https://"))
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    !origin_host.is_empty() && origin_host.eq_ignore_ascii_case(host_val)
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let mut cleaned: String = base
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
        .take(128)
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", ".");
    }
    let trimmed = cleaned.trim().trim_start_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "upload.mp4".to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn is_allowed_upload_filename(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    const ALLOWED_EXTS: &[&str] = &[
        ".m3u", ".m3u8", ".txt", ".json", ".mp4", ".mkv", ".ts", ".m2ts", ".mov",
        ".webm", ".avi", ".flv", ".mp3", ".aac", ".flac", ".srt", ".vtt", ".ass", ".ssa",
    ];
    ALLOWED_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn inbox_dir_usage_bytes(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total: u64 = 0;
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn create_unique_inbox_file(
    inbox_dir: &Path,
    raw_fname: &str,
    data: &[u8],
) -> std::io::Result<(String, PathBuf)> {
    let clean_fname = sanitize_filename(raw_fname);
    let stem = Path::new(&clean_fname)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("upload");
    let ext = Path::new(&clean_fname)
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| format!(".{}", e))
        .unwrap_or_default();

    for attempt in 0..16 {
        let candidate_name = if attempt == 0 {
            clean_fname.clone()
        } else {
            let suffix = &generate_random_hex_token()[..8];
            format!("{}-{}{}", stem, suffix, ext)
        };
        let dest = inbox_dir.join(&candidate_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&dest) {
            Ok(mut file) => {
                file.write_all(data)?;
                file.flush()?;
                return Ok((candidate_name, dest));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "Failed to allocate unique inbox filename",
    ))
}

fn generate_random_hex_token() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut entropy = [0u8; 32];
    #[cfg(unix)]
    let filled = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut entropy[..16]))
        .is_ok();
    #[cfg(not(unix))]
    let filled = false;

    if !filled {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id() as u64;
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut seed = Vec::with_capacity(80);
        seed.extend_from_slice(&nanos.to_le_bytes());
        seed.extend_from_slice(&pid.to_le_bytes());
        seed.extend_from_slice(&seq.to_le_bytes());
        for i in 0..4u64 {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(seq.wrapping_add(i));
            seed.extend_from_slice(&h.finish().to_le_bytes());
        }
        entropy = crate::sha256::sha256_bytes(&seed);
    }
    let mut hex = String::with_capacity(32);
    for b in &entropy[..16] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b);
    }
    hex
}

/// Generates a random six-digit pairing code from OS entropy (falling back to the same
/// time/pid/hash-based entropy as [`generate_random_hex_token`]).
fn generate_pairing_code() -> String {
    let token = generate_random_hex_token();
    let n = u32::from_str_radix(&token[..8.min(token.len())], 16).unwrap_or(0) % 1_000_000;
    format!("{:06}", n)
}

fn json_quote(s: &str) -> String {
    let mut out = String::new();
    push_json_str(&mut out, s);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_filename_blocks_traversal_and_dotfiles() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename(".."), "upload.mp4");
        assert_eq!(sanitize_filename(".bashrc"), "bashrc");
        assert_eq!(sanitize_filename("movie..2026.mkv"), "movie.2026.mkv");
    }

    #[test]
    fn same_origin_blocks_cross_origin_csrf() {
        assert!(is_same_origin("http://192.168.1.50:8765", Some("192.168.1.50:8765")));
        assert!(!is_same_origin("https://evil.example", Some("127.0.0.1:8765")));
        assert!(!is_same_origin("http://evil.example", None));
    }

    #[test]
    fn create_unique_inbox_file_prevents_overwrite_and_traversal() {
        let dir = std::env::temp_dir().join(format!(
            "ferrite-inbox-test-{}-{}",
            std::process::id(),
            &generate_random_hex_token()[..8]
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let (n1, p1) = create_unique_inbox_file(&dir, "../../clip.mp4", b"first").unwrap();
        assert_eq!(n1, "clip.mp4");
        assert_eq!(p1.parent(), Some(dir.as_path()));

        let (n2, p2) = create_unique_inbox_file(&dir, "clip.mp4", b"second").unwrap();
        assert_ne!(n2, n1);
        assert_ne!(p2, p1);
        assert_eq!(std::fs::read(&p1).unwrap(), b"first");
        assert_eq!(std::fs::read(&p2).unwrap(), b"second");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_header_and_cookie_helpers() {
        assert!(is_allowed_host_header(Some("127.0.0.1:8765")));
        assert!(is_allowed_host_header(Some("192.168.1.10")));
        assert!(is_allowed_host_header(Some("[::1]:8765")));
        assert!(is_allowed_host_header(Some("localhost:8765")));
        assert!(!is_allowed_host_header(Some("evil.example:8765")));
        assert!(!is_allowed_host_header(Some("127.0.0.1.evil.example")));
        assert!(!is_allowed_host_header(Some("127.0.0.1:notaport")));
        assert!(!is_allowed_host_header(None));

        assert_eq!(
            extract_cookie_value("a=1; ferrite_session=deadbeef; Path=/", "ferrite_session")
                .as_deref(),
            Some("deadbeef")
        );
        assert_eq!(
            extract_cookie_value(
                "ferrite_session=deadbeef; HttpOnly; SameSite=Strict; Path=/",
                "ferrite_session"
            )
            .as_deref(),
            Some("deadbeef")
        );
        assert_eq!(extract_cookie_value("other=1", "ferrite_session"), None);
    }

    #[test]
    fn pairing_gate_requires_code_and_valid_host() {
        let store = Arc::new(Mutex::new(CatalogStore::open_in_memory().unwrap()));
        let inbox = std::env::temp_dir().join(format!(
            "ferrite-pair-test-{}-{}",
            std::process::id(),
            &generate_random_hex_token()[..8]
        ));
        let server = SendToTvServer::start(store, 0, inbox.clone(), "TestTV".to_string()).unwrap();
        let port = server.port();
        let code = server.pairing_code().to_string();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));

        let send = |req: &str| -> String {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            s.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };

        // DNS-rebinding Host header is rejected.
        let resp = send(&format!(
            "GET /api/session HTTP/1.1\r\nHost: evil.example:{}\r\n\r\n",
            port
        ));
        assert!(resp.contains("400 Bad Request"), "{}", resp);

        // Unpaired browser sees paired:false.
        let resp = send(&format!(
            "GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port
        ));
        assert!(resp.contains("\"paired\":false"), "{}", resp);

        // State-changing endpoint is rejected without a paired session.
        let resp = send(&format!(
            "POST /api/play-now HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}",
            port
        ));
        assert!(resp.contains("403 Forbidden"), "{}", resp);

        // Wrong code rejected; correct code issues HttpOnly cookie + csrf token.
        let wrong = if code == "000000" { "000001" } else { "000000" };
        let bad = format!("{{\"code\":\"{}\"}}", wrong);
        let resp = send(&format!(
            "POST /api/pair HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            bad.len(),
            bad
        ));
        assert!(resp.contains("403 Forbidden"), "{}", resp);

        let good = format!("{{\"code\":\"{}\"}}", code);
        let resp = send(&format!(
            "POST /api/pair HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            good.len(),
            good
        ));
        assert!(resp.contains("200 OK"), "{}", resp);
        assert!(resp.contains("Set-Cookie: ferrite_session="), "{}", resp);
        assert!(resp.contains("HttpOnly"), "{}", resp);
        assert!(resp.contains("\"csrf\":\""), "{}", resp);

        drop(server);
        let _ = std::fs::remove_dir_all(&inbox);
    }
}

const PORTAL_HTML: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ferrite · Send to TV &amp; Drag-and-Drop Portal</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0b0e14;color:#eef2ff;margin:0;padding:24px;display:flex;justify-content:center}
.card{max-width:560px;width:100%;background:#131823;border:1px solid #263046;border-radius:16px;padding:24px}
h1{margin:0 0 8px;font-size:22px;color:#f59e0b}
p{color:#94a3b8;font-size:14px;margin:0 0 18px}
.drop{border:2px dashed #3b4b6b;border-radius:12px;padding:34px 16px;text-align:center;cursor:pointer;margin-bottom:16px}
.drop.over{border-color:#f59e0b;background:#1c2233}
input,button{width:100%;box-sizing:border-box;border-radius:10px;border:1px solid #2d3a55;padding:11px 12px;font-size:14px;margin-top:8px}
input{background:#0d111a;color:#eef2ff}
button{background:#f59e0b;color:#0b0e14;font-weight:700;border:none;cursor:pointer}
#log{margin-top:12px;font-size:13px;color:#34d399}
</style></head><body><div class="card">
<h1>Ferrite · Send to TV</h1>
<p>This portal is protected. Enter the 6-digit pairing code shown on your Ferrite TV to unlock uploads and remote playback.</p>
<div id="pair">
<input id="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="6-digit pairing code">
<button onclick="pair()">Pair this browser</button>
</div>
<div id="app" style="display:none">
<p>Drag &amp; drop videos, subtitles, .strm, .m3u playlists, or .ferritebackup.json backups — or push any stream URL straight to this device.</p>
<div class="drop" id="drop">Drop files here or click to browse<input type="file" id="file" multiple style="display:none"></div>
<input id="url" placeholder="https://... video or IPTV stream URL">
<input id="title" placeholder="Optional title">
<button onclick="sendUrl()">Play on Ferrite Now</button>
</div>
<div id="log"></div></div>
<script>
let CSRF='';
const log=t=>document.getElementById('log').textContent=t;
const dz=document.getElementById('drop'),fi=document.getElementById('file');
const pairBox=document.getElementById('pair'),appBox=document.getElementById('app');
dz.onclick=()=>fi.click();
dz.ondragover=e=>{e.preventDefault();dz.classList.add('over')};
dz.ondragleave=()=>dz.classList.remove('over');
dz.ondrop=e=>{e.preventDefault();dz.classList.remove('over');uploadAll(e.dataTransfer.files)};
fi.onchange=()=>uploadAll(fi.files);
async function refreshSession(){try{const r=await fetch('/api/session',{credentials:'same-origin'});const j=await r.json();if(j.paired){CSRF=j.csrf;pairBox.style.display='none';appBox.style.display='block';}else{CSRF='';pairBox.style.display='block';appBox.style.display='none';}}catch(e){CSRF='';}}
async function pair(){const code=document.getElementById('code').value.trim();if(!/^\d{6}$/.test(code)){log('Enter the 6-digit code shown on your TV');return;}const r=await fetch('/api/pair',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});if(r.ok){log('Paired!');await refreshSession();}else{log('Pairing failed — check the code on your TV');}}
async function uploadAll(files){for(const f of files){log('Uploading '+f.name+'...');const r=await fetch('/api/upload',{method:'POST',credentials:'same-origin',headers:{'X-Filename':f.name,'X-Ferrite-Csrf':CSRF},body:f});if(r.status===403){await refreshSession();log('Pairing expired — pair again');return;}log('Sent '+f.name+'!');}}
async function sendUrl(){const u=document.getElementById('url').value.trim();if(!u)return;const t=document.getElementById('title').value.trim();const r=await fetch('/api/play-now',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-Ferrite-Csrf':CSRF},body:JSON.stringify({url:u,title:t||undefined})});if(r.status===403){await refreshSession();log('Pairing expired — pair again');return;}log('Sent stream URL to Ferrite!');}
refreshSession();
</script></body></html>"#;
