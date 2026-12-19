//! Local-only HTTP/1.1 API server & embedded Senior-Friendly Calm Dashboard (127.0.0.1 only).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::alerts::send_family_webhook_async;
use crate::config::{
    extract_json_bool, extract_json_string, extract_json_u64, json_escape, now_epoch_s, AppConfig,
    IncidentRecord,
};
use crate::signatures::{
    assess_kill_chain, BrowserContext, KillChainAssessment, ThreatLevel,
};
use crate::win32;

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

pub struct SharedState {
    pub config: AppConfig,
    pub latest_assessment: KillChainAssessment,
    pub browser_context: Option<BrowserContext>,
    pub simulated_alert: Option<(String, String, u64)>, // (title, advice, expires_epoch_s)
    pub incidents: Vec<IncidentRecord>,
    pub last_alert_popup_s: u64,
    pub last_webhook_s: u64,
    pub port: u16,
    pub scan_count: u64,
}

impl SharedState {
    pub fn record_incident(&mut self, level: &str, summary: String, action_taken: String) {
        self.incidents.insert(
            0,
            IncidentRecord {
                timestamp_epoch_s: now_epoch_s(),
                level: level.to_string(),
                summary,
                action_taken,
            },
        );
        if self.incidents.len() > 50 {
            self.incidents.truncate(50);
        }
    }
}

pub fn trigger_panic_escape(state: &Arc<Mutex<SharedState>>, reason: &str) -> Vec<String> {
    let procs = win32::list_processes();
    let mut killed = Vec::new();
    for p in &procs {
        if crate::signatures::match_remote_tool(p).is_some() {
            if win32::terminate_process(p.pid) {
                killed.push(format!("{} (PID {})", p.exe_name, p.pid));
            }
        }
    }
    let (port, webhook, summary_msg) = {
        let mut st = state.lock().unwrap();
        // Cancel any active Family-PIN pause immediately on panic!
        st.config.allow_until_epoch_s = 0;
        let _ = st.config.save();
        let action = if killed.is_empty() {
            "Opened calm safety screen; no active remote tools found.".to_string()
        } else {
            format!("Terminated remote-access tools: {}", killed.join(", "))
        };
        let summary = format!("Panic Escape triggered ({})", reason);
        st.record_incident("critical", summary.clone(), action.clone());
        st.simulated_alert = Some((
            "YOU ARE SAFE — PROTECTION ACTIVATED".to_string(),
            format!(
                "{} Hang up the phone right now and call {} before doing anything else.",
                if killed.is_empty() {
                    "No remote-control program is currently running."
                } else {
                    "KindGuard immediately closed the remote-control program."
                },
                st.config.family_contact_name
            ),
            now_epoch_s() + 180,
        ));
        (
            st.port,
            st.config.family_webhook_url.clone(),
            format!("{} | {}", summary, action),
        )
    };
    if !webhook.is_empty() {
        send_family_webhook_async(
            webhook,
            "KindGuard Panic Escape Triggered".into(),
            summary_msg,
        );
    }
    win32::open_url_in_browser(&format!("http://127.0.0.1:{}/?alert=1", port));
    killed
}

pub fn start_http_server(state: Arc<Mutex<SharedState>>, port: u16) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    for stream in listener.incoming() {
        if let Ok(stream) = stream {
            let st = Arc::clone(&state);
            thread::spawn(move || handle_client(stream, st));
        }
    }
    Ok(())
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<SharedState>>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0).min(65536);
                                }
                            }
                        }
                    }
                }
                if let Some(he) = header_end {
                    if buf.len() >= he + content_len {
                        break;
                    }
                }
                if buf.len() >= 65536 {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    if buf.is_empty() {
        return;
    }
    let req = String::from_utf8_lossy(&buf);
    let mut lines = req.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    // Extract Origin header for strict local-only / browser-extension CORS
    let mut origin = String::new();
    for line in req.lines().skip(1) {
        if line.is_empty() { break; }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("origin") {
                origin = v.trim().to_string();
            }
        }
    }
    let cors_origin = if origin.starts_with("chrome-extension://")
        || origin.starts_with("moz-extension://")
        || origin.starts_with("http://127.0.0.1")
        || origin.starts_with("http://localhost")
    {
        origin
    } else {
        "http://127.0.0.1".to_string()
    };

    if method == "OPTIONS" {
        let resp = format!(
            "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            cors_origin
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
        return;
    }

    let body = match header_end {
        Some(he) if he <= buf.len() => {
            let end = (he + content_len).min(buf.len());
            String::from_utf8_lossy(&buf[he..end]).into_owned()
        }
        _ => String::new(),
    };
    let body = body.as_str();

    let (status, content_type, resp_body) = match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => (
            "200 OK",
            "text/html; charset=utf-8",
            DASHBOARD_HTML.to_string(),
        ),
        ("GET", "/api/status") => ("200 OK", "application/json", build_status_json(&state)),
        ("POST", "/api/browser-event") => handle_browser_event(&state, body),
        ("POST", "/api/panic") => {
            let killed = trigger_panic_escape(&state, "Dashboard / Extension Button");
            let json = format!(
                "{{\"ok\":true,\"terminated_count\":{},\"terminated\":[{}]}}",
                killed.len(),
                killed.iter().map(|s| format!("\"{}\"", json_escape(s))).collect::<Vec<_>>().join(",")
            );
            ("200 OK", "application/json", json)
        }
        ("POST", "/api/simulate") => handle_simulate(&state, body),
        ("POST", "/api/clear-alert") => {
            let mut st = state.lock().unwrap();
            st.simulated_alert = None;
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/family/pause") => handle_family_pause(&state, body),
        ("POST", "/api/family/resume") => {
            let mut st = state.lock().unwrap();
            st.config.allow_until_epoch_s = 0;
            let _ = st.config.save();
            st.record_incident("safe", "Protection resumed".into(), "Full active protection restored.".into());
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/family/settings") => handle_family_settings(&state, body),
        _ => ("404 Not Found", "application/json", "{\"error\":\"not_found\"}".to_string()),
    };

    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nAccess-Control-Allow-Origin: {}\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        cors_origin,
        resp_body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(resp_body.as_bytes());
}

fn build_status_json(state: &Arc<Mutex<SharedState>>) -> String {
    let st = state.lock().unwrap();
    let now = now_epoch_s();
    let pause_rem = st.config.allow_until_epoch_s.saturating_sub(now);

    let (level, summary, advice, is_simulated) =
        if let Some((sim_title, sim_adv, exp)) = &st.simulated_alert {
            if *exp > now {
                ("critical", sim_title.as_str(), sim_adv.as_str(), true)
            } else {
                (
                    st.latest_assessment.level.as_str(),
                    st.latest_assessment.summary.as_str(),
                    st.latest_assessment.plain_english_advice.as_str(),
                    false,
                )
            }
        } else {
            (
                st.latest_assessment.level.as_str(),
                st.latest_assessment.summary.as_str(),
                st.latest_assessment.plain_english_advice.as_str(),
                false,
            )
        };

    let remotes: Vec<String> = st
        .latest_assessment
        .remote_tools
        .iter()
        .map(|p| {
            format!(
                "{{\"pid\":{},\"exe\":\"{}\",\"path\":\"{}\"}}",
                p.pid,
                json_escape(&p.exe_name),
                json_escape(&p.full_path)
            )
        })
        .collect();

    let incs: Vec<String> = st
        .incidents
        .iter()
        .take(15)
        .map(|i| {
            format!(
                "{{\"ts\":{},\"level\":\"{}\",\"summary\":\"{}\",\"action\":\"{}\"}}",
                i.timestamp_epoch_s,
                json_escape(&i.level),
                json_escape(&i.summary),
                json_escape(&i.action_taken)
            )
        })
        .collect();

    format!(
        "{{\"version\":\"0.1.0\",\"level\":\"{}\",\"score\":{},\"is_simulated\":{},\"summary\":\"{}\",\"advice\":\"{}\",\"protection_mode\":\"{}\",\"family_contact_name\":\"{}\",\"family_contact_phone\":\"{}\",\"webhook_configured\":{},\"pin_configured\":{},\"pause_remaining_s\":{},\"scan_count\":{},\"financial_context\":{},\"devtools_on_bank\":{},\"fake_virus_popup\":{},\"theater_tool_count\":{},\"remote_tools\":[{}],\"incidents\":[{}]}}",
        level,
        st.latest_assessment.score,
        is_simulated,
        json_escape(summary),
        json_escape(advice),
        json_escape(&st.config.protection_mode),
        json_escape(&st.config.family_contact_name),
        json_escape(&st.config.family_contact_phone),
        !st.config.family_webhook_url.is_empty(),
        st.config.has_pin(),
        pause_rem,
        st.scan_count,
        st.latest_assessment.financial_context,
        st.latest_assessment.devtools_on_bank,
        st.latest_assessment.fake_virus_popup,
        st.latest_assessment.theater_tools.len(),
        remotes.join(","),
        incs.join(",")
    )
}

fn handle_browser_event(
    state: &Arc<Mutex<SharedState>>,
    body: &str,
) -> (&'static str, &'static str, String) {
    let now = now_epoch_s();
    let ctx = BrowserContext {
        active_url: extract_json_string(body, "url").unwrap_or_default(),
        active_title: extract_json_string(body, "title").unwrap_or_default(),
        category: extract_json_string(body, "category").unwrap_or_else(|| "none".into()),
        devtools_open: extract_json_bool(body, "devtools_open").unwrap_or(false),
        fullscreen_locker: extract_json_bool(body, "fullscreen_locker").unwrap_or(false),
        updated_epoch_s: now,
    };

    let procs = win32::list_processes();
    let fg = win32::foreground_window_title();

    let (assessment, killed, webhook, should_send_webhook) = {
        let mut st = state.lock().unwrap();
        st.browser_context = Some(ctx.clone());
        let paused = st.config.is_family_pause_active();
        let ass = assess_kill_chain(&procs, &fg, st.browser_context.as_ref(), now, paused);

        let mut killed_names = Vec::new();
        if st.config.protection_mode == "active"
            && !paused
            && matches!(ass.level, ThreatLevel::High | ThreatLevel::Critical)
        {
            for p in &ass.remote_tools {
                if win32::terminate_process(p.pid) {
                    killed_names.push(format!("{} (PID {})", p.exe_name, p.pid));
                }
            }
        }

        if matches!(ass.level, ThreatLevel::Critical) {
            let act = if !killed_names.is_empty() {
                format!("Auto-terminated: {}", killed_names.join(", "))
            } else if ctx.fullscreen_locker {
                "Browser extension exited fullscreen & muted scam popup.".into()
            } else {
                "Displayed giant-font STOP warning overlay.".into()
            };
            st.record_incident("critical", ass.summary.clone(), act);
        }

        let fire_wh = matches!(ass.level, ThreatLevel::Critical)
            && !st.config.family_webhook_url.is_empty()
            && now.saturating_sub(st.last_webhook_s) > 30;
        if fire_wh {
            st.last_webhook_s = now;
        }
        let wh = st.config.family_webhook_url.clone();
        st.latest_assessment = ass.clone();
        (ass, killed_names, wh, fire_wh)
    };

    if should_send_webhook {
        send_family_webhook_async(
            webhook,
            "KindGuard CRITICAL Scam Alert".into(),
            assessment.summary.clone(),
        );
    }

    let json = format!(
        "{{\"ok\":true,\"level\":\"{}\",\"score\":{},\"remote_active\":{},\"terminated_count\":{},\"summary\":\"{}\",\"advice\":\"{}\"}}",
        assessment.level.as_str(),
        assessment.score,
        !assessment.remote_tools.is_empty(),
        killed.len(),
        json_escape(&assessment.summary),
        json_escape(&assessment.plain_english_advice)
    );
    ("200 OK", "application/json", json)
}

fn handle_simulate(
    state: &Arc<Mutex<SharedState>>,
    body: &str,
) -> (&'static str, &'static str, String) {
    let scenario = extract_json_string(body, "scenario").unwrap_or_else(|| "bank_remote".into());
    let now = now_epoch_s();
    let (title, advice) = match scenario.as_str() {
        "fake_virus" => (
            "[SAFE TEST] FAKE VIRUS ALERT POPUP BLOCKED".to_string(),
            "This is a safe test! If a real fake 'Windows Defender Virus' screaming popup appeared, KindGuard would exit fullscreen, mute the alarm audio, and show this calm reassurance screen.".to_string(),
        ),
        "devtools_refund" => (
            "[SAFE TEST] FAKE REFUND BANK-EDIT SCAM BLOCKED".to_string(),
            "This is a safe test! Scammers open browser Developer Tools (F12) on your bank page to fake an accidental $20,000 over-refund. KindGuard immediately alerts you and your trusted family contact.".to_string(),
        ),
        _ => (
            "[SAFE TEST] REMOTE-ACCESS + BANKING SCAM KILL-CHAIN BLOCKED".to_string(),
            "This is a safe test! If AnyDesk/TeamViewer were active while your bank was open, KindGuard would immediately close the remote program, show this calm STOP screen, and notify your trusted family contact.".to_string(),
        ),
    };

    let webhook = {
        let mut st = state.lock().unwrap();
        st.simulated_alert = Some((title.clone(), advice.clone(), now + 120));
        st.record_incident("warning", title.clone(), "Safe simulation test run by user.".into());
        st.config.family_webhook_url.clone()
    };

    if !webhook.is_empty() {
        send_family_webhook_async(
            webhook,
            "KindGuard Safe Test Notification".into(),
            format!("{} — Your family alert channel is working!", title),
        );
    }

    ("200 OK", "application/json", "{\"ok\":true}".to_string())
}

fn handle_family_pause(
    state: &Arc<Mutex<SharedState>>,
    body: &str,
) -> (&'static str, &'static str, String) {
    let pin = extract_json_string(body, "pin").unwrap_or_default();
    let minutes = extract_json_u64(body, "minutes").unwrap_or(30).clamp(5, 120);
    let mut st = state.lock().unwrap();
    if !st.config.has_pin() {
        return (
            "400 Bad Request",
            "application/json",
            "{\"ok\":false,\"error\":\"Set a Family PIN first before pausing protection.\"}".into(),
        );
    }
    if !st.config.check_pin(&pin) {
        st.record_incident(
            "warning",
            "Incorrect Family PIN attempt".into(),
            "Blocked unauthorized attempt to pause remote-access protection.".into(),
        );
        return (
            "403 Forbidden",
            "application/json",
            "{\"ok\":false,\"error\":\"Incorrect Family PIN.\"}".into(),
        );
    }
    st.config.allow_until_epoch_s = now_epoch_s() + minutes * 60;
    let _ = st.config.save();
    st.record_incident(
        "warning",
        format!("Family-PIN temporary remote-help pause ({} min)", minutes),
        "Trusted family support window opened; auto-resumes when timer expires.".into(),
    );
    (
        "200 OK",
        "application/json",
        format!("{{\"ok\":true,\"pause_remaining_s\":{}}}", minutes * 60),
    )
}

fn handle_family_settings(
    state: &Arc<Mutex<SharedState>>,
    body: &str,
) -> (&'static str, &'static str, String) {
    let current_pin = extract_json_string(body, "current_pin").unwrap_or_default();
    let mut st = state.lock().unwrap();
    if st.config.has_pin() && !st.config.check_pin(&current_pin) {
        return (
            "403 Forbidden",
            "application/json",
            "{\"ok\":false,\"error\":\"Current Family PIN is required to change settings.\"}".into(),
        );
    }
    if let Some(name) = extract_json_string(body, "family_contact_name") {
        if !name.trim().is_empty() {
            st.config.family_contact_name = name.trim().to_string();
        }
    }
    if let Some(phone) = extract_json_string(body, "family_contact_phone") {
        if !phone.trim().is_empty() {
            st.config.family_contact_phone = phone.trim().to_string();
        }
    }
    if let Some(mode) = extract_json_string(body, "protection_mode") {
        if mode == "active" || mode == "monitor" {
            st.config.protection_mode = mode;
        }
    }
    if let Some(wh) = extract_json_string(body, "family_webhook_url") {
        st.config.family_webhook_url = wh.trim().to_string();
    }
    if let Some(new_pin) = extract_json_string(body, "new_pin") {
        let trimmed = new_pin.trim();
        if !trimmed.is_empty() {
            if trimmed.len() < 4 {
                return (
                    "400 Bad Request",
                    "application/json",
                    "{\"ok\":false,\"error\":\"Family PIN must be at least 4 characters.\"}".into(),
                );
            }
            st.config.set_pin(trimmed);
        }
    }
    let _ = st.config.save();
    ("200 OK", "application/json", "{\"ok\":true}".to_string())
}
