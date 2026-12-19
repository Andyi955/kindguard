//! KindGuard — 100% Free, Open-Source, Zero-Cloud Senior & Family Scam Kill-Chain Shield.

mod alerts;
mod config;
mod crypto;
mod server;
mod signatures;
mod win32;

use std::env;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::alerts::send_family_webhook_async;
use crate::config::{now_epoch_s, AppConfig};
use crate::server::{start_http_server, trigger_panic_escape, SharedState};
use crate::signatures::{assess_kill_chain, ThreatLevel};

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut port: u16 = 47821;
    let mut open_browser = true;
    let mut force_monitor = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(47821);
                i += 2;
            }
            "--no-browser" => {
                open_browser = false;
                i += 1;
            }
            "--monitor-only" => {
                force_monitor = true;
                i += 1;
            }
            "--install-startup" => {
                match win32::install_startup() {
                    Ok(()) => println!("[KindGuard] Registered to start automatically with Windows."),
                    Err(e) => { eprintln!("[KindGuard] Startup install error: {}", e); std::process::exit(1); }
                }
                return;
            }
            "--uninstall-startup" => {
                match win32::uninstall_startup() {
                    Ok(()) => println!("[KindGuard] Removed from Windows startup."),
                    Err(e) => { eprintln!("[KindGuard] Startup uninstall error: {}", e); std::process::exit(1); }
                }
                return;
            }
            "--help" | "-h" => {
                println!("KindGuard v0.1.0 — Free, Open-Source, Zero-Cloud Senior Scam Shield");
                println!("Usage: kindguard [--port 47821] [--monitor-only] [--no-browser] [--install-startup] [--uninstall-startup]");
                println!("Global Panic Escape Hotkey (Windows): Ctrl + Alt + S");
                return;
            }
            _ => { i += 1; }
        }
    }

    let mut cfg = AppConfig::load_or_create();
    if force_monitor {
        cfg.protection_mode = "monitor".into();
    }

    let init_ass = assess_kill_chain(&[], "", None, now_epoch_s(), cfg.is_family_pause_active());
    let state = Arc::new(Mutex::new(SharedState {
        config: cfg,
        latest_assessment: init_ass,
        browser_context: None,
        simulated_alert: None,
        incidents: Vec::new(),
        last_alert_popup_s: 0,
        last_webhook_s: 0,
        port,
        scan_count: 0,
    }));

    // 1. Background 500ms Windows Process & Foreground Window Kill-Chain Monitor
    {
        let st_mon = Arc::clone(&state);
        thread::spawn(move || loop {
            let procs = win32::list_processes();
            let fg = win32::foreground_window_title();
            let now = now_epoch_s();

            let (open_alert, webhook_payload) = {
                let mut st = st_mon.lock().unwrap();
                st.scan_count += 1;
                let paused = st.config.is_family_pause_active();
                let ass = assess_kill_chain(&procs, &fg, st.browser_context.as_ref(), now, paused);

                let mut killed = Vec::new();
                if st.config.protection_mode == "active"
                    && !paused
                    && matches!(ass.level, ThreatLevel::High | ThreatLevel::Critical)
                {
                    for p in &ass.remote_tools {
                        if win32::terminate_process(p.pid) {
                            killed.push(format!("{} (PID {})", p.exe_name, p.pid));
                        }
                    }
                }

                let mut should_pop = false;
                let mut wh_job: Option<(String, String, String)> = None;

                if matches!(ass.level, ThreatLevel::High | ThreatLevel::Critical) {
                    if !killed.is_empty() || st.latest_assessment.level != ass.level {
                        let act = if !killed.is_empty() {
                            format!("Auto-terminated unauthorized remote tool(s): {}", killed.join(", "))
                        } else {
                            "Alerted user (Monitor-Only mode or browser-side threat).".into()
                        };
                        st.record_incident(ass.level.as_str(), ass.summary.clone(), act.clone());
                        if st.config.auto_open_alert_screen && now.saturating_sub(st.last_alert_popup_s) > 15 {
                            st.last_alert_popup_s = now;
                            should_pop = true;
                        }
                        if !st.config.family_webhook_url.is_empty() && now.saturating_sub(st.last_webhook_s) > 30 {
                            st.last_webhook_s = now;
                            wh_job = Some((
                                st.config.family_webhook_url.clone(),
                                format!("KindGuard {} Alert", ass.level.as_str().to_uppercase()),
                                format!("{} | {}", ass.summary, act),
                            ));
                        }
                    }
                }
                st.latest_assessment = ass;
                (should_pop, wh_job)
            };

            if open_alert {
                win32::open_url_in_browser(&format!("http://127.0.0.1:{}/?alert=1", port));
            }
            if let Some((url, title, msg)) = webhook_payload {
                send_family_webhook_async(url, title, msg);
            }
            thread::sleep(Duration::from_millis(500));
        });
    }

    // 2. Native Global Windows Panic-Escape Hotkey Thread (Ctrl + Alt + S)
    {
        let st_hk = Arc::clone(&state);
        thread::spawn(move || {
            win32::run_panic_hotkey_loop(move || {
                trigger_panic_escape(&st_hk, "Global Hotkey Ctrl+Alt+S");
            });
        });
    }

    println!("============================================================");
    println!("  KindGuard v0.1.0 — Active Local-Only Scam Shield");
    println!("  Dashboard:    http://127.0.0.1:{}/", port);
    println!("  Panic Hotkey: Ctrl + Alt + S (Windows)");
    println!("  Privacy:      100% Local (Zero Cloud Tracking)");
    println!("============================================================");

    if open_browser {
        win32::open_url_in_browser(&format!("http://127.0.0.1:{}/", port));
    }

    if let Err(e) = start_http_server(state, port) {
        eprintln!("[KindGuard] HTTP server error on 127.0.0.1:{}: {}", port, e);
        std::process::exit(1);
    }
}
