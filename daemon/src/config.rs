//! Local JSON configuration & incident log persistence (%LOCALAPPDATA%\KindGuard\).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{hash_pin, random_hex, verify_pin};

#[derive(Debug, Clone)]
pub struct IncidentRecord {
    pub timestamp_epoch_s: u64,
    pub level: String,
    pub summary: String,
    pub action_taken: String,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub protection_mode: String, // "active" (auto-terminate unauthorized RATs) or "monitor" (alert only)
    pub family_contact_name: String,
    pub family_contact_phone: String,
    pub family_webhook_url: String, // Optional ntfy.sh / Discord / Slack / custom webhook URL
    pub pin_hash: String,           // Salted SHA-256 hash; empty if not configured yet
    pub api_token: String,          // Local shared secret for extension/dashboard mutations
    pub allow_until_epoch_s: u64,   // Temporary Family-PIN remote-help pause window
    pub auto_open_alert_screen: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            protection_mode: "active".into(),
            family_contact_name: "Your Trusted Family Member".into(),
            family_contact_phone: "(Set in Family Settings)".into(),
            family_webhook_url: String::new(),
            pin_hash: String::new(),
            api_token: random_hex(24),
            allow_until_epoch_s: 0,
            auto_open_alert_screen: true,
        }
    }
}

pub fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn config_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("KINDGUARD_DATA_DIR") {
        if !override_dir.trim().is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("KindGuard");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".kindguard");
    }
    PathBuf::from(".kindguard")
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn extract_json_string(src: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let mut search_from = 0;
    while let Some(pos) = src[search_from..].find(&pat) {
        let abs = search_from + pos + pat.len();
        let rest = src[abs..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val = after_colon.trim_start();
            if let Some(after_q) = val.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = after_q.chars();
                while let Some(c) = chars.next() {
                    if c == '"' {
                        return Some(out);
                    }
                    if c == '\\' {
                        if let Some(esc) = chars.next() {
                            match esc {
                                'n' => out.push('\n'),
                                'r' => out.push('\r'),
                                't' => out.push('\t'),
                                '"' => out.push('"'),
                                '\\' => out.push('\\'),
                                '/' => out.push('/'),
                                other => out.push(other),
                            }
                        }
                    } else {
                        out.push(c);
                    }
                }
            }
        }
        search_from = abs;
    }
    None
}

pub fn extract_json_u64(src: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\"", key);
    let pos = src.find(&pat)? + pat.len();
    let rest = src[pos..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if end == 0 { return None; }
    rest[..end].parse::<u64>().ok()
}

pub fn extract_json_bool(src: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{}\"", key);
    let pos = src.find(&pat)? + pat.len();
    let rest = src[pos..].trim_start().strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

impl AppConfig {
    pub fn load_or_create() -> Self {
        let p = config_path();
        if let Ok(raw) = fs::read_to_string(&p) {
            let mut cfg = AppConfig::default();
            if let Some(v) = extract_json_string(&raw, "protection_mode") {
                if v == "active" || v == "monitor" {
                    cfg.protection_mode = v;
                }
            }
            if let Some(v) = extract_json_string(&raw, "family_contact_name") {
                cfg.family_contact_name = v;
            }
            if let Some(v) = extract_json_string(&raw, "family_contact_phone") {
                cfg.family_contact_phone = v;
            }
            if let Some(v) = extract_json_string(&raw, "family_webhook_url") {
                cfg.family_webhook_url = v;
            }
            if let Some(v) = extract_json_string(&raw, "pin_hash") {
                cfg.pin_hash = v;
            }
            if let Some(v) = extract_json_string(&raw, "api_token") {
                if !v.is_empty() {
                    cfg.api_token = v;
                }
            }
            if let Some(v) = extract_json_u64(&raw, "allow_until_epoch_s") {
                cfg.allow_until_epoch_s = v;
            }
            if let Some(v) = extract_json_bool(&raw, "auto_open_alert_screen") {
                cfg.auto_open_alert_screen = v;
            }
            return cfg;
        }
        let cfg = AppConfig::default();
        let _ = cfg.save();
        cfg
    }

    pub fn save(&self) -> std::io::Result<()> {
        let dir = config_dir();
        fs::create_dir_all(&dir)?;
        let json = format!(
            "{{\n  \"protection_mode\": \"{}\",\n  \"family_contact_name\": \"{}\",\n  \"family_contact_phone\": \"{}\",\n  \"family_webhook_url\": \"{}\",\n  \"pin_hash\": \"{}\",\n  \"api_token\": \"{}\",\n  \"allow_until_epoch_s\": {},\n  \"auto_open_alert_screen\": {}\n}}\n",
            json_escape(&self.protection_mode),
            json_escape(&self.family_contact_name),
            json_escape(&self.family_contact_phone),
            json_escape(&self.family_webhook_url),
            json_escape(&self.pin_hash),
            json_escape(&self.api_token),
            self.allow_until_epoch_s,
            self.auto_open_alert_screen
        );
        fs::write(config_path(), json)
    }

    pub fn has_pin(&self) -> bool {
        !self.pin_hash.is_empty()
    }

    pub fn set_pin(&mut self, pin: &str) {
        self.pin_hash = hash_pin(pin);
    }

    pub fn check_pin(&self, pin: &str) -> bool {
        if self.pin_hash.is_empty() {
            return true;
        }
        verify_pin(pin, &self.pin_hash)
    }

    pub fn is_family_pause_active(&self) -> bool {
        self.allow_until_epoch_s > now_epoch_s()
    }
}
