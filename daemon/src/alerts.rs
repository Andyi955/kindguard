//! Optional local-to-family push notification dispatcher (ntfy.sh / Discord / Slack / generic webhook).
//! Zero third-party cloud middleman — alerts go directly from this PC ONLY if the user configures a URL.

use std::process::{Command, Stdio};
use std::thread;

use crate::config::json_escape;

/// Send a rate-limited alert directly to a user-configured family webhook URL in a background thread.
pub fn send_family_webhook_async(webhook_url: String, title: String, message: String) {
    let url = webhook_url.trim().to_string();
    if url.is_empty() || (!url.starts_with("https://") && !url.starts_with("http://127.0.0.1")) {
        return;
    }
    thread::spawn(move || {
        let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
        let is_ntfy = url.contains("ntfy.sh/") || url.contains("/ntfy/");
        let is_discord = url.contains("discord.com/api/webhooks/") || url.contains("discordapp.com/api/webhooks/");
        let is_slack = url.contains("hooks.slack.com/");

        let mut cmd = Command::new(curl_bin);
        cmd.args(["--silent", "--show-error", "--max-time", "6", "-X", "POST"]);

        if is_ntfy {
            cmd.args(["-H", &format!("Title: {}", title)]);
            cmd.args(["-H", "Priority: urgent"]);
            cmd.args(["-H", "Tags: rotating_light,shield"]);
            cmd.args(["-d", &message]);
        } else if is_discord {
            let payload = format!(
                "{{\"content\":\"**{}**\\n{}\"}}",
                json_escape(&title),
                json_escape(&message)
            );
            cmd.args(["-H", "Content-Type: application/json", "-d", &payload]);
        } else if is_slack {
            let payload = format!(
                "{{\"text\":\"*{}\\n* {}\"}}",
                json_escape(&title),
                json_escape(&message)
            );
            cmd.args(["-H", "Content-Type: application/json", "-d", &payload]);
        } else {
            let payload = format!(
                "{{\"source\":\"KindGuard\",\"title\":\"{}\",\"message\":\"{}\"}}",
                json_escape(&title),
                json_escape(&message)
            );
            cmd.args(["-H", "Content-Type: application/json", "-d", &payload]);
        }

        cmd.arg(&url)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = cmd.status();
    });
}
