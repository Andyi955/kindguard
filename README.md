# KindGuard — Free, Open-Source, Zero-Cloud Senior & Family Scam Shield

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/daemon-Zero--Dependency%20Rust%20(442%20KB)-orange.svg)](daemon/)
[![Privacy](https://img.shields.io/badge/privacy-100%25%20Local%20%C2%B7%20Zero%20Cloud-brightgreen.svg)](#privacy--security-guarantees)
[![Browser](https://img.shields.io/badge/extension-Chrome%20%26%20Edge%20Manifest%20V3-blue.svg)](extension/)

**A 100% free, open-source, zero-cloud Windows + Chrome/Edge guardian that stops remote-access tech-support scams, fake "Windows Defender virus" browser lockers, and fake-refund bank balance scams *before* life savings disappear.**

> **Family Overview & Downloads:** [https://andyi955.github.io/kindguard/](https://andyi955.github.io/kindguard/)
> **1-Click Windows & Extension Downloads:** [GitHub Releases (`v0.1.0`)](https://github.com/Andyi955/kindguard/releases/tag/v0.1.0)

---

## Why KindGuard Exists

Over **\$10B+ every year** is stolen from older and vulnerable people by callers impersonating banks, Microsoft, Apple, Amazon, or the IRS/HMRC. Traditional antivirus and cloud SMS-checking tools miss the real desktop kill-chain because scammers abuse **legitimate signed remote-access software** (`AnyDesk`, `TeamViewer`, `Quick Assist`, `ScreenConnect`, `RustDesk`, `UltraViewer`). Existing dedicated shields charge annual subscriptions and rely on closed-source cloud servers.

**KindGuard is free forever, MIT open-source, built with zero third-party Rust crates, and keeps 100% of screen/browser activity strictly on your family's PC.**

---

## What KindGuard Stops in Real Time

| Scam Kill-Chain | How Scammers Do It | How KindGuard Neutralizes It |
|---|---|---|
| **Remote-Access + Bank/Crypto/Gift-Card Takeover** | Caller talks victim into installing AnyDesk, TeamViewer, Quick Assist, RustDesk, or ScreenConnect and logging into online banking or buying gift cards. | Native Win32 process watcher detects **50+ remote-access tools** (including renamed binaries launched from `Downloads`/`Temp`), auto-terminates unauthorized sessions in Active mode, pops a calm giant-font **STOP** screen with your trusted family member's phone number, and optionally pings your phone. |
| **Fake-Refund DevTools HTML Bank Edit** | Scammer opens `F12` Developer Tools on the victim's bank page, edits `$500` to `$50,500`, and demands an urgent wire transfer or cash courier. | Extension detects `F12` / DevTools opened on banking sites and immediately overlays an un-overrideable Shadow-DOM **STOP** warning explaining the exact fake-refund trick. |
| **Screaming Fullscreen "Virus Alert" Browser Locker** | Malicious web ad locks the browser fullscreen, plays a loud siren, and shows a fake "Windows Defender — Call 1-800-..." trap. | Extension automatically **exits fullscreen**, **mutes the tab & audio**, clears `beforeunload` traps, and shows a calm green **"You Are Safe — That Was a Fake Popup"** screen. |
| **Tech-Support "Scam Theater"** | Scammer opens `eventvwr.exe`, `tree`, or `netstat` over remote desktop to show harmless logs and claim "1,000 hackers are on your network." | Multi-signal kill-chain engine flags remote-access + scam-theater combinations as **CRITICAL** and terminates the remote session. |
| **Instant Panic Escape (`Ctrl + Alt + S`)** | Victim feels pressured or panics during a phone call. | Native Windows global hotkey **`Ctrl + Alt + S`** instantly kills all unauthorized remote-access tools, cancels any pause timer, and opens the calm family-contact screen. |
| **Legitimate Family IT Help** | An adult child legitimately wants to help fix a printer over Quick Assist. | Enter your **Family PIN** (stored as 50,000-round salted SHA-256) to pause remote-tool blocking for 30 minutes — protection auto-resumes automatically! |

---

## 2-Minute Family Setup (Windows + Chrome/Edge)

### Option A — Easy Download (No Coding Required)
1. Download **`kindguard-windows-x64.exe`** and **`kindguard-chrome-edge-extension.zip`** from **[Releases](https://github.com/Andyi955/kindguard/releases/tag/v0.1.0)**.
2. Run **`kindguard-windows-x64.exe`** (no admin rights required!) — it automatically opens your calm setup page at `http://127.0.0.1:47821/`.
3. Enter your **Trusted Family Member Name & Phone Number**, set a **4+ digit Family PIN**, and *(optional)* paste a free **[ntfy.sh](https://ntfy.sh)** topic URL (e.g., `https://ntfy.sh/your-secret-family-topic`) to receive instant phone push alerts if a scam triggers!
4. *(Optional Auto-Start at Login):* Run `kindguard-windows-x64.exe --install-startup` (or run `scripts\install_windows.ps1`).
5. **Install the Chrome / Edge Extension:**
   - Unzip `kindguard-chrome-edge-extension.zip`.
   - Open `chrome://extensions` (or `edge://extensions`), toggle **Developer mode** ON, click **Load unpacked**, and select the unzipped `extension` folder.
6. Click **"🧪 Test Remote + Bank Scam"** on the dashboard to verify the giant calm STOP screen and optional family phone alert work!

### Option B — Build From Source (Auditable in 4 Seconds)
```bash
git clone https://github.com/Andyi955/kindguard.git
cd kindguard

# Zero external crates — builds cleanly with standard rustc/cargo in ~4 seconds!
cd daemon && cargo test && cargo build --release && cd ..

# Run full live end-to-end integration tests (PIN auth, kill-chains, webhook delivery)
pytest -v

# Start KindGuard (or install to Windows Startup via scripts/install_windows.ps1)
./daemon/target/release/kindguard
```

---

## Privacy & Security Guarantees

- **Zero Cloud Servers & Zero Telemetry:** The browser extension talks **only** to `http://127.0.0.1:47821` on your own PC (`host_permissions: ["http://127.0.0.1:47821/*"]`). Nothing is ever sent to any external server unless *you* explicitly configure your own family webhook URL (`ntfy.sh`, Discord, or Slack).
- **Zero Third-Party Rust Crates:** `daemon/Cargo.toml` has **zero** external dependencies (`[dependencies]` is empty) — pure Rust stdlib + direct Win32 FFI (`kernel32`, `user32`, `shell32`), producing a single ~442 KB auditable binary.
- **No Plaintext PINs:** Your Family PIN is hashed with a random 128-bit salt and 50,000 rounds of FIPS 180-4 SHA-256 (`daemon/src/crypto.rs`) and compared in constant time.
- **Zero Admin Rights Needed:** Runs entirely under the user's normal Windows account (`%LOCALAPPDATA%\KindGuard\`).

---

## Repository Structure

```text
kindguard/
├── daemon/
│   ├── Cargo.toml                  # Zero external dependencies!
│   └── src/
│       ├── main.rs                 # 500ms Win32 process/window watcher + Ctrl+Alt+S panic hotkey
│       ├── signatures.rs           # 50+ remote-access tools, scam theater, & kill-chain engine
│       ├── win32.rs                # Safe Win32 Toolhelp32, window title, termination, & hotkey FFI
│       ├── crypto.rs               # Pure-Rust SHA-256 + 50,000-round salted PIN hashing
│       ├── config.rs               # Local JSON settings & incident log persistence
│       ├── alerts.rs               # Optional direct-to-family ntfy.sh / Discord / Slack push alerts
│       ├── server.rs               # Local-only 127.0.0.1 HTTP API
│       └── dashboard.html          # Calm, giant-font senior dashboard & STOP intervention UI
├── extension/                      # Chrome & Edge Manifest V3 extension
│   ├── manifest.json
│   ├── background.js               # Tab auto-muting + local-only 127.0.0.1 bridge
│   ├── content.js                  # Fake virus locker neutralizer, bank DevTools trap, download guard
│   ├── popup.html / popup.js       # Quick status & emergency stop popup
│   └── icons/                      # Shield PNG icons
├── scripts/install_windows.ps1     # One-step no-admin Windows installer
├── tests/test_end_to_end.py        # Live daemon + PIN + kill-chain + webhook E2E test suite
└── docs/index.html                 # Public family overview page
```

---

## License

MIT License — free forever for families, community centers, senior organizations, and security researchers.
