//! Curated real-world remote-access, scam-theater, and financial/gift-card kill-chain signatures.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatLevel {
    Safe,
    Warning,
    High,
    Critical,
}

impl ThreatLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            ThreatLevel::Safe => "safe",
            ThreatLevel::Warning => "warning",
            ThreatLevel::High => "high",
            ThreatLevel::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub exe_name: String,
    pub full_path: String,
}

#[derive(Debug, Clone)]
pub struct BrowserContext {
    pub active_url: String,
    pub active_title: String,
    pub category: String, // "none", "banking", "crypto", "giftcard", "fake_virus", "remote_download"
    pub devtools_open: bool,
    pub fullscreen_locker: bool,
    pub updated_epoch_s: u64,
}

#[derive(Debug, Clone)]
pub struct KillChainAssessment {
    pub level: ThreatLevel,
    pub score: u32,
    pub remote_tools: Vec<ProcessInfo>,
    pub theater_tools: Vec<ProcessInfo>,
    pub financial_context: bool,
    pub devtools_on_bank: bool,
    pub fake_virus_popup: bool,
    pub summary: String,
    pub plain_english_advice: String,
}

/// 40+ legitimate remote-access tools routinely abused in senior tech-support & bank-refund scams.
/// Stored lowercase without path.
pub const REMOTE_ACCESS_EXES: &[(&str, &str)] = &[
    ("anydesk.exe", "AnyDesk"),
    ("anydesk_client.exe", "AnyDesk"),
    ("teamviewer.exe", "TeamViewer"),
    ("teamviewer_service.exe", "TeamViewer Service"),
    ("teamviewerqs.exe", "TeamViewer QuickSupport"),
    ("tv_w32.exe", "TeamViewer Helper"),
    ("tv_x64.exe", "TeamViewer Helper"),
    ("rustdesk.exe", "RustDesk"),
    ("screenconnect.client.exe", "ConnectWise ScreenConnect"),
    ("screenconnect.windowsclient.exe", "ConnectWise ScreenConnect"),
    ("elsinore.screenconnect.client.exe", "ScreenConnect"),
    ("ultraviewer_desktop.exe", "UltraViewer"),
    ("ultraviewer_service.exe", "UltraViewer Service"),
    ("quickassist.exe", "Microsoft Quick Assist"),
    ("remoting_host.exe", "Chrome Remote Desktop"),
    ("remoting_desktop.exe", "Chrome Remote Desktop"),
    ("splashtop.exe", "Splashtop"),
    ("srserver.exe", "Splashtop Streamer"),
    ("strwinclt.exe", "Splashtop Client"),
    ("sos.exe", "Splashtop SOS"),
    ("splashtopsos.exe", "Splashtop SOS"),
    ("zohoassist.exe", "Zoho Assist"),
    ("za_connect.exe", "Zoho Assist"),
    ("zohomeeting.exe", "Zoho Meeting"),
    ("supremo.exe", "Supremo Remote Desktop"),
    ("supremoservice.exe", "Supremo Service"),
    ("g2ax_comm_customer.exe", "GoToAssist"),
    ("g2ax_user_customer.exe", "GoToAssist"),
    ("gotoassist.exe", "GoToAssist"),
    ("logmein.exe", "LogMeIn"),
    ("logmeinrescue.exe", "LogMeIn Rescue"),
    ("lmi_rescue.exe", "LogMeIn Rescue"),
    ("support-logmeinrescue.exe", "LogMeIn Rescue"),
    ("aeroadmin.exe", "AeroAdmin"),
    ("ammyy.exe", "Ammyy Admin"),
    ("aa_v3.exe", "Ammyy Admin"),
    ("alpemix.exe", "Alpemix"),
    ("isllight.exe", "ISL Light"),
    ("isllightclient.exe", "ISL Light Client"),
    ("dwagent.exe", "DWService Agent"),
    ("meshagent.exe", "MeshCentral Agent"),
    ("ateraagent.exe", "Atera RMM"),
    ("ninjarmmagent.exe", "NinjaOne RMM"),
    ("hoptodesk.exe", "HopToDesk"),
    ("helpwire.exe", "HelpWire"),
    ("remotepc.exe", "RemotePC"),
    ("tvnserver.exe", "TightVNC Server"),
    ("winvnc.exe", "UltraVNC / RealVNC"),
    ("vncserver.exe", "VNC Server"),
    ("showmypc.exe", "ShowMyPC"),
    ("awesun.exe", "AweSun Remote"),
    ("todesk.exe", "ToDesk"),
    ("pcvisit.exe", "pcvisit"),
    ("fastviewer.exe", "FastViewer"),
    ("bomgar-scc.exe", "BeyondTrust / Bomgar"),
    ("fixme.it.exe", "FixMe.IT"),
    ("getscreen.exe", "Getscreen.me"),
    ("parsec.exe", "Parsec"),
    ("parsecd.exe", "Parsec Daemon"),
];

/// Classic "scam theater" utilities scammers open to frighten victims into believing they are hacked.
pub const SCAM_THEATER_EXES: &[(&str, &str)] = &[
    ("eventvwr.exe", "Windows Event Viewer (common scam theater)"),
    ("tree.com", "Directory Tree (common fake virus-scan theater)"),
    ("netstat.exe", "Netstat (common fake hacker-list theater)"),
    ("syskey.exe", "Syskey (account-locking scam tool)"),
    ("msconfig.exe", "System Configuration (scam theater)"),
    ("cleanmgr.exe", "Disk Cleanup (scam theater)"),
];

/// Keywords in foreground window titles or URLs that signal high-risk financial / gift-card targets.
pub const FINANCIAL_KEYWORDS: &[&str] = &[
    "online banking", "sign in to your bank", "chase.com", "bankofamerica", "wellsfargo",
    "citibank", "capitalone", "usbank", "pnc.com", "truist", "barclays", "hsbc", "lloyds",
    "natwest", "santander", "halifax", "nationwide", "monzo", "revolut", "paypal.com",
    "venmo.com", "zellepay", "wise.com", "westernunion", "moneygram", "fidelity.com",
    "vanguard.com", "schwab.com", "coinbase.com", "kraken.com", "binance.com", "crypto.com",
    "robinhood.com", "blockchain.com", "bitcoin atm", "coinflip", "gift card", "giftcard",
    "apple gift", "google play card", "steam card", "target gift", "razer gold",
    "wire transfer", "checking account", "savings account", "account summary",
];

/// Keywords in window titles indicating a fake tech-support virus popup locker.
pub const FAKE_VIRUS_KEYWORDS: &[&str] = &[
    "windows defender security center",
    "windows defender alert",
    "your pc is infected",
    "your computer has been blocked",
    "your computer is locked",
    "call microsoft support immediately",
    "call windows support",
    "trojan spyware alert",
    "error code: #0x",
    "error code: 0x",
    "do not restart your computer",
    "call toll free",
    "microsoft security essentials alert",
];

/// Substrings in executable paths indicating a freshly downloaded / portable dropper.
pub const DROPPER_PATH_MARKERS: &[&str] = &[
    "\\downloads\\",
    "\\appdata\\local\\temp\\",
    "\\desktop\\",
];

pub fn match_remote_tool(proc_info: &ProcessInfo) -> Option<&'static str> {
    let lower = proc_info.exe_name.to_lowercase();
    for &(exe, label) in REMOTE_ACCESS_EXES {
        if lower == exe {
            return Some(label);
        }
    }
    // Catch renamed portable downloads like "AnyDesk (1).exe", "TeamViewerQS_x64.exe", "ScreenConnect.ClientSetup.exe"
    let path_lower = proc_info.full_path.to_lowercase();
    let in_dropper_dir = DROPPER_PATH_MARKERS.iter().any(|m| path_lower.contains(m));
    let stem_hits = [
        ("anydesk", "AnyDesk (downloaded/renamed)"),
        ("teamviewer", "TeamViewer (downloaded/renamed)"),
        ("rustdesk", "RustDesk (downloaded/renamed)"),
        ("screenconnect", "ScreenConnect (downloaded/renamed)"),
        ("connectwise", "ConnectWise (downloaded/renamed)"),
        ("ultraviewer", "UltraViewer (downloaded/renamed)"),
        ("splashtop", "Splashtop (downloaded/renamed)"),
        ("logmeinrescue", "LogMeIn Rescue (downloaded/renamed)"),
        ("zohoassist", "Zoho Assist (downloaded/renamed)"),
        ("supremo", "Supremo (downloaded/renamed)"),
        ("gotoassist", "GoToAssist (downloaded/renamed)"),
        ("aeroadmin", "AeroAdmin (downloaded/renamed)"),
        ("hoptodesk", "HopToDesk (downloaded/renamed)"),
        ("fixme", "FixMe.IT (downloaded/renamed)"),
    ];
    for &(tok, label) in &stem_hits {
        if lower.contains(tok) && (in_dropper_dir || lower.ends_with(".exe")) {
            return Some(label);
        }
    }
    None
}

pub fn match_scam_theater(proc_info: &ProcessInfo) -> Option<&'static str> {
    let lower = proc_info.exe_name.to_lowercase();
    for &(exe, label) in SCAM_THEATER_EXES {
        if lower == exe {
            return Some(label);
        }
    }
    None
}

pub fn is_financial_text(text: &str) -> bool {
    let lower = text.to_lowercase();
    FINANCIAL_KEYWORDS.iter().any(|k| lower.contains(k))
}

pub fn is_fake_virus_text(text: &str) -> bool {
    let lower = text.to_lowercase();
    FAKE_VIRUS_KEYWORDS.iter().any(|k| lower.contains(k))
}

/// Core multi-signal Kill-Chain scoring engine.
pub fn assess_kill_chain(
    processes: &[ProcessInfo],
    foreground_title: &str,
    browser: Option<&BrowserContext>,
    now_epoch_s: u64,
    family_pin_allow_active: bool,
) -> KillChainAssessment {
    let mut remote_tools = Vec::new();
    let mut theater_tools = Vec::new();

    for p in processes {
        if match_remote_tool(p).is_some() {
            remote_tools.push(p.clone());
        } else if match_scam_theater(p).is_some() {
            theater_tools.push(p.clone());
        }
    }

    // Consider browser context fresh if reported within the last 15 seconds
    let fresh_browser = browser.filter(|b| now_epoch_s.saturating_sub(b.updated_epoch_s) <= 15);

    let browser_financial = fresh_browser.map_or(false, |b| {
        matches!(b.category.as_str(), "banking" | "crypto" | "giftcard")
            || is_financial_text(&b.active_url)
            || is_financial_text(&b.active_title)
    });
    let financial_context = browser_financial || is_financial_text(foreground_title);

    let devtools_on_bank = fresh_browser.map_or(false, |b| {
        b.devtools_open
            && (b.category == "banking"
                || is_financial_text(&b.active_url)
                || is_financial_text(&b.active_title))
    });

    let fake_virus_popup = fresh_browser.map_or(false, |b| {
        b.fullscreen_locker || b.category == "fake_virus" || is_fake_virus_text(&b.active_title)
    }) || is_fake_virus_text(foreground_title);

    let has_remote = !remote_tools.is_empty();
    let has_theater = !theater_tools.is_empty();

    let mut score: u32 = 0;
    if has_remote && !family_pin_allow_active {
        score += 55;
        // Extra weight if launched straight from Downloads/Temp (classic cold-call drop)
        if remote_tools.iter().any(|p| {
            let pl = p.full_path.to_lowercase();
            DROPPER_PATH_MARKERS.iter().any(|m| pl.contains(m))
        }) {
            score += 20;
        }
    }
    if has_remote && financial_context {
        score += 45; // CRITICAL: Remote control + bank/crypto/gift-card!
    }
    if has_remote && has_theater {
        score += 35; // CRITICAL: Remote control + Event Viewer / tree / netstat!
    }
    if devtools_on_bank {
        score += 85; // CRITICAL: Fake refund HTML bank balance editing!
    }
    if fake_virus_popup {
        score += 80; // CRITICAL: Fake Microsoft/Defender browser locker!
    }

    let (level, summary, advice) = if devtools_on_bank {
        (
            ThreatLevel::Critical,
            "FAKE REFUND SCAM DETECTED: Developer Tools opened on a banking page!".to_string(),
            "STOP IMMEDIATELY. Scammers open Developer Tools to edit the dollar amount shown on your bank page so it looks like they accidentally over-refunded you. Hang up the phone right now and call your trusted family contact or the number on the back of your bank card.".to_string(),
        )
    } else if has_remote && financial_context && !family_pin_allow_active {
        let names: Vec<String> = remote_tools.iter().map(|p| p.exe_name.clone()).collect();
        (
            ThreatLevel::Critical,
            format!(
                "REMOTE BANKING SCAM KILL-CHAIN: {} active alongside a bank, crypto, or gift-card page!",
                names.join(", ")
            ),
            "STOP IMMEDIATELY. No real bank, government agency (IRS/HMRC/SSA), or tech company will EVER ask you to install remote-access software while signing into your bank or buying gift cards. Hang up the phone and call your trusted family contact.".to_string(),
        )
    } else if fake_virus_popup {
        (
            ThreatLevel::Critical,
            "FAKE VIRUS ALERT POPUP DETECTED: Browser tech-support scam locker!".to_string(),
            "YOU ARE SAFE — YOUR COMPUTER DOES NOT HAVE A VIRUS. That screaming fullscreen warning is a fake browser advertisement trying to scare you into calling a scammer. Never call any phone number shown in a web popup.".to_string(),
        )
    } else if has_remote && has_theater && !family_pin_allow_active {
        let names: Vec<String> = remote_tools.iter().map(|p| p.exe_name.clone()).collect();
        (
            ThreatLevel::Critical,
            format!(
                "TECH-SUPPORT SCAM THEATER: {} running alongside system warning tools!",
                names.join(", ")
            ),
            "STOP IMMEDIATELY. Scammers open Windows Event Viewer or black command windows to show normal computer logs and claim you are hacked. Hang up right now.".to_string(),
        )
    } else if has_remote && !family_pin_allow_active {
        let names: Vec<String> = remote_tools.iter().map(|p| p.exe_name.clone()).collect();
        (
            ThreatLevel::High,
            format!("Unauthorized remote-access software detected: {}", names.join(", ")),
            "Someone may be trying to remotely view or control your computer. If a caller asked you to install this program, hang up immediately. Real family IT helpers can unlock a temporary session with your Family PIN.".to_string(),
        )
    } else if has_remote && family_pin_allow_active {
        (
            ThreatLevel::Warning,
            "Remote-access software is running under a temporary Family-PIN pause.".to_string(),
            "Protection will automatically resume when the Family-PIN timer expires (or click Resume Protection anytime).".to_string(),
        )
    } else {
        (
            ThreatLevel::Safe,
            "All clear — no scam activity or unauthorized remote control detected.".to_string(),
            "KindGuard is quietly watching for remote-access takeovers, fake virus popups, and bank-tampering scams 100% locally on this computer.".to_string(),
        )
    };

    KillChainAssessment {
        level,
        score,
        remote_tools,
        theater_tools,
        financial_context,
        devtools_on_bank,
        fake_virus_popup,
        summary,
        plain_english_advice: advice,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anydesk_plus_bank_is_critical() {
        let procs = vec![ProcessInfo {
            pid: 1234,
            exe_name: "AnyDesk (1).exe".into(),
            full_path: r"C:\Users\Grandma\Downloads\AnyDesk (1).exe".into(),
        }];
        let browser = BrowserContext {
            active_url: "https://secure.chase.com/web/auth/dashboard".into(),
            active_title: "Chase Online Banking".into(),
            category: "banking".into(),
            devtools_open: false,
            fullscreen_locker: false,
            updated_epoch_s: 1000,
        };
        let res = assess_kill_chain(&procs, "Chase Online Banking - Chrome", Some(&browser), 1002, false);
        assert_eq!(res.level, ThreatLevel::Critical);
        assert!(res.score >= 100);
        assert_eq!(res.remote_tools.len(), 1);
    }

    #[test]
    fn test_devtools_on_bank_is_critical() {
        let browser = BrowserContext {
            active_url: "https://www.wellsfargo.com/accounts".into(),
            active_title: "Wells Fargo Account Summary".into(),
            category: "banking".into(),
            devtools_open: true,
            fullscreen_locker: false,
            updated_epoch_s: 1000,
        };
        let res = assess_kill_chain(&[], "Wells Fargo", Some(&browser), 1001, false);
        assert_eq!(res.level, ThreatLevel::Critical);
        assert!(res.devtools_on_bank);
    }

    #[test]
    fn test_family_pin_allows_legit_support() {
        let procs = vec![ProcessInfo {
            pid: 99,
            exe_name: "QuickAssist.exe".into(),
            full_path: r"C:\Program Files\WindowsApps\QuickAssist.exe".into(),
        }];
        let res = assess_kill_chain(&procs, "Quick Assist", None, 1000, true);
        assert_eq!(res.level, ThreatLevel::Warning);
    }

    #[test]
    fn test_normal_browsing_is_safe() {
        let procs = vec![ProcessInfo {
            pid: 42,
            exe_name: "chrome.exe".into(),
            full_path: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
        }];
        let res = assess_kill_chain(&procs, "BBC News - Home", None, 1000, false);
        assert_eq!(res.level, ThreatLevel::Safe);
        assert_eq!(res.score, 0);
    }
}
