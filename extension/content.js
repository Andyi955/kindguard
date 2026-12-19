// KindGuard Content Script — 100% Local In-Browser Scam Kill-Chain Protection
// Protects against:
//   1. Fake fullscreen "Windows Defender / Microsoft Virus" screaming browser lockers
//   2. Fake-refund bank HTML balance editing via Developer Tools (F12 / Inspect)
//   3. Remote-access takeover occurring while a bank, crypto, or gift-card page is open
//   4. Cold-call remote-access download traps (AnyDesk, TeamViewer, ScreenConnect, etc.)

(function () {
  "use strict";

  // Never run overlays on KindGuard's own localhost dashboard
  if (location.hostname === "127.0.0.1" && location.port === "47821") return;

  const BANK_DOMAINS = [
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com", "citibank.com",
    "capitalone.com", "usbank.com", "pnc.com", "truist.com", "td.com", "ally.com",
    "discover.com", "navyfederal.org", "usaa.com", "barclays.co.uk", "hsbc.co.uk",
    "lloydsbank.com", "natwest.com", "santander.co.uk", "halifax.co.uk",
    "nationwide.co.uk", "monzo.com", "revolut.com", "starlingbank.com",
    "paypal.com", "venmo.com", "zellepay.com", "wise.com", "westernunion.com",
    "moneygram.com", "fidelity.com", "vanguard.com", "schwab.com"
  ];

  const CRYPTO_DOMAINS = [
    "coinbase.com", "kraken.com", "binance.com", "crypto.com", "gemini.com",
    "blockchain.com", "robinhood.com", "coinflip.tech", "bitcoin.com"
  ];

  const REMOTE_DOWNLOAD_DOMAINS = [
    "anydesk.com", "teamviewer.com", "rustdesk.com", "ultraviewer.net",
    "splashtop.com", "screenconnect.com", "connectwise.com", "supremocontrol.com",
    "logmein123.com", "fastsupport.com", "gotoassist.com", "zoho.com/assist",
    "aeroadmin.com", "hoptodesk.com", "helpwire.app", "getscreen.me", "fixme.it"
  ];

  const FAKE_VIRUS_PHRASES = [
    "windows defender security center",
    "windows defender alert",
    "your pc is infected",
    "your computer has been blocked",
    "your computer is locked",
    "call microsoft support",
    "call windows support",
    "trojan spyware alert",
    "do not restart your computer",
    "contact windows helpline",
    "error code: #0x",
    "error code: 0x",
    "access to this pc has been blocked",
    "your ip address was used without your knowledge"
  ];

  const PHONE_REGEX = /\b(?:\+?1[-.\s]?)?(?:800|888|877|866|855|844|833)[-.\s]?\d{3}[-.\s]?\d{4}\b|\b0800[-\s]?\d{3}[-\s]?\d{3,4}\b/;

  function classifyPage() {
    const host = (location.hostname || "").toLowerCase();
    const href = (location.href || "").toLowerCase();
    const title = (document.title || "").toLowerCase();

    if (BANK_DOMAINS.some(d => host === d || host.endsWith("." + d)) ||
        title.includes("online banking") || title.includes("sign in to your bank")) {
      return "banking";
    }
    if (CRYPTO_DOMAINS.some(d => host === d || host.endsWith("." + d)) ||
        title.includes("bitcoin atm") || title.includes("crypto wallet")) {
      return "crypto";
    }
    if (title.includes("gift card") || href.includes("gift-card") || href.includes("giftcard") ||
        title.includes("apple gift") || title.includes("google play card") || title.includes("razer gold")) {
      return "giftcard";
    }
    if (REMOTE_DOWNLOAD_DOMAINS.some(d => href.includes(d))) {
      return "remote_download";
    }
    return "none";
  }

  function detectFakeVirusLocker() {
    const sample = ((document.title || "") + " " + (document.body ? document.body.innerText.slice(0, 3500) : "")).toLowerCase();
    let hits = 0;
    for (const phrase of FAKE_VIRUS_PHRASES) {
      if (sample.includes(phrase)) hits++;
    }
    const hasTollFree = PHONE_REGEX.test(sample);
    const isFs = !!document.fullscreenElement;
    // Require strong multi-signal match to avoid false positives on legitimate security articles
    return (hits >= 2 && (hasTollFree || isFs)) || (hits >= 3);
  }

  let overlayShown = false;
  let bannerShown = false;

  function showCalmOverlay(title, message, variant) {
    if (overlayShown) return;
    overlayShown = true;

    const host = document.createElement("div");
    host.id = "kindguard-safe-overlay";
    host.style.cssText = "position:fixed;inset:0;z-index:2147483647;";
    const shadow = host.attachShadow({ mode: "closed" });

    const accent = variant === "reassure" ? "#0f766e" : "#b91c1c";
    const bg = variant === "reassure" ? "#ecfdf5" : "#fef2f2";

    shadow.innerHTML = `
      <style>
        .wrap { position:fixed; inset:0; background:rgba(15,23,42,0.92); display:grid; place-items:center;
                font-family:"Segoe UI",Inter,system-ui,sans-serif; padding:24px; }
        .box { max-width:680px; width:100%; background:${bg}; border:4px solid ${accent}; border-radius:20px;
               padding:30px 34px; color:#0f172a; box-shadow:0 24px 60px rgba(0,0,0,0.45); }
        .badge { display:inline-block; background:${accent}; color:#fff; font-weight:800; font-size:14px;
                 padding:5px 14px; border-radius:999px; letter-spacing:0.05em; text-transform:uppercase; }
        h1 { margin:14px 0 12px; font-size:30px; line-height:1.2; color:${accent}; }
        p { margin:0 0 18px; font-size:19px; line-height:1.5; }
        .btns { display:flex; gap:12px; flex-wrap:wrap; margin-top:20px; }
        button { font-family:inherit; font-size:17px; font-weight:700; padding:14px 22px; border-radius:12px;
                 border:2px solid transparent; cursor:pointer; }
        .primary { background:${accent}; color:#fff; }
        .sec { background:#fff; color:#0f172a; border-color:#cbd5e1; }
      </style>
      <div class="wrap">
        <div class="box">
          <span class="badge">KindGuard Scam Shield</span>
          <h1></h1>
          <p></p>
          <div class="btns">
            <button class="primary" id="kgPanic">🛑 Stop Remote Access &amp; Open Safety Screen</button>
            <button class="sec" id="kgDismiss">I Understand — Close Warning</button>
          </div>
        </div>
      </div>
    `;
    shadow.querySelector("h1").textContent = title;
    shadow.querySelector("p").textContent = message;
    shadow.getElementById("kgPanic").onclick = () => {
      chrome.runtime.sendMessage({ type: "PANIC_ESCAPE" });
    };
    shadow.getElementById("kgDismiss").onclick = () => {
      host.remove();
      overlayShown = false;
    };
    document.documentElement.appendChild(host);
  }

  function showGentleDownloadReminder() {
    if (bannerShown) return;
    bannerShown = true;
    const host = document.createElement("div");
    host.id = "kindguard-download-banner";
    host.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:2147483646;";
    const shadow = host.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .bar { background:#fffbeb; border-bottom:3px solid #d97706; color:#78350f; padding:12px 20px;
               font-family:"Segoe UI",Inter,system-ui,sans-serif; font-size:16px;
               display:flex; align-items:center; justify-content:space-between; gap:14px; }
        button { background:#d97706; color:#fff; border:none; padding:7px 14px; border-radius:8px;
                 font-weight:700; cursor:pointer; font-size:14px; }
      </style>
      <div class="bar">
        <span><strong>⚠️ KindGuard Reminder:</strong> This site offers remote-control software. Real banks, Microsoft, Apple, and government agencies will <strong>NEVER</strong> ask you to install this over the phone.</span>
        <button id="kgClose">Dismiss</button>
      </div>
    `;
    shadow.getElementById("kgClose").onclick = () => host.remove();
    document.documentElement.appendChild(host);
  }

  function neutralizeFakeVirusLocker() {
    // 1. Break fullscreen trap
    if (document.fullscreenElement && document.exitFullscreen) {
      document.exitFullscreen().catch(() => {});
    }
    // 2. Silence screaming alarm audio/video
    document.querySelectorAll("audio, video").forEach(el => {
      try { el.pause(); el.muted = true; } catch (_) {}
    });
    // 3. Neutralize beforeunload browser lock
    window.onbeforeunload = null;
    // 4. Show calm reassurance screen
    showCalmOverlay(
      "You Are Safe — That Was a Fake Virus Popup",
      "Your computer does NOT have a virus. That screaming fullscreen warning is a fake web advertisement trying to scare you into calling a scammer. Close this browser tab and never call any number shown on screen.",
      "reassure"
    );
  }

  let devtoolsSuspected = false;

  function reportState(forceFakeVirus) {
    const category = classifyPage();
    const fakeVirus = forceFakeVirus || detectFakeVirusLocker();
    if (fakeVirus) {
      neutralizeFakeVirusLocker();
    } else if (category === "remote_download") {
      showGentleDownloadReminder();
    }

    // Heuristic check for docked DevTools on banking pages
    const widthGap = (window.outerWidth - window.innerWidth) > 180;
    const heightGap = (window.outerHeight - window.innerHeight) > 180;
    const devtoolsOpen = devtoolsSuspected || (category === "banking" && (widthGap || heightGap));

    if (category === "banking" && devtoolsOpen) {
      showCalmOverlay(
        "STOP — Developer Tools Opened on Your Bank Page",
        "Scammers open browser Developer Tools (F12) on banking sites to fake an accidental $20,000 over-refund and trick you into wiring money or buying gift cards. Hang up the phone immediately and call your trusted family contact.",
        "critical"
      );
    }

    if (category !== "none" || fakeVirus || devtoolsOpen) {
      chrome.runtime.sendMessage(
        {
          type: "BROWSER_EVENT",
          payload: {
            url: location.href,
            title: document.title || "",
            category: fakeVirus ? "fake_virus" : category,
            devtools_open: devtoolsOpen,
            fullscreen_locker: fakeVirus
          }
        },
        (resp) => {
          if (chrome.runtime.lastError || !resp || !resp.assessment) return;
          const a = resp.assessment;
          if (a.level === "critical" || (a.remote_active && (category === "banking" || category === "crypto" || category === "giftcard"))) {
            showCalmOverlay(
              "STOP — Remote Control Active While Bank/Payment Page Is Open",
              a.advice || "Someone may be remotely controlling your computer while your bank or payment site is open. Hang up immediately and call your trusted family contact.",
              "critical"
            );
          }
        }
      );
    }
  }

  // Catch F12 / Ctrl+Shift+I / Ctrl+Shift+J on banking pages immediately
  window.addEventListener("keydown", (e) => {
    const isDevtoolsKey = e.key === "F12" || (e.ctrlKey && e.shiftKey && ["I", "J", "C", "i", "j", "c"].includes(e.key));
    if (isDevtoolsKey && classifyPage() === "banking") {
      devtoolsSuspected = true;
      reportState(false);
    }
  }, true);

  // Re-check on fullscreen entry (classic fake-virus popup trigger!)
  document.addEventListener("fullscreenchange", () => {
    if (document.fullscreenElement && detectFakeVirusLocker()) {
      reportState(true);
    }
  });

  // Initial scan + periodic lightweight check (every 4s) for active bank/remote cross-signal
  reportState(false);
  setInterval(() => reportState(false), 4000);
})();
