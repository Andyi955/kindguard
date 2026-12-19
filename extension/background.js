// KindGuard Manifest V3 Background Service Worker
// Communicates STRICTLY with local 127.0.0.1:47821 — ZERO external servers, ZERO telemetry.

const DAEMON_BASE = "http://127.0.0.1:47821";

async function postLocal(path, payload) {
  try {
    const resp = await fetch(DAEMON_BASE + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {})
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch (_) {
    return null; // Daemon not running — browser-side shield still operates standalone!
  }
}

async function getLocalStatus() {
  try {
    const resp = await fetch(DAEMON_BASE + "/api/status");
    if (!resp.ok) return null;
    return await resp.json();
  } catch (_) {
    return null;
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return false;

  if (msg.type === "BROWSER_EVENT") {
    // If content script detected a screaming fake virus popup, mute the tab immediately!
    if (msg.payload && msg.payload.fullscreen_locker && sender.tab && sender.tab.id != null) {
      chrome.tabs.update(sender.tab.id, { muted: true }).catch(() => {});
    }
    postLocal("/api/browser-event", msg.payload).then(res => {
      sendResponse({ daemonOnline: !!res, assessment: res });
    });
    return true;
  }

  if (msg.type === "PANIC_ESCAPE") {
    postLocal("/api/panic", {}).then(res => {
      chrome.tabs.create({ url: DAEMON_BASE + "/?alert=1" }).catch(() => {});
      sendResponse({ ok: true, result: res });
    });
    return true;
  }

  if (msg.type === "GET_STATUS") {
    getLocalStatus().then(st => {
      sendResponse({ daemonOnline: !!st, status: st });
    });
    return true;
  }

  return false;
});
