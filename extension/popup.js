chrome.runtime.sendMessage({ type: "GET_STATUS" }, (resp) => {
  const dot = document.getElementById("dot");
  const title = document.getElementById("statusTitle");
  const desc = document.getElementById("statusDesc");

  if (!resp || !resp.daemonOnline || !resp.status) {
    dot.className = "dot warn";
    title.textContent = "Browser Shield Active (Desktop App Offline)";
    desc.textContent = "Fake virus popup & bank DevTools guards are ON. Start kindguard.exe for full remote-access blocking.";
    return;
  }

  const st = resp.status;
  if (st.level === "safe") {
    dot.className = "dot";
    title.textContent = "Protected — All Clear";
    desc.textContent = `Desktop + Browser shields active (${st.protection_mode} mode). Trusted contact: ${st.family_contact_name}.`;
  } else if (st.level === "warning") {
    dot.className = "dot warn";
    title.textContent = "Temporarily Paused (Family PIN)";
    desc.textContent = `Resumes automatically in ${Math.ceil(st.pause_remaining_s / 60)} min.`;
  } else {
    dot.className = "dot crit";
    title.textContent = "ALERT: Possible Scam Detected";
    desc.textContent = st.summary;
  }
});

document.getElementById("btnPanic").onclick = () => {
  chrome.runtime.sendMessage({ type: "PANIC_ESCAPE" }, () => window.close());
};

document.getElementById("btnDash").onclick = () => {
  chrome.tabs.create({ url: "http://127.0.0.1:47821/" });
  window.close();
};
