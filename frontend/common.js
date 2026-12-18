const keysToggleBtn = document.getElementById("keys-toggle-btn");
const keysCloseBtn = document.getElementById("keys-close-btn");
const keysDrawer = document.getElementById("keys-drawer");
const keysGrid = document.getElementById("keys-grid");
const keysCount = document.getElementById("keys-count");

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso || "—";
  }
}


const notice = document.createElement("p");
notice.setAttribute("role", "status");
notice.className = "muted";
keysGrid.after(notice);

function renderKeys(keys) {
  keysCount.textContent = `${keys.filter(k => k.configured).length}/${keys.length}`;
  keysGrid.replaceChildren();
  for (const key of keys) {
    const row = document.createElement("div");
    row.className = "key-item";
    const info = document.createElement("div");
    info.textContent = key.label;
    const badge = document.createElement("small");
    badge.className = key.configured ? "key-badge-set" : "key-badge-empty";
    badge.textContent = key.cached ? "Cached" : key.configured ? "Server default" : "Not set";
    info.append(badge);
    row.append(info);
    keysGrid.append(row);
  }
}

const API = "http://127.0.0.1:8000";
async function loadHealth() {
  try {
    const res = await fetch(API + "/providers");
    if (!res.ok) throw Error();
    renderKeys(await res.json());
  } catch {
    notice.textContent = "API key status unavailable.";
  }
}

function toggleKeys() {
  const open = keysDrawer.classList.toggle("hidden") === false;
  keysToggleBtn.setAttribute("aria-expanded", String(open));

  notice.textContent = "";
  if (open) loadHealth();
  if (!open) keysToggleBtn.focus();
}
keysToggleBtn.setAttribute("aria-controls", "keys-drawer");
keysToggleBtn.setAttribute("aria-expanded", "false");
keysToggleBtn.onclick = keysCloseBtn.onclick = toggleKeys;
loadHealth();

// Report and history values share a page with key entry. Render them as text.
function safeHtml(strings, ...values) {
  const escapes = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return values.reduce((html, value, index) =>
    html + String(value).replace(/[&<>"']/g, ch => escapes[ch]) + strings[index + 1], strings[0]);
}

function toReport(item) {
  const data = item.data || item;
  const checked = new Date(item.timestamp * 1000).toISOString();
  const providers = [
    ["virustotal", "VirusTotal", "Engine detections"],
    ["threatfox", "ThreatFox", "Malware indicators"],
    ["otx", "AlienVault OTX", "Threat pulses"]
  ];
  const results = providers.map(([key, source, role]) => {
    const value = data[key];
    const status = !value ? "No record" : value.malicious ? "Flagged" : "Info";
    let finding = "No finding returned or stored.";
    if (value) {
      if (key === "virustotal") finding = Object.entries(value.vt_stats || {}).map(([k,v]) => k+": "+v).join(" · ") || "No engine statistics.";
      if (key === "threatfox") finding = [value.matches+" matches",value.malware,value.threat_type].filter(Boolean).join(" · ");
      if (key === "otx") finding = value.pulse_count+" associated pulses";
    }
    return {source, role, status, finding, date: checked};
  });
  const flags = item.flags;
  const feed = data.source === "criminalip_c2";
  const verdict = item.verdict || "Unscored";
  const warning = feed ? "C2 feed entry. Flags may be inferred." :
    results.every(r => r.status === "No record") ? "No provider details available. Reputation is unverified." :
    "Missing findings do not establish safety.";
  return {
    id:item.id, raw:item, results, checked_at:checked, mode:item.source,
    target:item.ip || item.value || item.sha256 || item.filename,
    ioc_type:item.ip || item.type === "ip" ? "ip" : "sha256",
    risk_score:flags == null ? "—" : Math.round(flags*100/3),
    risk_level:flags == null ? "Unknown" : flags >= 2 ? "High" : flags ? "Medium" : "Low",
    risk_factors:[verdict, "Source: "+item.source, ...results.filter(r=>r.status==="Flagged").map(r=>r.source)],
    note:[item.filename, data.country, data.as_owner, warning].filter(Boolean).join(" · "),
    flagged_count:flags ?? "—", provider_count:3,
    opensearch:{stored:!!item.id,id:item.id,reason:"Saved"},
    ai_summary:{provider:"Consensus",summary: "Verdict: "+verdict+". "+(flags ?? "Unknown")+" of 3 flags recorded via "+item.source+". "+warning}
  };
}

document.getElementById("sync")?.addEventListener("click", async function(){
  this.disabled = true;
  this.textContent = "Syncing…";
  try {
    const res = await fetch(API+"/feeds/sync",{method:"POST"});
    if (!res.ok) throw Error();
    this.textContent = (await res.json()).stored+" entries synced";
  } catch { this.textContent = "Sync failed · Retry"; }
  finally { this.disabled = false; }
});

const legacy = {"#home":"/","#scan":"/scan.html","#analyzer":"/analyzed.html","#database":"/database.html"};
if (legacy[location.hash]) location.replace(legacy[location.hash]);
