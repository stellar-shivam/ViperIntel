const rangeSelect = document.getElementById("dash-range");
const refreshBtn = document.getElementById("dash-refresh-btn");
const syncBtn = document.getElementById("dash-sync-btn");
const healthPill = document.getElementById("dash-health-pill");
const healthDot = document.getElementById("dash-health-dot");
const healthText = document.getElementById("dash-health-text");
const dashError = document.getElementById("dash-error");
const tooltip = document.getElementById("dash-tooltip");
const intelFilter = document.getElementById("intel-filter");

const VERDICT_META = [
  { key: "harmful", label: "Harmful", color: "#ef4444" },
  { key: "suspicious", label: "Suspicious", color: "#f59e0b" },
  { key: "low_risk", label: "Low Risk", color: "#38bdf8" },
  { key: "clean", label: "Clean", color: "#44efbf" },
];

let dashboardData = null;
let verdictMode = "combined";
let threatTab = "c2_targets";

function ordinal(n) {
  const s = ["TH", "ST", "ND", "RD"];
  const v = n % 100;
  return `${n}${s[(v - 20) % 10] || s[v] || s[0]}`;
}

function relativeTime(epochSec) {
  if (!epochSec) return "RECENT";
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - epochSec);
  if (diff < 60) return "JUST NOW";
  if (diff < 3600) {
    const mins = Math.floor(diff / 60);
    return `${mins} MIN${mins === 1 ? "" : "S"} AGO`;
  }
  if (diff < 86400) {
    const hrs = Math.floor(diff / 3600);
    return `${hrs} HOUR${hrs === 1 ? "" : "S"} AGO`;
  }
  const days = Math.floor(diff / 86400);
  if (days < 30) return `${days} DAY${days === 1 ? "" : "S"} AGO`;
  return shortDate(epochSec);
}

function shortDate(epochSec) {
  if (!epochSec) return "—";
  return new Date(epochSec * 1000)
    .toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })
    .toUpperCase();
}

function targetHref(id, indicator) {
  if (id) return `/analyzed.html?id=${encodeURIComponent(id)}`;
  if (indicator) return `/scan.html?ioc=${encodeURIComponent(indicator)}`;
  return "/database.html";
}

function showTooltip(event, htmlContent) {
  tooltip.innerHTML = htmlContent;
  tooltip.classList.remove("hidden");
  const pad = 14;
  const rect = tooltip.getBoundingClientRect();
  let x = event.clientX + pad;
  let y = event.clientY - rect.height - 10;
  if (x + rect.width > window.innerWidth - 10) x = event.clientX - rect.width - pad;
  if (y < 10) y = event.clientY + pad;
  tooltip.style.left = `${x}px`;
  tooltip.style.top = `${y}px`;
}

function hideTooltip() {
  tooltip.classList.add("hidden");
}

function attachTooltip(el, htmlContent) {
  el.addEventListener("mousemove", (e) => showTooltip(e, htmlContent));
  el.addEventListener("mouseleave", hideTooltip);
}

function renderDonut() {
  const container = document.getElementById("verdict-chart");
  const dataset = dashboardData?.verdict_breakdown?.[verdictMode];
  if (!dataset || !dataset.total) {
    container.innerHTML = `<p class="muted">No verdict data recorded in this timeframe.</p>`;
    return;
  }

  const total = dataset.total;
  const radius = 56;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  const segments = VERDICT_META
    .map((m) => ({ ...m, count: dataset.counts?.[m.key] || 0 }))
    .filter((s) => s.count > 0);

  const svgCircles = segments
    .map((seg) => {
      const len = (seg.count / total) * circumference;
      const gap = segments.length > 1 ? 3 : 0;
      const dash = `${Math.max(2, len - gap)} ${circumference}`;
      const dashOffset = -offset;
      offset += len;
      const pct = Math.round((seg.count * 100) / total);
      return `<circle class="donut-seg" cx="76" cy="76" r="${radius}" fill="none" stroke="${seg.color}" stroke-width="15" stroke-dasharray="${dash}" stroke-dashoffset="${dashOffset}" data-label="${seg.label}" data-count="${seg.count}" data-pct="${pct}"></circle>`;
    })
    .join("");

  const legendHtml = VERDICT_META.map((m) => {
    const count = dataset.counts?.[m.key] || 0;
    const pct = total ? Math.round((count * 100) / total) : 0;
    return safeHtml`
      <div class="donut-legend-row">
        <span class="donut-legend-key">
          <i class="dot" style="background:${m.color}"></i>
          <span>${m.label}</span>
        </span>
        <span class="donut-legend-val">${count} <small>${pct}%</small></span>
      </div>`;
  }).join("");

  container.innerHTML = `
    <div class="donut-figure">
      <svg viewBox="0 0 152 152" class="donut-svg" aria-label="Verdict distribution donut chart">
        <circle cx="76" cy="76" r="${radius}" fill="none" stroke="rgba(145, 182, 214, 0.1)" stroke-width="15"></circle>
        <g transform="rotate(-90 76 76)">${svgCircles}</g>
      </svg>
      <div class="donut-center">
        <strong>${total}</strong>
        <span>${verdictMode === "scans" ? "TOTAL SCANS" : "TOTAL IOCS"}</span>
      </div>
    </div>
    <div class="donut-legend">${legendHtml}</div>`;

  container.querySelectorAll(".donut-seg").forEach((seg) => {
    attachTooltip(
      seg,
      safeHtml`<strong>${seg.dataset.label}</strong>: ${seg.dataset.count} (${seg.dataset.pct}%)`
    );
  });
}

function renderCountries() {
  const container = document.getElementById("country-chart");
  const rows = dashboardData?.hosts_by_country || [];
  if (!rows.length) {
    container.innerHTML = `<p class="muted">No country attribution available yet. Sync the C2 feed or scan IPs.</p>`;
    return;
  }

  const maxVal = Math.max(...rows.map((r) => r.count), 1);
  const ticks = [maxVal, Math.ceil(maxVal * 0.66), Math.ceil(maxVal * 0.33), 0];
  const uniqueTicks = [...new Set(ticks)];

  const barsHtml = rows
    .slice(0, 7)
    .map((row, idx) => {
      const pct = Math.max(8, Math.round((row.count / maxVal) * 100));
      const tone = idx === 0 ? "#ef4444" : idx <= 2 ? "#f59e0b" : "#44efbf";
      return safeHtml`
        <div class="bar-col" data-country="${row.country}" data-count="${row.count}">
          <span class="bar-val">${row.count}</span>
          <div class="bar-track">
            <div class="bar-fill" style="height:${pct}%; --bar-color:${tone}"></div>
          </div>
          <span class="bar-label">${row.country}</span>
        </div>`;
    })
    .join("");

  container.innerHTML = `
    <div class="bars-layout">
      <div class="bars-yaxis" aria-hidden="true">
        ${uniqueTicks.map((t) => `<span>${t}</span>`).join("")}
      </div>
      <div class="bars-plot">${barsHtml}</div>
    </div>`;

  container.querySelectorAll(".bar-col").forEach((col) => {
    attachTooltip(col, safeHtml`<strong>${col.dataset.country}</strong>: ${col.dataset.count} hosts`);
  });
}

function renderSevere() {
  const container = document.getElementById("severe-list");
  const rows = dashboardData?.severe_indicators || [];
  if (!rows.length) {
    container.innerHTML = `<p class="muted">No harmful or suspicious indicators detected in this window.</p>`;
    return;
  }

  container.innerHTML = rows
    .slice(0, 6)
    .map((row) => {
      const isCrit = row.verdict === "harmful";
      const badgeCls = isCrit ? "risk-high" : "risk-medium";
      const badgeText = isCrit ? "Critical" : "High";
      return safeHtml`
        <a class="dash-row-link" href="${targetHref(row.id, row.indicator)}">
          <div class="dash-row-main">
            <span class="dash-mono-title">${row.indicator}</span>
            <span class="dash-row-sub">${row.subtitle}</span>
          </div>
          <div class="dash-row-right">
            <span class="risk-badge ${badgeCls}">${badgeText}</span>
            <span class="dash-time-tag">${relativeTime(row.timestamp)}</span>
          </div>
        </a>`;
    })
    .join("");
}

function renderIntelFeed() {
  const container = document.getElementById("intel-feed-list");
  const allRows = dashboardData?.intel_feed || [];
  const filterVal = intelFilter.value;
  const rows = allRows.filter((r) => {
    if (filterVal === "criminalip_c2") return r.source === "criminalip_c2";
    if (filterVal === "lookups") return r.source !== "criminalip_c2";
    return true;
  });

  if (!rows.length) {
    container.innerHTML = `<p class="muted">No threat intelligence entries match this filter.</p>`;
    return;
  }

  container.innerHTML = rows
    .slice(0, 5)
    .map((row) => {
      const kindCls =
        row.badge_kind === "danger"
          ? "feed-tag-danger"
          : row.badge_kind === "warn"
            ? "feed-tag-warn"
            : "feed-tag-ok";
      return safeHtml`
        <a class="dash-feed-item" href="${targetHref(row.id, row.indicator)}">
          <div class="dash-feed-top">
            <span class="feed-tag ${kindCls}">${row.badge}</span>
            <span class="dash-time-tag">${shortDate(row.timestamp)}</span>
          </div>
          <div class="dash-feed-headline">${row.headline}</div>
          <div class="dash-feed-meta">${row.meta}</div>
        </a>`;
    })
    .join("");
}

function renderLatestReports() {
  const container = document.getElementById("latest-reports-list");
  const rows = dashboardData?.latest_reports || [];
  if (!rows.length) {
    container.innerHTML = `<p class="muted">No scan reports recorded yet. Run a scan to populate history.</p>`;
    return;
  }

  container.innerHTML = rows
    .slice(0, 5)
    .map((row) => {
      const vCls =
        row.verdict === "harmful"
          ? "status-flagged"
          : row.verdict === "suspicious" || row.verdict === "low_risk"
            ? "status-unknown"
            : "status-norecord";
      return safeHtml`
        <a class="dash-report-row" href="${targetHref(row.id, row.indicator)}">
          <div class="dash-report-left">
            <span class="dash-time-tag">${relativeTime(row.timestamp)}</span>
            <span class="dash-report-title">${row.indicator}</span>
          </div>
          <span class="status-tag ${vCls}">${row.category}</span>
        </a>`;
    })
    .join("");
}

function renderTopThreats() {
  const container = document.getElementById("top-threats-list");
  const rows = dashboardData?.top_threats?.[threatTab] || [];
  if (!rows.length) {
    container.innerHTML = `<p class="muted">No aggregated entries available for this category.</p>`;
    return;
  }

  const maxCount = Math.max(...rows.map((r) => r.count), 1);
  container.innerHTML = rows
    .slice(0, 8)
    .map((row, idx) => {
      const pct = Math.round((row.count / maxCount) * 100);
      return safeHtml`
        <div class="dash-rank-row">
          <span class="dash-rank-num">${ordinal(idx + 1)}</span>
          <div class="dash-rank-body">
            <div class="dash-rank-top">
              <span class="dash-rank-name">${row.name}</span>
              <span class="dash-rank-count">${row.count}</span>
            </div>
            <div class="dash-rank-bar"><span style="width:${pct}%"></span></div>
          </div>
        </div>`;
    })
    .join("");
}

function renderTrendChart() {
  const container = document.getElementById("trend-chart");
  const points = dashboardData?.timeline || [];
  if (!points.length) {
    container.innerHTML = `<p class="muted">No timeline activity recorded for this range.</p>`;
    return;
  }

  const width = 620;
  const height = 210;
  const pad = { top: 14, right: 16, bottom: 28, left: 34 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const maxY = Math.max(
    1,
    ...points.flatMap((p) => [p.harmful || 0, p.suspicious || 0, p.low_risk || 0, p.clean || 0])
  );

  const xAt = (idx) =>
    points.length === 1 ? pad.left + plotW / 2 : pad.left + (idx / (points.length - 1)) * plotW;
  const yAt = (val) => pad.top + plotH - (val / maxY) * plotH;

  const yTicks = [maxY, Math.ceil(maxY / 2), 0];
  const gridSvg = [...new Set(yTicks)]
    .map((t) => {
      const y = yAt(t).toFixed(1);
      return `
        <line x1="${pad.left}" y1="${y}" x2="${width - pad.right}" y2="${y}" stroke="rgba(145, 182, 214, 0.12)" stroke-dasharray="3 3"/>
        <text x="${pad.left - 8}" y="${Number(y) + 4}" text-anchor="end" fill="#a2b1c1" font-size="10" font-family="var(--font-mono)">${t}</text>`;
    })
    .join("");

  const seriesSvg = VERDICT_META.map((m) => {
    const coords = points.map((p, idx) => `${xAt(idx).toFixed(1)},${yAt(p[m.key] || 0).toFixed(1)}`);
    const pathD = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c}`).join(" ");
    const dots = points
      .map(
        (p, idx) =>
          `<circle class="trend-pt" cx="${xAt(idx).toFixed(1)}" cy="${yAt(p[m.key] || 0).toFixed(1)}" r="3.4" fill="${m.color}" stroke="#070c11" stroke-width="1.5" data-label="${p.label}" data-series="${m.label}" data-val="${p[m.key] || 0}"></circle>`
      )
      .join("");
    return `<path d="${pathD}" fill="none" stroke="${m.color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"></path>${dots}`;
  }).join("");

  const step = Math.max(1, Math.ceil(points.length / 6));
  const xLabelsSvg = points
    .map((p, idx) => {
      if (idx % step !== 0 && idx !== points.length - 1) return "";
      return safeHtml`<text x="${xAt(idx).toFixed(1)}" y="${height - 6}" text-anchor="middle" fill="#a2b1c1" font-size="10" font-family="var(--font-mono)">${p.label}</text>`;
    })
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 ${width} ${height}" class="trend-svg" role="img" aria-label="Detections over time by verdict">
      ${gridSvg}
      ${seriesSvg}
      ${xLabelsSvg}
    </svg>`;

  container.querySelectorAll(".trend-pt").forEach((pt) => {
    attachTooltip(
      pt,
      safeHtml`<strong>${pt.dataset.label}</strong> · ${pt.dataset.series}: ${pt.dataset.val}`
    );
  });
}

function renderTopActors() {
  const container = document.getElementById("top-actors-grid");
  const actors = dashboardData?.top_actors;
  const ips = actors?.flagged_ips || [];
  const asns = actors?.as_owners || [];

  if (!ips.length && !asns.length) {
    container.innerHTML = `<p class="muted">No flagged IPs or AS owner attributions recorded yet.</p>`;
    return;
  }

  const leftHtml = ips.length
    ? ips
        .slice(0, 6)
        .map(
          (row, idx) => safeHtml`
            <a class="dash-actor-row" href="${targetHref(row.id, row.indicator)}">
              <span class="dash-rank-num">${ordinal(idx + 1)}</span>
              <span class="dash-actor-flag">${row.country || "—"}</span>
              <span class="dash-mono-title">${row.indicator}</span>
            </a>`
        )
        .join("")
    : `<p class="muted">No flagged IPs in range.</p>`;

  const rightHtml = asns.length
    ? asns
        .slice(0, 6)
        .map(
          (row, idx) => safeHtml`
            <div class="dash-actor-row dash-actor-static">
              <span class="dash-rank-num">${ordinal(idx + 1)}</span>
              <span class="dash-actor-asn">${row.name}</span>
              <span class="dash-rank-count">${row.count}</span>
            </div>`
        )
        .join("")
    : `<p class="muted">Run direct IP lookups to populate AS owners.</p>`;

  container.innerHTML = `
    <div class="actors-col">
      <div class="actors-col-title">Flagged IPs</div>
      ${leftHtml}
    </div>
    <div class="actors-col">
      <div class="actors-col-title">AS Owners</div>
      ${rightHtml}
    </div>`;
}

function renderAll() {
  if (!dashboardData) return;
  const s = dashboardData.summary || {};
  document.getElementById("chip-targets").textContent = `${s.unique_targets ?? 0} targets`;
  document.getElementById("chip-countries").textContent = `${s.unique_countries ?? 0} countries`;

  renderDonut();
  renderCountries();
  renderSevere();
  renderIntelFeed();
  renderLatestReports();
  renderTopThreats();
  renderTrendChart();
  renderTopActors();
}

async function loadDashboard() {
  dashError.classList.add("hidden");
  const range = rangeSelect.value;

  try {
    const [healthRes, dashRes] = await Promise.all([
      fetch(`${API}/health`),
      fetch(`${API}/dashboard?range=${encodeURIComponent(range)}`),
    ]);
    if (!dashRes.ok) throw new Error("Dashboard endpoint failed");

    const health = healthRes.ok ? await healthRes.json() : { opensearch: false };
    dashboardData = await dashRes.json();

    const s = dashboardData.summary || {};
    const online = Boolean(health.opensearch);
    healthDot.className = `status-dot ${online ? "online" : "offline"}`;
    healthPill.classList.toggle("is-online", online);
    healthText.textContent = online
      ? `OpenSearch Live · ${s.total_ips ?? 0} IPs · ${s.total_scans ?? 0} Scans`
      : "OpenSearch Offline";

    renderAll();
  } catch {
    healthDot.className = "status-dot offline";
    healthText.textContent = "Backend Unreachable";
    dashError.textContent = "Could not load dashboard metrics from FastAPI. Ensure uvicorn and OpenSearch are running.";
    dashError.classList.remove("hidden");
  }
}

document.querySelectorAll("[data-verdict-mode]").forEach((btn) => {
  btn.addEventListener("click", () => {
    verdictMode = btn.dataset.verdictMode;
    document.querySelectorAll("[data-verdict-mode]").forEach((b) => b.classList.toggle("active", b === btn));
    renderDonut();
  });
});

document.querySelectorAll("[data-threat-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    threatTab = btn.dataset.threatTab;
    document.querySelectorAll("[data-threat-tab]").forEach((b) => b.classList.toggle("active", b === btn));
    renderTopThreats();
  });
});

intelFilter.addEventListener("change", renderIntelFeed);
rangeSelect.addEventListener("change", loadDashboard);
refreshBtn.addEventListener("click", loadDashboard);

syncBtn.addEventListener("click", async () => {
  syncBtn.disabled = true;
  syncBtn.textContent = "Syncing…";
  try {
    const res = await fetch(`${API}/feeds/sync`, { method: "POST" });
    if (!res.ok) throw new Error();
    const out = await res.json();
    syncBtn.textContent = `${out.stored} Synced`;
    await loadDashboard();
  } catch {
    syncBtn.textContent = "Sync Failed";
  } finally {
    setTimeout(() => {
      syncBtn.textContent = "Sync C2 Feed";
      syncBtn.disabled = false;
    }, 2200);
  }
});

loadDashboard();
