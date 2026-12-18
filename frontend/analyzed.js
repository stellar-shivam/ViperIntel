const reportSection = document.getElementById("report-section");
const emptyState = document.getElementById("empty-state");

let latestReport = null;

function statusClass(status) {
  const s = (status || "").toLowerCase();
  if (s === "flagged") return "status-flagged";
  if (s === "no record") return "status-norecord";
  if (s === "info") return "status-info";
  if (s === "unavailable") return "status-flagged";
  return "status-unknown";
}

function renderReport(data) {
  sessionStorage.setItem("viperintel_latest_report", JSON.stringify(data));
  document.getElementById("raw").textContent = JSON.stringify(data, null, 2);
  data = toReport(data);
  latestReport = data;
  emptyState.classList.add("hidden");
  reportSection.classList.remove("hidden");

  const lvl = (data.risk_level || "Low").toLowerCase();
  document.getElementById("risk-score").textContent = data.risk_score ?? 0;
  const badge = document.getElementById("risk-badge");
  badge.textContent = `${(data.risk_level || "Low").toUpperCase()} RISK`;
  badge.className = `risk-badge risk-${lvl}`;

  document.getElementById("risk-bar-fill").style.width = `${data.risk_score ?? 0}%`;
  document.getElementById("risk-factors").innerHTML = (data.risk_factors || [])
    .map((f) => safeHtml`<li>• ${f}</li>`)
    .join("");

  document.getElementById("target-value").textContent = data.target;
  document.getElementById("ioc-type-badge").textContent = (data.ioc_type || "").toUpperCase();

  const noteEl = document.getElementById("target-note");
  if (data.note) {
    noteEl.textContent = data.note;
    noteEl.classList.remove("hidden");
  } else {
    noteEl.classList.add("hidden");
  }

  document.getElementById("checked-at").textContent = formatTime(data.checked_at);
  document.getElementById("flagged-summary").textContent = `${data.flagged_count ?? 0} / ${data.provider_count ?? 0}`;
  document.getElementById("os-stored").textContent = data.opensearch?.stored
    ? `Saved (${(data.opensearch.id || "").slice(0, 8)}...)`
    : data.opensearch?.reason || "Not stored";

  document.getElementById("ai-provider-tag").textContent = data.ai_summary?.provider || "AI";
  document.getElementById("ai-summary-text").textContent =
    data.ai_summary?.summary || "No summary available.";

  document.getElementById("provider-count-label").textContent =
    `${data.provider_count ?? 0} scoring sources`;

  const grid = document.getElementById("providers-grid");
  grid.innerHTML = (data.results || [])
    .map(
      (r, index) => safeHtml`
      <div class="card provider-card">
        <div class="provider-top">
          <span class="provider-number">${index + 1}</span>
          <span class="provider-name">${r.source}</span>
          <span class="status-tag ${statusClass(r.status)}">${r.status}</span>
        </div>
        <div class="muted" style="font-size:0.77rem">${r.role}</div>
        <p class="provider-finding">${r.finding}</p>
        <div class="provider-meta">
          <span>${data.mode}</span>
          <span>${formatTime(r.date)}</span>
        </div>
      </div>`
    )
    .join("");

  reportSection.querySelectorAll(".card, .providers-header").forEach((item, index) => {
    item.style.setProperty("--reveal-order", index);
  });
  animateSummary(document.getElementById("ai-summary-text"));
}

async function initAnalyzedPage() {
  const params = new URLSearchParams(window.location.search);
  const id = params.get("id");

  if (id) {
    try {
      const res = await fetch(`${API}/history/${encodeURIComponent(id)}`);
      if (res.ok) {
        renderReport(await res.json());
        return;
      }
    } catch {
      // Never display an unrelated cached report.
    }
    emptyState.classList.remove("hidden");
    return;
  }

  const cached = sessionStorage.getItem("viperintel_latest_report");
  if (cached) {
    try {
      renderReport(JSON.parse(cached));
      return;
    } catch {
      // ignore invalid cache
    }
  }

  emptyState.classList.remove("hidden");
}

document.getElementById("export-json-btn").addEventListener("click", () => {
  if (!latestReport) return;
  const blob = new Blob([JSON.stringify(latestReport, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `viperintel-${latestReport.target}.json`;
  a.click();
});

document.getElementById("export-md-btn").addEventListener("click", () => {
  if (!latestReport) return;
  const lines = [
    `# ViperIntel Threat Report: ${latestReport.target}`,
    `- **Type:** ${(latestReport.ioc_type || "").toUpperCase()}`,
    `- **Risk:** ${latestReport.risk_score}/100 (${latestReport.risk_level})`,
    `- **Mode:** ${latestReport.mode}`,
    `- **Checked At:** ${latestReport.checked_at}`,
    "",
    "## Summary",
    latestReport.ai_summary?.summary || "",
    "",
    "## Provider Findings",
    ...(latestReport.results || []).map(
      (r) => `- **${r.source}** [${r.status}]: ${r.finding}`
    ),
  ];
  const blob = new Blob([lines.join("\n")], { type: "text/markdown" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `viperintel-${latestReport.target}.md`;
  a.click();
});

initAnalyzedPage();

function animateSummary(paragraph) {
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  if (reduced.matches) return;

  const text = paragraph.textContent;
  const action = document.getElementById("typing-action");
  const sound = document.getElementById("typing-sound");
  const controls = action.parentElement;
  const chars = Intl.Segmenter
    ? Array.from(new Intl.Segmenter().segment(text), part => part.segment)
    : Array.from(text);
  const letters = chars.map(char => {
    const span = document.createElement("span");
    span.textContent = char;
    return span;
  });
  let audio, buffer, frame, cursor = 0, lastClick = 0;
  let enabled = false;
  sound.hidden = !window.AudioContext;

  function clickKey(now) {
    if (!enabled || audio.state !== "running" || now - lastClick < 65) return;
    lastClick = now;
    const source = audio.createBufferSource();
    source.buffer = buffer;
    source.playbackRate.value = 0.8 + Math.random() * 0.4;
    source.connect(audio.destination);
    source.start();
  }

  function finish() {
    cancelAnimationFrame(frame);
    frame = null;
    paragraph.classList.remove("pending-letter");
    paragraph.textContent = text;
    paragraph.removeAttribute("aria-label");
    action.textContent = "Replay";
  }

  function play() {
    if (reduced.matches) return;
    cursor = 0;
    paragraph.classList.remove("pending-letter");
    action.textContent = "Skip";
    paragraph.setAttribute("aria-label", text);
    letters.forEach(letter => letter.className = "pending-letter");
    // Keep animated letters together so line breaks still fall between words.
    const fragment = document.createDocumentFragment();
    let word;
    for (const letter of letters) {
      if (!letter.textContent.trim()) {
        fragment.append(letter);
        word = null;
        continue;
      }
      if (!word) {
        word = document.createElement("span");
        word.className = "typing-word";
        fragment.append(word);
      }
      word.append(letter);
    }
    paragraph.replaceChildren(fragment);
    const start = performance.now();
    const step = Math.min(22, 6500 / letters.length) / 3;
    function tick(now) {
      const end = Math.min(letters.length, Math.floor((now - start) / step) + 1);
      letters[cursor]?.classList.remove("caret");
      while (cursor < end) {
        const letter = letters[cursor++];
        letter.className = "typed-letter";
        if (letter.textContent.trim()) clickKey(now);
      }
      if (cursor === letters.length && now - start >= step * cursor + 160) {
        finish();
        return;
      }
      letters[cursor]?.classList.add("caret");
      frame = requestAnimationFrame(tick);
    }
    frame = requestAnimationFrame(tick);
  }

  action.onclick = () => frame ? finish() : play();
  sound.onclick = () => {
    if (!audio) {
      audio = new AudioContext();
      buffer = audio.createBuffer(1, Math.floor(audio.sampleRate * 0.032), audio.sampleRate);
      const samples = buffer.getChannelData(0);
      for (let i = 0; i < samples.length; i++) {
        const t = i / audio.sampleRate;
        samples[i] = (Math.random() - 0.5 + Math.sin(2900 * t)) * 0.065 * Math.exp(-175 * t);
      }
    }
    enabled = !enabled;
    sound.setAttribute("aria-pressed", String(enabled));
    sound.textContent = enabled ? "Sound on" : "Sound off";
    if (enabled) {
      audio.resume();
      if (!frame) play();
    }
  };

  const card = paragraph.closest(".summary-card");
  function stopWatching() {
    window.removeEventListener("scroll", revealOnScroll);
    window.removeEventListener("resize", revealOnScroll);
  }

  function revealOnScroll() {
    const bounds = card.getBoundingClientRect();
    const visible = Math.min(bounds.bottom, innerHeight) - Math.max(bounds.top, 0);
    const canScroll = document.documentElement.scrollHeight > innerHeight;
    if (canScroll && (scrollY <= 0 || visible < Math.min(bounds.height, innerHeight) * 0.6)) return;
    stopWatching();
    controls.classList.remove("hidden");
    play();
  }

  reduced.addEventListener("change", () => {
    stopWatching();
    finish();
    controls.classList.toggle("hidden", reduced.matches);
  });
  paragraph.classList.add("pending-letter");
  window.addEventListener("scroll", revealOnScroll, { passive: true });
  window.addEventListener("resize", revealOnScroll);
  revealOnScroll();
}
