const historyList = document.getElementById("history-list");
const refreshBtn = document.getElementById("refresh-history-btn");
const filterForm = document.getElementById("db-filter-form");
const searchInput = document.getElementById("db-search");
const typeFilter = document.getElementById("db-type-filter");

const dates = document.querySelector(".date-filter");
const mode = document.getElementById("date-mode");
const start = document.getElementById("date-start");
const end = document.getElementById("date-end");
const dateLabel = document.getElementById("date-label");
let applied = null;
let requestId = 0;

function updateFields() {
  const range = mode.value === "range";
  document.getElementById("start-label").textContent = range ? "From" : "Date";
  document.getElementById("end-label").hidden = !range;
  end.disabled = !range;
  end.min = start.value;
}

// Use local midnight on each side, including across daylight-saving changes.
function midnight(day, offset = 0) {
  const date = new Date(day + "T00:00:00");
  date.setDate(date.getDate() + offset);
  return date;
}

function applyDates(clear = false) {
  const range = mode.value === "range";
  if (!clear) {
    start.required = true;
    end.required = range;
    const valid = start.reportValidity() && (!range || end.reportValidity());
    start.required = end.required = false;
    if (!valid) return;
  }
  applied = clear ? null : {from: start.value, to: range ? end.value : null};
  dateLabel.textContent = applied
    ? [applied.from, applied.to].filter(Boolean).map(d => midnight(d).toLocaleDateString()).join(" – ")
    : "All dates";
  dates.open = false;
  dates.querySelector("summary").focus();
  loadDatabase();
}

dates.addEventListener("toggle", () => {
  mode.value = applied?.to ? "range" : "day";
  start.value = applied?.from || "";
  end.value = applied?.to || "";
  updateFields();
});
mode.addEventListener("change", updateFields);
start.addEventListener("input", updateFields);
document.getElementById("apply-date").onclick = () => applyDates();
document.getElementById("clear-date").onclick = () => applyDates(true);
document.addEventListener("click", event => {
  if (!dates.contains(event.target)) dates.open = false;
});
dates.addEventListener("keydown", event => {
  if (event.key === "Escape") {
    dates.open = false;
    dates.querySelector("summary").focus();
  }
  if (event.key === "Enter" && event.target.matches("input")) {
    event.preventDefault();
    applyDates();
  }
});

const pager = document.getElementById("pager");
let offset = 0;
async function loadDatabase(page = 0) {
  offset = typeof page === "number" ? page : 0;
  pager.hidden = true;
  const id = ++requestId;
  const q = searchInput.value.trim();
  const iocType = typeFilter.value;
  const params = new URLSearchParams({ limit: "50", offset });
  if (applied) {
    params.set("start", midnight(applied.from).getTime()/1000);
    params.set("end", midnight(applied.to || applied.from, 1).getTime()/1000);
  }
  if (q) params.set("q", q);
  if (iocType) params.set("ioc_type", iocType);

  try {
    const res = await fetch(`${API}/history?${params.toString()}`);
    if (!res.ok) throw new Error("History request failed");
    const data = await res.json();
    if (id !== requestId) return;
    const items = data.items.map(toReport);

    pager.hidden = data.total <= 50;
    document.getElementById("prev").disabled = offset === 0;
    document.getElementById("next").disabled = offset + 50 >= Math.min(data.total, 10000);
    document.getElementById("count").textContent = (offset+1)+"–"+(offset+items.length)+" of "+data.total;

    if (items.length === 0) {
      historyList.innerHTML = `<p class="muted">No matching records found in OpenSearch.</p>`;
      return;
    }

    historyList.innerHTML = items
      .map((item) => {
        const lvl = (item.risk_level || "Low").toLowerCase();
        return safeHtml`
          <div class="history-row" data-id="${item.id}">
            <div>
              <div class="history-target">${item.target}</div>
              <div class="muted" style="font-size:0.75rem">
                ${(item.ioc_type || "").toUpperCase()} • ${formatTime(item.checked_at)} • ${item.flagged_count ?? 0}/${item.provider_count ?? 0} flagged
              </div>
            </div>
            <div class="history-right">
              <span class="risk-badge risk-${lvl}">${item.risk_score ?? 0}/100 ${item.risk_level || "Low"}</span>
            </div>
          </div>`;
      })
      .join("");

    historyList.querySelectorAll(".history-row").forEach((row) => {
      row.addEventListener("click", () => {
        window.location.href = `/analyzed.html?id=${encodeURIComponent(row.dataset.id)}`;
      });
    });
  } catch {
    if (id !== requestId) return;
    historyList.innerHTML = `<p class="muted">Could not query OpenSearch history.</p>`;
  }
}

filterForm.addEventListener("submit", (e) => {
  e.preventDefault();
  loadDatabase();
});

typeFilter.addEventListener("change", loadDatabase);
refreshBtn.addEventListener("click", loadDatabase);

loadDatabase();

document.getElementById("prev").onclick = () => loadDatabase(offset-50);
document.getElementById("next").onclick = () => loadDatabase(offset+50);
