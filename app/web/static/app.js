const state = {
  token: new URLSearchParams(window.location.search).get("token") || "",
  currentReview: null,
  compareIds: new Set(),
};

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

async function initHealth() {
  const pill = document.getElementById("health-pill");
  try {
    const resp = await fetch("/api/health");
    const data = await resp.json();
    pill.textContent = `Ready | LLM: ${data.llm_configured ? "Gemini" : "Off"} | PDF: ${data.pdf_available ? "Yes" : "No"}`;
    const llmBox = document.getElementById("use-llm");
    if (!data.llm_configured) {
      llmBox.checked = false;
      llmBox.disabled = true;
      llmBox.parentElement.title = "Set GOOGLE_API_KEY in .env to enable Gemini contextual review";
    }
  } catch {
    pill.textContent = "Backend unreachable";
  }
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "history") loadHistory();
  });
});

document.getElementById("target-input").addEventListener("input", (ev) => {
  const val = ev.target.value.trim();
  const modeSel = document.getElementById("target-type");
  if (/^(https?:\/\/|git@|ssh:\/\/|git:\/\/)/i.test(val) && modeSel.value === "local") {
    modeSel.value = "git_url";
  }
});

document.getElementById("scan-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  let mode = document.getElementById("target-type").value;
  const target = document.getElementById("target-input").value.trim();
  if (/^(https?:\/\/|git@|ssh:\/\/|git:\/\/)/i.test(target) && mode === "local") {
    mode = "git_url";
    document.getElementById("target-type").value = "git_url";
  }
  const ref = document.getElementById("ref-input").value.trim() || null;
  const exclude = document.getElementById("exclude-input").value.split(",").map((s) => s.trim()).filter(Boolean);
  const use_llm = document.getElementById("use-llm").checked;

  const prog = document.getElementById("sse-progress");
  prog.classList.remove("hidden");
  prog.textContent = "Starting review...";
  document.getElementById("run-btn").disabled = true;

  try {
    const resp = await fetch("/api/review", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(state.token ? { "X-Sentinel-Token": state.token } : {}),
      },
      body: JSON.stringify({
        target_type: mode === "git_url" ? "git_url" : "local",
        target,
        ref,
        diff_only: mode === "diff",
        use_llm,
        exclude,
        async_mode: true,
      }),
    });
    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || "Review failed");
    }
    const { stream_url } = await resp.json();
    const sse = new EventSource(stream_url);
    sse.addEventListener("stage", (e) => {
      const d = JSON.parse(e.data);
      prog.textContent = `Stage: ${d.stage}`;
    });
    sse.addEventListener("done", async (e) => {
      sse.close();
      const d = JSON.parse(e.data);
      document.getElementById("run-btn").disabled = false;
      if (d.error) {
        prog.textContent = `Error: ${d.error}`;
        return;
      }
      prog.textContent = `Completed (${d.result.cached ? "cached" : "fresh"})`;
      await loadReviewDetail(d.result.review_id);
    });
  } catch (err) {
    prog.textContent = `Error: ${err.message}`;
    document.getElementById("run-btn").disabled = false;
  }
});

async function loadReviewDetail(reviewId) {
  const resp = await fetch(`/api/reviews/${reviewId}?include_snippets=true`);
  if (!resp.ok) return;
  state.currentReview = await resp.json();
  renderDashboard(state.currentReview);
  renderFindings();
}

function renderDashboard(rev) {
  document.getElementById("dashboard").classList.remove("hidden");
  const targetLabel = rev.metadata?.target || "local";
  const fileCount = rev.metadata?.file_count ?? "—";

  const banner = document.getElementById("verdict-banner");
  banner.className = `verdict-banner v-${rev.decision}`;
  const rightBox = el("span", "row align-center");
  rightBox.style.marginBottom = "0";
  const idSpan = el("span", "", `ID: ${rev.review_id.slice(0, 12)}`);
  const copyIdBtn = el("button", "btn-sec", "Copy ID");
  copyIdBtn.type = "button";
  copyIdBtn.addEventListener("click", () => navigator.clipboard?.writeText(rev.review_id));
  rightBox.append(idSpan, copyIdBtn);
  banner.replaceChildren(
    el("span", "", `${rev.decision} — Target: ${targetLabel}`),
    rightBox
  );

  const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 };
  const stacked = {
    HIGH: { static: 0, llm: 0 },
    MEDIUM: { static: 0, llm: 0 },
    LOW: { static: 0, llm: 0 },
  };
  const fileCounts = {};
  for (const f of rev.findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    const bucket = f.source === "llm" ? "llm" : "static";
    if (stacked[f.severity]) stacked[f.severity][bucket] += 1;
    fileCounts[f.file] = (fileCounts[f.file] || 0) + 1;
  }

  const llmVal = rev.llm_available ? rev.llm_risk : "OFF / N/A";
  const llmKpi = makeKpi("LLM Risk", llmVal);
  if (!rev.llm_available) llmKpi.querySelector(".kpi-val").classList.add("kpi-muted");

  const statusKpi = el("div", "kpi");
  statusKpi.appendChild(el("div", "kpi-label", "Run Status"));
  const statusVal = el("div", "kpi-val");
  statusVal.appendChild(el("span", rev.cached ? "badge-cached" : "badge-fresh", rev.cached ? "Cached" : "Fresh Scan"));
  statusKpi.appendChild(statusVal);

  const kpi = document.getElementById("kpi-grid");
  kpi.replaceChildren(
    makeKpi("Static Risk", rev.static_risk),
    llmKpi,
    makeKpi("Findings (H/M/L)", `${counts.HIGH} / ${counts.MEDIUM} / ${counts.LOW}`),
    makeKpi("Files Scanned", `${fileCount}`),
    statusKpi
  );

  renderSvgChart(stacked);

  const tbody = document.getElementById("top-files-body");
  tbody.replaceChildren();
  const sortedFiles = Object.entries(fileCounts).sort((a, b) => b[1] - a[1]).slice(0, 10);
  if (!sortedFiles.length) {
    const tr = el("tr");
    tr.appendChild(el("td", "", "No findings"));
    tr.appendChild(el("td", "", "0"));
    tbody.appendChild(tr);
  } else {
    for (const [fn, cnt] of sortedFiles) {
      const tr = el("tr");
      tr.appendChild(el("td", "", fn));
      tr.appendChild(el("td", "", cnt));
      tbody.appendChild(tr);
    }
  }
}

function makeKpi(label, val) {
  const box = el("div", "kpi");
  box.appendChild(el("div", "kpi-label", label));
  box.appendChild(el("div", "kpi-val", val));
  return box;
}

function renderSvgChart(stacked) {
  const host = document.getElementById("svg-chart");
  const totals = {
    HIGH: stacked.HIGH.static + stacked.HIGH.llm,
    MEDIUM: stacked.MEDIUM.static + stacked.MEDIUM.llm,
    LOW: stacked.LOW.static + stacked.LOW.llm,
  };
  const maxV = Math.max(1, totals.HIGH, totals.MEDIUM, totals.LOW);
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 380 110");
  svg.setAttribute("width", "100%");

  // Legend
  const legItems = [["Static", "#38bdf8", 95], ["LLM", "#a855f7", 165]];
  for (const [name, fill, x] of legItems) {
    const lr = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    lr.setAttribute("x", String(x));
    lr.setAttribute("y", "2");
    lr.setAttribute("width", "10");
    lr.setAttribute("height", "10");
    lr.setAttribute("rx", "2");
    lr.setAttribute("fill", fill);
    const lt = document.createElementNS("http://www.w3.org/2000/svg", "text");
    lt.setAttribute("x", String(x + 14));
    lt.setAttribute("y", "11");
    lt.setAttribute("fill", "#94a3b8");
    lt.setAttribute("font-size", "10");
    lt.textContent = name;
    svg.append(lr, lt);
  }

  const rows = [
    ["HIGH", stacked.HIGH, 24],
    ["MEDIUM", stacked.MEDIUM, 52],
    ["LOW", stacked.LOW, 80],
  ];
  for (const [lbl, counts, y] of rows) {
    const total = counts.static + counts.llm;
    const t = document.createElementNS("http://www.w3.org/2000/svg", "text");
    t.setAttribute("x", "0");
    t.setAttribute("y", String(y + 12));
    t.setAttribute("fill", "#cbd5e1");
    t.setAttribute("font-size", "11");
    t.textContent = `${lbl} (${total})`;

    const track = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    track.setAttribute("x", "95");
    track.setAttribute("y", String(y));
    track.setAttribute("width", "260");
    track.setAttribute("height", "16");
    track.setAttribute("rx", "3");
    track.setAttribute("fill", "#0f172a");
    svg.append(t, track);

    let curX = 95;
    for (const [key, fill] of [["static", "#38bdf8"], ["llm", "#a855f7"]]) {
      if (counts[key] > 0) {
        const w = Math.max(4, Math.round((counts[key] / maxV) * 260));
        const r = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        r.setAttribute("x", String(curX));
        r.setAttribute("y", String(y));
        r.setAttribute("width", String(w));
        r.setAttribute("height", "16");
        r.setAttribute("rx", "3");
        r.setAttribute("fill", fill);
        svg.appendChild(r);
        curX += w;
      }
    }
  }
  host.replaceChildren(svg);
}

document.querySelectorAll("[data-export]").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (!state.currentReview) return;
    const fmt = btn.dataset.export;
    window.location.href = `/api/reviews/${state.currentReview.review_id}/export?format=${fmt}`;
  });
});

function renderFindings() {
  const list = document.getElementById("findings-list");
  const detail = document.getElementById("finding-detail");
  const counter = document.getElementById("findings-count");
  list.replaceChildren();
  if (!state.currentReview) {
    counter.textContent = "";
    return;
  }

  const sev = document.getElementById("filter-sev").value;
  const src = document.getElementById("filter-src").value;
  const groupBy = document.getElementById("group-by").value;
  const q = document.getElementById("filter-text").value.toLowerCase();

  const total = state.currentReview.findings.length;
  const filtered = state.currentReview.findings.filter((f) => {
    if (sev && f.severity !== sev) return false;
    if (src && f.source !== src) return false;
    if (q && !`${f.file} ${f.finding} ${f.evidence}`.toLowerCase().includes(q)) return false;
    return true;
  });

  counter.textContent = `${filtered.length} of ${total} findings`;
  if (!filtered.length) {
    list.appendChild(el("p", "", "No matching findings."));
    detail.textContent = "No findings match the active filters.";
    return;
  }

  const renderItem = (f, idx) => {
    const item = el("div", "finding-item" + (idx === 0 ? " selected" : ""));
    item.appendChild(el("span", `pill sev-${f.severity}`, f.severity));
    item.appendChild(el("strong", "", f.finding));
    item.appendChild(el("div", "", `${f.file}:${f.line} (${f.source})`));
    item.addEventListener("click", () => {
      list.querySelectorAll(".finding-item").forEach((n) => n.classList.remove("selected"));
      item.classList.add("selected");
      showFindingDetail(f);
    });
    list.appendChild(item);
  };

  if (groupBy === "none") {
    filtered.forEach((f, idx) => renderItem(f, idx));
  } else {
    const groups = new Map();
    for (const f of filtered) {
      const key = groupBy === "file" ? f.file : f.finding;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(f);
    }
    let idx = 0;
    for (const [key, items] of groups.entries()) {
      list.appendChild(el("div", "group-hdr", `${key} (${items.length})`));
      for (const f of items) {
        renderItem(f, idx++);
      }
    }
  }

  showFindingDetail(filtered[0]);
}

function showFindingDetail(f) {
  const pane = document.getElementById("finding-detail");
  const title = el("h3", "", `${f.finding} (${f.file}:${f.line})`);
  const meta = el("p", "", `Severity: ${f.severity} | Source: ${f.source} | Decision: ${f.decision}`);
  const evLbl = el("strong", "", "Evidence");
  const evPre = el("pre", "code-box", f.evidence);
  const recLbl = el("strong", "", "Recommendation");
  const recP = el("p", "", f.recommendation);

  const actions = el("div", "row");
  const copyBtn = el("button", "btn-sec", "Copy Recommendation");
  copyBtn.addEventListener("click", () => navigator.clipboard?.writeText(f.recommendation));
  const supBtn = el("button", "btn-sec", "Copy Ignore Comment");
  supBtn.addEventListener("click", () => navigator.clipboard?.writeText(`# sentinel: ignore ${f.finding} - justified exception`));
  actions.append(copyBtn, supBtn);

  const parts = [title, meta, evLbl, evPre, recLbl, recP, actions];
  const snip = state.currentReview?.snippets?.[`${f.file}:${f.line}`];
  if (snip) {
    parts.push(el("strong", "", "Source Snippet"));
    const codeText = snip.lines.map((ln, idx) => `${String(snip.start + idx).padStart(4, " ")} | ${ln}`).join("\n");
    parts.push(el("pre", "code-box", codeText));
  }
  pane.replaceChildren(...parts);
}

["filter-sev", "filter-src", "group-by", "filter-text"].forEach((id) => {
  document.getElementById(id).addEventListener("input", renderFindings);
});

function updateCompareButton() {
  const btn = document.getElementById("compare-btn");
  const n = state.compareIds.size;
  btn.disabled = n !== 2;
  btn.textContent = n === 2 ? "Compare 2 Reviews" : `Select 2 to Compare (${n}/2)`;
}

async function loadHistory() {
  const resp = await fetch("/api/reviews?limit=50");
  const data = await resp.json();
  const tbody = document.getElementById("history-body");
  tbody.replaceChildren();
  updateCompareButton();
  for (const item of data.items) {
    const tr = el("tr");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = state.compareIds.has(item.review_id);
    cb.addEventListener("change", () => {
      if (cb.checked) state.compareIds.add(item.review_id);
      else state.compareIds.delete(item.review_id);
      updateCompareButton();
    });
    const tdCb = el("td");
    tdCb.appendChild(cb);
    tr.appendChild(tdCb);
    tr.appendChild(el("td", "", new Date(item.created_at * 1000).toLocaleString()));
    tr.appendChild(el("td", "", item.target));
    tr.appendChild(el("td", `dec-${item.decision}`, item.decision));
    tr.appendChild(el("td", "", `${item.counts.high} / ${item.counts.medium} / ${item.counts.low}`));
    const linkBtn = el("button", "btn-sec", item.review_id.slice(0, 12));
    linkBtn.addEventListener("click", async () => {
      await loadReviewDetail(item.review_id);
      document.querySelector('[data-tab="launcher"]').click();
    });
    const tdId = el("td");
    tdId.appendChild(linkBtn);
    tr.appendChild(tdId);
    tbody.appendChild(tr);
  }
}

document.getElementById("refresh-history").addEventListener("click", loadHistory);
document.getElementById("compare-btn").addEventListener("click", async () => {
  const [baseId, headId] = Array.from(state.compareIds);
  const resp = await fetch(`/api/reviews/compare?base_id=${baseId}&head_id=${headId}`);
  const diff = await resp.json();
  const box = document.getElementById("compare-result");
  box.classList.remove("hidden");
  box.replaceChildren(
    el("h3", "", `Diff: ${diff.decision_delta.from} -> ${diff.decision_delta.to}`),
    el("p", "", `Introduced (+${diff.added.length}) | Resolved (-${diff.fixed.length}) | Unchanged (=${diff.persistent.length})`)
  );
});

async function initApp() {
  await initHealth();
  const params = new URLSearchParams(window.location.search);
  const rid = params.get("review_id");
  const tab = params.get("tab");
  if (rid) {
    await loadReviewDetail(rid);
  }
  if (tab) {
    const btn = document.querySelector(`.tab[data-tab="${tab}"]`);
    if (btn) btn.click();
  }
}

initApp();
