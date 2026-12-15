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
      llmBox.parentElement.title = "Set GOOGLE_API_KEY in .env to enable Gemini review";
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
  const banner = document.getElementById("verdict-banner");
  banner.className = `verdict-banner v-${rev.decision}`;
  banner.replaceChildren(
    el("span", "", `Decision: ${rev.decision}`),
    el("span", "", `Review ID: ${rev.review_id.slice(0, 12)}`)
  );

  const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 };
  const fileCounts = {};
  for (const f of rev.findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    fileCounts[f.file] = (fileCounts[f.file] || 0) + 1;
  }

  const kpi = document.getElementById("kpi-grid");
  kpi.replaceChildren(
    makeKpi("Static Risk", rev.static_risk),
    makeKpi("LLM Risk", rev.llm_risk),
    makeKpi("Findings (H/M/L)", `${counts.HIGH} / ${counts.MEDIUM} / ${counts.LOW}`),
    makeKpi("Iterations / Cached", `${rev.iterations} / ${rev.cached}`)
  );

  renderSvgChart(counts);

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

function renderSvgChart(counts) {
  const host = document.getElementById("svg-chart");
  const maxV = Math.max(1, counts.HIGH, counts.MEDIUM, counts.LOW);
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 360 90");
  svg.setAttribute("width", "100%");
  const rows = [
    ["HIGH", counts.HIGH, "#dc2626", 10],
    ["MEDIUM", counts.MEDIUM, "#d97706", 38],
    ["LOW", counts.LOW, "#2563eb", 66],
  ];
  for (const [lbl, val, color, y] of rows) {
    const t = document.createElementNS("http://www.w3.org/2000/svg", "text");
    t.setAttribute("x", "0");
    t.setAttribute("y", String(y + 12));
    t.setAttribute("fill", "#cbd5e1");
    t.setAttribute("font-size", "11");
    t.textContent = `${lbl} (${val})`;
    const r = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    r.setAttribute("x", "95");
    r.setAttribute("y", String(y));
    r.setAttribute("height", "16");
    r.setAttribute("rx", "3");
    r.setAttribute("width", String(Math.max(4, Math.round((val / maxV) * 240))));
    r.setAttribute("fill", color);
    svg.append(t, r);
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
  list.replaceChildren();
  if (!state.currentReview) return;

  const sev = document.getElementById("filter-sev").value;
  const src = document.getElementById("filter-src").value;
  const q = document.getElementById("filter-text").value.toLowerCase();

  const filtered = state.currentReview.findings.filter((f) => {
    if (sev && f.severity !== sev) return false;
    if (src && f.source !== src) return false;
    if (q && !`${f.file} ${f.finding} ${f.evidence}`.toLowerCase().includes(q)) return false;
    return true;
  });

  if (!filtered.length) {
    list.appendChild(el("p", "", "No matching findings."));
    return;
  }

  for (const f of filtered) {
    const item = el("div", "finding-item");
    item.appendChild(el("span", `pill sev-${f.severity}`, f.severity));
    item.appendChild(el("strong", "", f.finding));
    item.appendChild(el("div", "", `${f.file}:${f.line} (${f.source})`));
    item.addEventListener("click", () => showFindingDetail(f));
    list.appendChild(item);
  }
}

function showFindingDetail(f) {
  const pane = document.getElementById("finding-detail");
  const title = el("h3", "", `${f.finding} (${f.file}:${f.line})`);
  const meta = el("p", "", `Severity: ${f.severity} | Source: ${f.source} | Decision: ${f.decision}`);
  const evLbl = el("strong", "", "Evidence");
  const evPre = el("pre", "code-box", f.evidence);
  const recLbl = el("strong", "", "Recommendation");
  const recP = el("p", "", f.recommendation);
  const copyBtn = el("button", "btn-sec", "Copy Recommendation");
  copyBtn.addEventListener("click", () => navigator.clipboard?.writeText(f.recommendation));

  const parts = [title, meta, evLbl, evPre, recLbl, recP, copyBtn];
  const snip = state.currentReview?.snippets?.[`${f.file}:${f.line}`];
  if (snip) {
    parts.push(el("strong", "", "Source Snippet"));
    const codeText = snip.lines.map((ln, idx) => `${snip.start + idx}: ${ln}`).join("\n");
    parts.push(el("pre", "code-box", codeText));
  }
  pane.replaceChildren(...parts);
}

["filter-sev", "filter-src", "filter-text"].forEach((id) => {
  document.getElementById(id).addEventListener("input", renderFindings);
});

async function loadHistory() {
  const resp = await fetch("/api/reviews?limit=50");
  const data = await resp.json();
  const tbody = document.getElementById("history-body");
  tbody.replaceChildren();
  for (const item of data.items) {
    const tr = el("tr");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = state.compareIds.has(item.review_id);
    cb.addEventListener("change", () => {
      if (cb.checked) state.compareIds.add(item.review_id);
      else state.compareIds.delete(item.review_id);
      document.getElementById("compare-btn").disabled = state.compareIds.size !== 2;
    });
    const tdCb = el("td");
    tdCb.appendChild(cb);
    tr.appendChild(tdCb);
    tr.appendChild(el("td", "", new Date(item.created_at * 1000).toLocaleString()));
    tr.appendChild(el("td", "", item.target));
    tr.appendChild(el("td", "", item.decision));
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
    el("p", "", `Added: ${diff.added.length} | Fixed: ${diff.fixed.length} | Persistent: ${diff.persistent.length}`)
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
