const state = {
  token: new URLSearchParams(window.location.search).get("token") || "",
  hosted: false,
  currentReview: null,
  compareIds: new Set(),
  toastTimer: null,
};

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function showToast(msg) {
  const toast = document.getElementById("toast");
  toast.textContent = msg;
  toast.classList.remove("hidden");
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => toast.classList.add("hidden"), 2400);
}

function copyText(text, label) {
  if (!navigator.clipboard) return;
  navigator.clipboard.writeText(text).then(() => showToast(`${label} copied to clipboard`));
}

async function initHealth() {
  const pill = document.getElementById("health-pill");
  const dot = document.getElementById("status-dot");
  try {
    const resp = await fetch("/api/health");
    const data = await resp.json();
    state.hosted = Boolean(data.hosted);
    dot.classList.remove("offline");
    pill.textContent = `Ready · LLM: ${data.llm_configured ? "Gemini" : "Off"} · PDF: ${data.pdf_available ? "Yes" : "No"}`;
    const llmBox = document.getElementById("use-llm");
    const llmLabel = document.getElementById("llm-toggle-label");
    if (!data.llm_configured) {
      llmBox.checked = false;
      llmBox.disabled = true;
      llmLabel.title = "Set GOOGLE_API_KEY in environment to enable Gemini contextual review (sends selected snippets to Google's API)";
    } else {
      llmLabel.title = "Enabling Gemini sends selected code slices to Google's API. Note: Gemini Free Tier prompts may be used to improve Google's products; Paid Tier prompts are not.";
    }
    if (data.hosted) {
      const hNote = document.getElementById("history-ephemeral-note");
      if (hNote) {
        hNote.classList.remove("hidden");
        hNote.textContent = "Hosted demo note: review history uses ephemeral serverless storage and may reset between instances or cold starts. Use the CLI or self-hosted mode for persistent history.";
      }
    }
    if (data.hosted && data.local_scan_enabled === false) {
      const modeSel = document.getElementById("target-type");
      const targetInput = document.getElementById("target-input");
      for (const opt of modeSel.options) {
        if (opt.value === "local" || opt.value === "diff") {
          opt.disabled = true;
          opt.textContent = `${opt.textContent.replace(" (local only)", "")} (local only)`;
        }
      }
      modeSel.value = "git_url";
      targetInput.placeholder = "https://github.com/org/repo.git (hosted mode supports public Git URLs)";
    }
  } catch {
    dot.classList.add("offline");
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

function setScanning(active) {
  const btn = document.getElementById("run-btn");
  const spinner = document.getElementById("run-spinner");
  const label = document.getElementById("run-btn-label");
  btn.disabled = active;
  spinner.classList.toggle("hidden", !active);
  label.textContent = active ? "Scanning…" : "Run Review";
}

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
  prog.classList.remove("hidden", "error");
  prog.textContent = "Initializing security scan…";
  setScanning(true);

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
        async_mode: !state.hosted,
      }),
    });
    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || "Review failed");
    }
    const body = await resp.json();
    if (!body.stream_url) {
      setScanning(false);
      prog.textContent = `Review completed (${body.cached ? "served from cache" : "fresh scan"})`;
      state.currentReview = body;
      renderDashboard(body);
      renderFindings();
      showToast("Security review completed");
      return;
    }
    const { stream_url } = body;
    const sse = new EventSource(stream_url);
    sse.addEventListener("stage", (e) => {
      const d = JSON.parse(e.data);
      const stageLabels = {
        queued: "Queued…",
        acquiring: "Acquiring repository…",
        static_scan: "Running deterministic AST & regex analysis…",
        llm_review: "Running contextual review…",
        deciding: "Evaluating conflict policy…",
        complete: "Finalizing report…",
      };
      prog.textContent = stageLabels[d.stage] || `Stage: ${d.stage}`;
    });
    sse.addEventListener("done", async (e) => {
      sse.close();
      const d = JSON.parse(e.data);
      setScanning(false);
      if (d.error) {
        prog.classList.add("error");
        prog.textContent = `Error: ${d.error}`;
        return;
      }
      prog.textContent = `Review completed (${d.result.cached ? "served from cache" : "fresh scan"})`;
      await loadReviewDetail(d.result.review_id);
      showToast("Security review completed");
    });
  } catch (err) {
    prog.classList.add("error");
    prog.textContent = `Error: ${err.message}`;
    setScanning(false);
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
  document.getElementById("launcher-empty").classList.add("hidden");
  document.getElementById("dashboard").classList.remove("hidden");

  const targetLabel = rev.metadata?.target || "local";
  const fileCount = rev.metadata?.file_count ?? "—";

  const banner = document.getElementById("verdict-banner");
  banner.className = `verdict-banner v-${rev.decision}`;

  const left = el("div", "verdict-left");
  left.appendChild(el("span", `verdict-pill vp-${rev.decision}`, `REVIEW ${rev.decision}`));
  left.appendChild(el("span", "verdict-target", `Target: ${targetLabel}`));

  const right = el("div", "verdict-right");
  right.appendChild(el("span", "id-chip", `ID: ${rev.review_id.slice(0, 12)}`));
  const copyIdBtn = el("button", "btn-sec btn-sm", "Copy ID");
  copyIdBtn.type = "button";
  copyIdBtn.addEventListener("click", () => copyText(rev.review_id, "Review ID"));
  right.appendChild(copyIdBtn);

  banner.replaceChildren(left, right);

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

  const staticKpi = makeKpi("Static Risk", rev.static_risk, `sev-${rev.static_risk}`);
  const llmStatus = rev.llm_status || (rev.llm_available ? "COMPLETED" : "DISABLED");
  const llmVal = rev.llm_available
    ? rev.llm_risk
    : llmStatus === "DISABLED"
      ? "OFF (Static-Only)"
      : `${llmStatus}`;
  const llmKpi = makeKpi("LLM Risk", llmVal, rev.llm_available ? `sev-${rev.llm_risk}` : "kpi-muted");

  const statusKpi = el("div", "kpi");
  statusKpi.appendChild(el("div", "kpi-label", "Run Status"));
  const statusVal = el("div", "kpi-val");
  statusVal.appendChild(el("span", rev.cached ? "badge-cached" : "badge-fresh", rev.cached ? "Cached" : "Fresh Scan"));
  statusKpi.appendChild(statusVal);

  const kpi = document.getElementById("kpi-grid");
  kpi.replaceChildren(
    staticKpi,
    llmKpi,
    makeKpi("Findings (H / M / L)", `${counts.HIGH} / ${counts.MEDIUM} / ${counts.LOW}`),
    makeKpi("Files Scanned", `${fileCount}`),
    statusKpi
  );

  renderSvgChart(stacked);

  const notesBox = document.getElementById("decision-notes");
  if (notesBox) {
    const notes = Array.isArray(rev.notes) ? rev.notes.filter(Boolean) : [];
    if (notes.length) {
      notesBox.classList.remove("hidden");
      const head = el("div", "section-head");
      head.appendChild(el("h2", "section-title", "Decision Rationale & Coverage Notes"));
      const modeTag = rev.llm_available ? "Static + LLM" : `Static-Only (${llmStatus})`;
      head.appendChild(el("span", "section-hint", modeTag));
      const ul = el("ul", "notes-list");
      for (const n of notes.slice(0, 12)) {
        ul.appendChild(el("li", "", n));
      }
      notesBox.replaceChildren(head, ul);
    } else {
      notesBox.classList.add("hidden");
      notesBox.replaceChildren();
    }
  }

  const tbody = document.getElementById("top-files-body");
  tbody.replaceChildren();
  const sortedFiles = Object.entries(fileCounts).sort((a, b) => b[1] - a[1]).slice(0, 10);
  if (!sortedFiles.length) {
    const tr = el("tr");
    tr.appendChild(el("td", "", "No findings reported"));
    tr.appendChild(el("td", "num-col", "0"));
    tbody.appendChild(tr);
  } else {
    for (const [fn, cnt] of sortedFiles) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", fn));
      tr.appendChild(el("td", "num-col", cnt));
      tbody.appendChild(tr);
    }
  }
}

function makeKpi(label, val, extraCls) {
  const box = el("div", "kpi");
  box.appendChild(el("div", "kpi-label", label));
  box.appendChild(el("div", extraCls ? `kpi-val ${extraCls}` : "kpi-val", val));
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
  svg.setAttribute("viewBox", "0 0 380 112");
  svg.setAttribute("width", "100%");

  const legItems = [["Static", "#159B72", 95], ["LLM", "#FF7185", 165]];
  for (const [name, fill, x] of legItems) {
    const lr = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    lr.setAttribute("x", String(x));
    lr.setAttribute("y", "2");
    lr.setAttribute("width", "11");
    lr.setAttribute("height", "11");
    lr.setAttribute("rx", "2");
    lr.setAttribute("fill", fill);
    lr.setAttribute("stroke", "#171717");
    lr.setAttribute("stroke-width", "1.5");
    const lt = document.createElementNS("http://www.w3.org/2000/svg", "text");
    lt.setAttribute("x", String(x + 16));
    lt.setAttribute("y", "11");
    lt.setAttribute("fill", "#111111");
    lt.setAttribute("font-size", "10.5");
    lt.setAttribute("font-weight", "700");
    lt.textContent = name;
    svg.append(lr, lt);
  }

  const rows = [
    ["HIGH", stacked.HIGH, "#F06A58", 24],
    ["MEDIUM", stacked.MEDIUM, "#E7A83E", 54],
    ["LOW", stacked.LOW, "#159B72", 84],
  ];
  for (const [lbl, counts, staticColor, y] of rows) {
    const total = counts.static + counts.llm;
    const t = document.createElementNS("http://www.w3.org/2000/svg", "text");
    t.setAttribute("x", "0");
    t.setAttribute("y", String(y + 13));
    t.setAttribute("fill", "#111111");
    t.setAttribute("font-size", "11");
    t.setAttribute("font-weight", "700");
    t.textContent = `${lbl} (${total})`;

    const track = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    track.setAttribute("x", "95");
    track.setAttribute("y", String(y));
    track.setAttribute("width", "265");
    track.setAttribute("height", "18");
    track.setAttribute("rx", "4");
    track.setAttribute("fill", "#FFF2D6");
    track.setAttribute("stroke", "#171717");
    track.setAttribute("stroke-width", "1.5");
    svg.append(t, track);

    let curX = 95;
    for (const [key, fill] of [["static", staticColor], ["llm", "#FF7185"]]) {
      if (counts[key] > 0) {
        const w = Math.max(8, Math.round((counts[key] / maxV) * 265));
        const r = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        r.setAttribute("x", String(curX));
        r.setAttribute("y", String(y));
        r.setAttribute("width", String(w));
        r.setAttribute("height", "18");
        r.setAttribute("rx", "4");
        r.setAttribute("fill", fill);
        r.setAttribute("stroke", "#171717");
        r.setAttribute("stroke-width", "1.5");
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

function renderDetailEmpty(message) {
  const pane = document.getElementById("finding-detail");
  const wrap = el("div", "empty-card");
  wrap.appendChild(el("div", "empty-title", "No finding selected"));
  wrap.appendChild(el("div", "empty-desc", message));
  pane.replaceChildren(wrap);
}

function renderFindings() {
  const list = document.getElementById("findings-list");
  const counter = document.getElementById("findings-count");
  list.replaceChildren();
  if (!state.currentReview) {
    counter.textContent = "0 findings";
    renderDetailEmpty("Run a review or select a scan from History & Diff to inspect vulnerabilities.");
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
    const empty = el("div", "empty-card");
    empty.appendChild(el("div", "empty-title", "No matching findings"));
    empty.appendChild(el("div", "empty-desc", "Try clearing your search query or severity filter."));
    list.appendChild(empty);
    renderDetailEmpty("No findings match the current filters.");
    return;
  }

  const renderItem = (f, idx) => {
    const item = el("div", "finding-item" + (idx === 0 ? " selected" : ""));
    const top = el("div", "finding-row-top");
    top.appendChild(el("span", `pill sev-${f.severity}`, f.severity));
    top.appendChild(el("span", "finding-title", f.finding));
    item.appendChild(top);
    item.appendChild(el("div", "finding-meta", `${f.file}:${f.line} · ${f.source}`));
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

  const header = el("div", "detail-header");
  const titleRow = el("div", "detail-title-row");
  titleRow.appendChild(el("span", `pill sev-${f.severity}`, f.severity));
  titleRow.appendChild(el("h2", "detail-title", f.finding));
  header.appendChild(titleRow);
  header.appendChild(el("div", "detail-loc", `${f.file}:${f.line} · Source: ${f.source} · Decision: ${f.decision}`));

  const evSec = el("div", "detail-section");
  evSec.appendChild(el("div", "detail-label", "Evidence"));
  evSec.appendChild(el("pre", "code-box", f.evidence));

  const parts = [header, evSec];

  const snip = state.currentReview?.snippets?.[`${f.file}:${f.line}`];
  if (snip) {
    const snipSec = el("div", "detail-section");
    snipSec.appendChild(el("div", "detail-label", "Code Snippet"));
    const codeText = snip.lines.map((ln, idx) => {
      const lnNum = snip.start + idx;
      const marker = lnNum === f.line ? ">" : " ";
      return `${marker} ${String(lnNum).padStart(4, " ")} | ${ln}`;
    }).join("\n");
    snipSec.appendChild(el("pre", "code-box", codeText));
    parts.push(snipSec);
  }

  const recSec = el("div", "detail-section");
  recSec.appendChild(el("div", "detail-label", "Recommended Remediation"));
  recSec.appendChild(el("p", "detail-text", f.recommendation));
  parts.push(recSec);

  const actions = el("div", "detail-actions");
  const copyBtn = el("button", "btn-sec", "Copy Remediation");
  copyBtn.type = "button";
  copyBtn.addEventListener("click", () => copyText(f.recommendation, "Remediation"));
  const supBtn = el("button", "btn-sec", "Copy Ignore Comment");
  supBtn.type = "button";
  supBtn.addEventListener("click", () => copyText(`# sentinel: ignore[${f.finding.toUpperCase()}] justified exception`, "Ignore comment"));
  actions.append(copyBtn, supBtn);
  parts.push(actions);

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

  if (!data.items.length) {
    const tr = el("tr");
    const td = el("td", "", "No previous reviews recorded yet.");
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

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
    const tdCb = el("td", "chk-col");
    tdCb.appendChild(cb);
    tr.appendChild(tdCb);

    tr.appendChild(el("td", "", new Date(item.created_at * 1000).toLocaleString()));
    tr.appendChild(el("td", "mono", item.target));

    const tdDec = el("td");
    tdDec.appendChild(el("span", `verdict-pill vp-${item.decision}`, item.decision));
    tr.appendChild(tdDec);

    tr.appendChild(el("td", "mono", `${item.counts.high} / ${item.counts.medium} / ${item.counts.low}`));

    const linkBtn = el("button", "btn-sec btn-sm mono", item.review_id.slice(0, 12));
    linkBtn.type = "button";
    linkBtn.addEventListener("click", async () => {
      await loadReviewDetail(item.review_id);
      document.querySelector('.tab[data-tab="launcher"]').click();
    });
    const tdId = el("td");
    tdId.appendChild(linkBtn);
    tr.appendChild(tdId);
    tbody.appendChild(tr);
  }
}

document.getElementById("refresh-history").addEventListener("click", () => {
  loadHistory();
  showToast("Review history refreshed");
});

document.getElementById("compare-btn").addEventListener("click", async () => {
  const [baseId, headId] = Array.from(state.compareIds);
  const resp = await fetch(`/api/reviews/compare?base_id=${baseId}&head_id=${headId}`);
  const diff = await resp.json();
  const box = document.getElementById("compare-result");
  box.classList.remove("hidden");

  const hdr = el("div", "section-head");
  hdr.appendChild(el("h2", "section-title", `Comparison: ${diff.decision_delta.from} → ${diff.decision_delta.to}`));
  hdr.appendChild(el("span", "id-chip", `${baseId.slice(0, 8)} vs ${headId.slice(0, 8)}`));

  const grid = el("div", "diff-grid");
  const mkStat = (lbl, val, cls) => {
    const s = el("div", "diff-stat");
    s.appendChild(el("div", "kpi-label", lbl));
    s.appendChild(el("div", `kpi-val ${cls}`, val));
    return s;
  };
  grid.append(
    mkStat("Introduced", `+${diff.added.length}`, diff.added.length ? "sev-HIGH" : ""),
    mkStat("Resolved", `-${diff.fixed.length}`, diff.fixed.length ? "sev-LOW" : ""),
    mkStat("Unchanged", `=${diff.persistent.length}`, "")
  );
  box.replaceChildren(hdr, grid);
});

async function initApp() {
  await initHealth();
  renderFindings();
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
