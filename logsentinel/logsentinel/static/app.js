(() => {
  "use strict";

  const VIEW_META = {
    overview: ["Overview", "MITRE ATT&CK detections, attacker IPs, and parsed log telemetry"],
    analyze: ["Analyze Logs", "Upload or paste auth.log, Nginx/Apache, or Windows Event CSV logs"],
    alerts: ["Alerts Explorer", "Search and filter every detection rule match across all runs"],
    runs: ["Run History", "Inspect, filter, export, or remove historical analysis runs"],
  };
  const SEV_COLORS = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#22c55e" };
  const SAMPLE_NOTES = {
    "auth.log": "SSH brute-force, brute-force success, password spray, port scan & impossible travel",
    "nginx_access.log": "SQLi, XSS, path traversal (LFI), command injection, Nikto/sqlmap & 404 bursts",
    "windows_security.csv": "Windows Event IDs 4625, 4740 lockout, 4720 new user, 4672 & impossible travel",
  };

  const state = { sevFilter: "", alertQuery: "", typeFilter: "", samples: [] };
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtUtc(iso) {
    return iso ? String(iso).replace("T", " ").replace("+00:00", "") : "-";
  }

  function toast(msg, kind = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    $("#toast-stack").appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  async function api(url, opts = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const text = await resp.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text }; }
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    return data;
  }

  function switchView(view) {
    if (!VIEW_META[view]) return;
    $$(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${view}`));
    $("#page-title").textContent = VIEW_META[view][0];
    $("#page-subtitle").textContent = VIEW_META[view][1];
    if (view === "overview" || view === "runs") loadRuns();
    if (view === "alerts") loadAlerts();
  }

  function gaugeSvg(score, verdict) {
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const r = 40, c = 2 * Math.PI * r, offset = c * (1 - clamped / 100);
    const color = SEV_COLORS[String(verdict).toLowerCase()] || "#14b8a6";
    return `<svg width="102" height="102" viewBox="0 0 102 102">
      <circle cx="51" cy="51" r="${r}" fill="none" stroke="#1e293b" stroke-width="9"/>
      <circle cx="51" cy="51" r="${r}" fill="none" stroke="${color}" stroke-width="9" stroke-linecap="round"
              stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}" transform="rotate(-90 51 51)"/>
      <text x="51" y="49" text-anchor="middle" fill="#f8fafc" font-size="22" font-weight="700">${clamped}</text>
      <text x="51" y="66" text-anchor="middle" fill="${color}" font-size="10" font-weight="700">${esc(verdict)}</text>
    </svg>`;
  }

  function renderDonut(counts) {
    const order = ["critical", "high", "medium", "low"];
    const total = order.reduce((a, k) => a + (counts[k] || 0), 0);
    const r = 52, c = 2 * Math.PI * r;
    let off = 0;
    const arcs = total
      ? order.map((k) => {
          const val = counts[k] || 0;
          if (!val) return "";
          const seg = (val / total) * c;
          const svg = `<circle cx="72" cy="72" r="${r}" fill="none" stroke="${SEV_COLORS[k]}" stroke-width="18"
            stroke-dasharray="${seg.toFixed(2)} ${(c - seg).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}"
            transform="rotate(-90 72 72)"/>`;
          off += seg;
          return svg;
        }).join("")
      : `<circle cx="72" cy="72" r="${r}" fill="none" stroke="#17253d" stroke-width="18"/>`;
    $("#sev-donut").innerHTML = `<svg viewBox="0 0 144 144" width="144" height="144">${arcs}
      <text x="72" y="69" text-anchor="middle" fill="#f8fafc" font-size="22" font-weight="700">${total}</text>
      <text x="72" y="86" text-anchor="middle" fill="#93a5c0" font-size="10">ALERTS</text></svg>`;
    $("#sev-legend").innerHTML = order.map((k) => {
      const val = counts[k] || 0;
      const pct = total ? Math.round((val / total) * 100) : 0;
      return `<div class="legend-row">
        <span class="legend-label"><span class="swatch" style="background:${SEV_COLORS[k]}"></span>${k.toUpperCase()}</span>
        <span><strong>${val}</strong> <span class="sub">(${pct}%)</span></span>
      </div>`;
    }).join("");
  }

  function renderBars(el, items, labelFn, valueKey) {
    if (!items || !items.length) {
      el.innerHTML = `<div class="empty">No data yet &mdash; click <strong>Run Demo Logs</strong> above.</div>`;
      return;
    }
    const max = Math.max(...items.map((x) => x[valueKey]), 1);
    el.innerHTML = items.map((item) => {
      const w = Math.max(8, Math.round((item[valueKey] / max) * 100));
      return `<div class="bar-row">
        <div class="bar-meta"><span>${labelFn(item)}</span><strong>${item[valueKey]}</strong></div>
        <div class="bar-track"><div class="bar-fill" style="width:${w}%"></div></div>
      </div>`;
    }).join("");
  }

  function renderAlertCards(alerts) {
    if (!alerts || !alerts.length) {
      return `<div class="empty">No alerts match your current filter.</div>`;
    }
    return alerts.map((a) => {
      const evHtml = (a.evidence || []).slice(0, 3).map((e) => `<div class="alert-ev">${esc(e)}</div>`).join("");
      const actor = [a.source_ip && `IP: ${a.source_ip}`, a.username && `User: ${a.username}`, `Hits: ${a.count}`]
        .filter(Boolean).join(" · ");
      const intelBadge = a.threat_intel && (a.threat_intel.abuseipdb || a.threat_intel.virustotal)
        ? ` <span class="mitre-pill">TI Enriched</span>` : "";
      return `<div class="alert-card">
        <div class="alert-head">
          <span class="badge badge-${esc(a.severity)}">${esc(String(a.severity).toUpperCase())}</span>
          <span class="alert-rule">${esc(a.rule_id)}</span>
          <span class="mitre-pill">${esc(a.mitre_id)} · ${esc(a.mitre_tactic)}</span>${intelBadge}
          <span class="alert-right">${esc(actor)}</span>
        </div>
        <div class="alert-title">${esc(a.title)}</div>
        <div class="alert-desc">${esc(a.description)}</div>
        ${evHtml}
      </div>`;
    }).join("");
  }

  function renderReportHtml(rep) {
    const exports = rep.id
      ? `<a class="btn btn-secondary btn-sm" href="/api/runs/${rep.id}/export/html">Download HTML</a>
         <a class="btn btn-secondary btn-sm" href="/api/runs/${rep.id}/export/json">Download JSON</a>`
      : "";
    const notes = rep.intel_notes && rep.intel_notes.length
      ? `<div class="sub" style="margin-top:10px;color:#fde68a">Intel Notes: ${rep.intel_notes.map(esc).join(" · ")}</div>` : "";
    return `<div class="panel">
      <div class="report-top">
        ${gaugeSvg(rep.risk_score, rep.verdict)}
        <div class="report-meta">
          <div class="mono sub">${esc(rep.source_file)} · ${esc(String(rep.log_type).toUpperCase())} · ${esc(fmtUtc(rep.analyzed_at))}</div>
          <h2 style="margin:4px 0 6px">${rep.events_parsed} events parsed · ${rep.unique_ips} unique IPs · ${(rep.alerts || []).length} alerts</h2>
          <div class="sub">${rep.events_skipped} skipped lines · ${rep.online_enabled ? "online intel" : "offline static"}</div>
        </div>
        <div class="report-actions">${exports}</div>
      </div>
      ${renderAlertCards(rep.alerts || [])}
      ${notes}
    </div>`;
  }

  function renderRunRows(runs, full) {
    if (!runs.length) return `<tr><td colspan="${full ? 9 : 8}" class="empty">No runs found.</td></tr>`;
    return runs.map((r) => {
      const actionBtns = full
        ? `<button class="btn btn-secondary btn-sm" data-open-run="${r.id}" type="button">Inspect</button>
           <button class="btn btn-danger-outline btn-sm" data-del-run="${r.id}" type="button">Delete</button>`
        : `<button class="btn btn-secondary btn-sm" data-open-run="${r.id}" type="button">Inspect</button>`;
      return `<tr>
        ${full ? `<td class="mono">#${r.id}</td>` : ""}
        <td><span class="badge badge-${esc(r.verdict)}">${esc(r.verdict)}</span></td>
        <td><strong>${r.risk_score}</strong>/100</td>
        <td class="mono">${esc(r.source_file)}</td>
        <td><span class="type-pill">${esc(r.log_type)}</span></td>
        <td>${r.events_parsed}</td>
        <td><strong>${r.alert_count}</strong></td>
        <td class="mono sub">${esc(fmtUtc(r.analyzed_at))}</td>
        <td>${actionBtns}</td>
      </tr>`;
    }).join("");
  }

  async function loadHealth() {
    try {
      const d = await api("/api/health");
      const cap = d.capabilities || {};
      $("#engine-status").textContent = `LogSentinel v${d.version} Ready`;
      $("#intel-pills").innerHTML = [
        ["AbuseIPDB", cap.abuseipdb_configured],
        ["VT Key", cap.vt_configured],
        ["requests", cap.requests_installed],
      ].map(([l, on]) => `<span class="mini-pill ${on ? "on" : ""}">${esc(l)}</span>`).join("");
    } catch {
      $("#engine-status").textContent = "Backend unreachable";
    }
  }

  async function loadSamples() {
    try {
      const d = await api("/api/samples");
      state.samples = d.samples || [];
      $("#samples-list").innerHTML = state.samples.map((name) => `<div class="sample-card">
        <div>
          <div class="sample-name">${esc(name)}</div>
          <div class="sample-desc">${esc(SAMPLE_NOTES[name] || "Synthetic log sample")}</div>
        </div>
        <button class="btn btn-secondary btn-sm" data-run-sample="${esc(name)}" type="button">Analyze</button>
      </div>`).join("");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function loadRuns() {
    const params = new URLSearchParams();
    if (state.typeFilter) params.set("type", state.typeFilter);
    try {
      const d = await api(`/api/runs?${params.toString()}`);
      const st = d.stats || {};
      const runs = d.runs || [];
      $("#kpi-events").textContent = st.total_events ?? 0;
      $("#kpi-runs-hint").textContent = `Across ${st.total_runs ?? 0} analysis runs`;
      $("#kpi-alerts").textContent = st.total_alerts ?? 0;
      $("#kpi-crithigh").textContent = st.critical_high ?? 0;
      const topIp = (st.top_ips || [])[0];
      $("#kpi-topip").textContent = topIp ? topIp.ip : "-";
      $("#kpi-topip-hint").textContent = topIp ? `${topIp.hits} malicious hits` : "No threats recorded";

      renderDonut(st.severity_counts || {});
      renderBars($("#top-rules-chart"), st.top_rules, (r) => `<code>${esc(r.rule_id)}</code> · ${esc(r.title)}`, "count");
      renderBars($("#top-ips-chart"), st.top_ips, (x) => `<code>${esc(x.ip)}</code>`, "hits");
      renderBars($("#top-mitre-chart"), st.top_mitre, (m) => `<code>${esc(m.mitre_id)}</code>`, "count");

      $("#recent-runs-tbody").innerHTML = renderRunRows(runs.slice(0, 6), false);
      $("#runs-tbody").innerHTML = renderRunRows(runs, true);
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function loadAlerts() {
    const params = new URLSearchParams();
    if (state.sevFilter) params.set("severity", state.sevFilter);
    if (state.alertQuery) params.set("q", state.alertQuery);
    try {
      const d = await api(`/api/alerts?${params.toString()}`);
      $("#alerts-list").innerHTML = renderAlertCards(d.alerts || []);
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function runSample(name, showInSlot = true) {
    try {
      const rep = await api("/api/analyze/sample", {
        method: "POST",
        body: JSON.stringify({ name, online: $("#online-toggle").checked }),
      });
      toast(`Analyzed ${name}: ${rep.alerts.length} alerts (${rep.verdict})`);
      if (showInSlot) $("#analyze-report-slot").innerHTML = renderReportHtml(rep);
      loadRuns();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function runRaw(filename, content) {
    try {
      const rep = await api("/api/analyze/raw", {
        method: "POST",
        body: JSON.stringify({
          filename,
          content,
          log_type: $("#log-type-select").value,
          online: $("#online-toggle").checked,
        }),
      });
      toast(`Analyzed ${filename}: ${rep.alerts.length} alerts (${rep.verdict})`);
      $("#analyze-report-slot").innerHTML = renderReportHtml(rep);
      loadRuns();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function bindEvents() {
    $$(".nav-btn").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
    $$("[data-jump]").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.jump)));
    $$(".tab-btn").forEach((b) => b.addEventListener("click", () => {
      $$(".tab-btn").forEach((x) => x.classList.toggle("active", x === b));
      $$(".tab-pane").forEach((p) => p.classList.toggle("active", p.id === `tab-${b.dataset.tab}`));
    }));

    const dz = $("#dropzone"), fi = $("#file-input");
    $("#btn-browse").addEventListener("click", (e) => { e.stopPropagation(); fi.click(); });
    dz.addEventListener("click", () => fi.click());
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", async (e) => {
      e.preventDefault(); dz.classList.remove("dragover");
      const f = e.dataTransfer?.files?.[0];
      if (f) runRaw(f.name, await f.text());
    });
    fi.addEventListener("change", async () => {
      const f = fi.files?.[0];
      if (f) runRaw(f.name, await f.text());
      fi.value = "";
    });

    $("#btn-analyze-raw").addEventListener("click", () => {
      const text = $("#raw-content").value;
      if (!text.trim()) return toast("Paste raw log lines first.", "err");
      runRaw($("#raw-filename").value.trim() || "pasted.log", text);
    });

    $("#btn-load-demo").addEventListener("click", async () => {
      if (!state.samples.length) await loadSamples();
      for (const name of state.samples) await runSample(name, false);
      toast("Demo logs analyzed!");
    });

    let timer = null;
    $("#alert-search").addEventListener("input", (e) => {
      clearTimeout(timer);
      timer = setTimeout(() => { state.alertQuery = e.target.value.trim(); loadAlerts(); }, 200);
    });
    $$("#sev-chips .chip").forEach((c) => c.addEventListener("click", () => {
      state.sevFilter = c.dataset.sev || "";
      $$("#sev-chips .chip").forEach((x) => x.classList.toggle("active", x === c));
      loadAlerts();
    }));
    $$("#type-chips .chip").forEach((c) => c.addEventListener("click", () => {
      state.typeFilter = c.dataset.type || "";
      $$("#type-chips .chip").forEach((x) => x.classList.toggle("active", x === c));
      loadRuns();
    }));
    $("#btn-clear-runs").addEventListener("click", async () => {
      if (!confirm("Delete all stored analysis runs?")) return;
      await api("/api/runs", { method: "DELETE" });
      toast("History cleared.");
      loadRuns();
    });

    document.body.addEventListener("click", async (e) => {
      const sBtn = e.target.closest("[data-run-sample]");
      if (sBtn) return runSample(sBtn.dataset.runSample, true);
      const oBtn = e.target.closest("[data-open-run]");
      if (oBtn) {
        try {
          const rep = await api(`/api/runs/${oBtn.dataset.openRun}`);
          $("#modal-body").innerHTML = renderReportHtml(rep);
          $("#run-modal").hidden = false;
        } catch (err) { toast(err.message, "err"); }
        return;
      }
      const dBtn = e.target.closest("[data-del-run]");
      if (dBtn) {
        try {
          await api(`/api/runs/${dBtn.dataset.delRun}`, { method: "DELETE" });
          toast("Run deleted.");
          loadRuns();
        } catch (err) { toast(err.message, "err"); }
      }
    });

    $("#modal-close").addEventListener("click", () => { $("#run-modal").hidden = true; });
    $("#run-modal").addEventListener("click", (e) => { if (e.target === $("#run-modal")) $("#run-modal").hidden = true; });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("#run-modal").hidden = true; });
  }

  bindEvents();
  loadHealth();
  loadSamples();
  loadRuns();
})();
