(() => {
  "use strict";

  const state = {
    csrfToken: null,
    username: null,
    isSetupMode: false,
    eventSource: null,
    snapshot: { processes: [] },
    history: [],
    treeMode: false,
    activeTab: "processes",
  };

  const el = (id) => document.getElementById(id);

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeCell(text, cls) {
    const td = document.createElement("td");
    if (cls) td.className = cls;
    td.textContent = text == null ? "" : String(text);
    return td;
  }

  function makeBadge(text, variant) {
    const span = document.createElement("span");
    span.className = "badge " + variant;
    span.textContent = text;
    return span;
  }

  function severityVariant(sev) {
    switch (String(sev || "").toUpperCase()) {
      case "CRITICAL": return "badge-critical";
      case "HIGH": return "badge-high";
      case "MEDIUM": return "badge-medium";
      case "LOW": return "badge-low";
      default: return "badge-ok";
    }
  }

  function statusVariant(st) {
    switch (String(st || "").toUpperCase()) {
      case "OK":
      case "RESOLVED": return "badge-ok";
      case "MODIFIED":
      case "DELETED": return "badge-critical";
      case "PERM_CHANGED":
      case "OPEN": return "badge-high";
      case "ACKNOWLEDGED": return "badge-medium";
      default: return "badge-low";
    }
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    const method = (options.method || "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, Object.assign({}, options, { headers, credentials: "same-origin" }));
    if (resp.status === 401 && !url.endsWith("/auth/login")) {
      showLogin();
      throw new Error("Session expired or unauthenticated.");
    }
    return resp;
  }

  function showModal(title, bodyObjOrText) {
    el("modal-title").textContent = title;
    el("modal-body").textContent = typeof bodyObjOrText === "string"
      ? bodyObjOrText
      : JSON.stringify(bodyObjOrText, null, 2);
    el("detail-modal").classList.remove("hidden");
  }

  function hideModal() {
    el("detail-modal").classList.add("hidden");
  }

  async function refreshAuthStatus() {
    try {
      const resp = await fetch("/api/v1/auth/status", { credentials: "same-origin" });
      if (!resp.ok) return;
      const st = await resp.json();
      state.isSetupMode = !st.initialized;
      if (st.username) el("login-username").value = st.username;
      if (state.isSetupMode) {
        el("auth-title").textContent = "First-Time Operator Setup";
        el("auth-subtitle").textContent = "Choose an operator password (min 10 chars, stored as PBKDF2-SHA256).";
        el("setup-confirm-wrap").classList.remove("hidden");
        el("login-totp-wrap").classList.add("hidden");
        el("login-password-confirm").required = true;
        el("login-submit").textContent = "Create Operator Account";
      } else {
        el("auth-title").textContent = "SentinelOS Lite";
        el("auth-subtitle").textContent = "Linux Process Security & File Integrity Monitor";
        el("setup-confirm-wrap").classList.add("hidden");
        el("login-totp-wrap").classList.toggle("hidden", !st.totp_enabled);
        el("login-password-confirm").required = false;
        el("login-submit").textContent = "Authenticate Session";
      }
    } catch {}
  }

  function showLogin() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    state.csrfToken = null;
    el("app-view").classList.add("hidden");
    el("login-view").classList.remove("hidden");
    refreshAuthStatus();
  }

  function showApp(username) {
    state.username = username;
    el("operator-pill").textContent = "Operator: " + username;
    el("login-view").classList.add("hidden");
    el("app-view").classList.remove("hidden");
    connectSse();
    refreshFim();
    refreshAlerts();
    refreshAudit();
  }

  function connectSse() {
    if (state.eventSource) {
      state.eventSource.close();
    }
    const statusEl = el("sse-status");
    statusEl.textContent = "CONNECTING";
    statusEl.className = "status-pill status-connecting";

    const es = new EventSource("/api/v1/stream");
    state.eventSource = es;

    es.onopen = () => {
      statusEl.textContent = "LIVE · SSE Connected";
      statusEl.className = "status-pill status-live";
    };

    es.onmessage = (evt) => {
      try {
        const frame = JSON.parse(evt.data);
        if (frame.snapshot) {
          state.snapshot = frame.snapshot;
        }
        if (Array.isArray(frame.history)) {
          state.history = frame.history;
        }
        if (frame.summary) {
          el("kpi-procs").textContent = String(frame.summary.process_count ?? 0);
          el("kpi-zombies").textContent = String(frame.summary.zombie_count ?? 0);
          el("kpi-fim").textContent = String(frame.summary.fim_watch_count ?? 0);
          el("kpi-alerts").textContent = String(frame.summary.open_alerts ?? 0);
          el("kpi-cpu").textContent = Number(frame.summary.total_cpu_percent ?? 0).toFixed(1) + "%";
          el("kpi-ram").textContent = Number(frame.summary.mem_used_percent ?? 0).toFixed(1) + "%";
        } else if (frame.snapshot) {
          el("kpi-procs").textContent = String(frame.snapshot.process_count ?? 0);
          el("kpi-zombies").textContent = String(frame.snapshot.zombie_count ?? 0);
          el("kpi-cpu").textContent = Number(frame.snapshot.total_cpu_percent ?? 0).toFixed(1) + "%";
          el("kpi-ram").textContent = Number(frame.snapshot.mem_used_percent ?? 0).toFixed(1) + "%";
        }
        if (frame.collect_ms != null) {
          el("overhead-pill").textContent = "Collect: " + Number(frame.collect_ms).toFixed(1) + " ms";
        }
        renderProcesses();
        renderZombies();
        renderCharts();

        if (Array.isArray(frame.new_alerts) && frame.new_alerts.length > 0) {
          refreshAlerts();
          refreshFim();
        }
      } catch (err) {
        console.error("SSE parse error", err);
      }
    };

    es.onerror = () => {
      statusEl.textContent = "RECONNECTING";
      statusEl.className = "status-pill status-error";
    };
  }

  function renderSparkline(svgId, values, strokeColor) {
    const svg = el(svgId);
    clearNode(svg);
    const ns = "http://www.w3.org/2000/svg";
    const w = 600;
    const h = 120;

    if (!values.length) return;
    const pts = values.map((v, i) => {
      const x = values.length === 1 ? w : (i / Math.max(1, values.length - 1)) * w;
      const clamped = Math.max(0, Math.min(100, Number(v) || 0));
      const y = h - 8 - (clamped / 100) * (h - 16);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });

    const area = document.createElementNS(ns, "polygon");
    area.setAttribute("points", `0,${h} ${pts.join(" ")} ${w},${h}`);
    area.setAttribute("fill", strokeColor);
    area.setAttribute("fill-opacity", "0.14");
    svg.appendChild(area);

    const line = document.createElementNS(ns, "polyline");
    line.setAttribute("points", pts.join(" "));
    line.setAttribute("fill", "none");
    line.setAttribute("stroke", strokeColor);
    line.setAttribute("stroke-width", "2.5");
    line.setAttribute("stroke-linecap", "round");
    line.setAttribute("stroke-linejoin", "round");
    svg.appendChild(line);
  }

  function renderCharts() {
    const hist = state.history || [];
    const cpuVals = hist.map((x) => x.total_cpu_percent ?? 0);
    const ramVals = hist.map((x) => x.mem_used_percent ?? 0);
    if (cpuVals.length) {
      el("cpu-chart-label").textContent = Number(cpuVals[cpuVals.length - 1]).toFixed(1) + "%";
    }
    if (ramVals.length) {
      el("ram-chart-label").textContent = Number(ramVals[ramVals.length - 1]).toFixed(1) + "%";
    }
    renderSparkline("cpu-chart", cpuVals, "#38BDF8");
    renderSparkline("ram-chart", ramVals, "#34D399");
  }

  function buildTreeOrder(procs) {
    const byPid = new Map();
    const children = new Map();
    for (const p of procs) {
      byPid.set(p.pid, p);
      if (!children.has(p.ppid)) children.set(p.ppid, []);
      children.get(p.ppid).push(p);
    }
    const roots = procs.filter((p) => !byPid.has(p.ppid) || p.pid === p.ppid);
    const ordered = [];
    const visited = new Set();

    function walk(node, depth) {
      if (visited.has(node.pid)) return;
      visited.add(node.pid);
      ordered.push({ proc: node, depth });
      const kids = children.get(node.pid) || [];
      for (const k of kids) walk(k, Math.min(depth + 1, 8));
    }
    for (const r of roots) walk(r, 0);
    for (const p of procs) {
      if (!visited.has(p.pid)) walk(p, 0);
    }
    return ordered;
  }

  function renderProcesses() {
    const tbody = el("proc-tbody");
    clearNode(tbody);
    const procs = state.snapshot.processes || [];
    const q = el("proc-search").value.trim().toLowerCase();
    const stFilter = el("proc-state-filter").value;

    let rows = state.treeMode
      ? buildTreeOrder(procs)
      : procs.map((proc) => ({ proc, depth: 0 }));

    rows = rows.filter(({ proc }) => {
      if (stFilter !== "ALL" && proc.state !== stFilter) return false;
      if (!q) return true;
      return (
        String(proc.pid).includes(q) ||
        String(proc.ppid).includes(q) ||
        String(proc.name || "").toLowerCase().includes(q) ||
        String(proc.cmdline || "").toLowerCase().includes(q)
      );
    });

    for (const { proc, depth } of rows.slice(0, 250)) {
      const tr = document.createElement("tr");
      tr.className = "clickable-row";
      tr.addEventListener("click", () => showModal(`Process PID ${proc.pid} (${proc.name})`, proc));

      tr.appendChild(makeCell(proc.pid, "mono"));
      tr.appendChild(makeCell(proc.ppid, "mono"));

      const prefix = depth > 0 ? "  ".repeat(depth) + "|- " : "";
      tr.appendChild(makeCell(prefix + (proc.name || ""), "mono"));

      const stateTd = document.createElement("td");
      const badgeCls = proc.state === "Z" ? "badge-critical" : (proc.state === "R" ? "badge-ok" : "badge-low");
      stateTd.appendChild(makeBadge(proc.state, badgeCls));
      tr.appendChild(stateTd);

      tr.appendChild(makeCell(Number(proc.cpu_percent ?? 0).toFixed(1), "mono"));
      tr.appendChild(makeCell((Number(proc.rss_kb ?? 0) / 1024).toFixed(1), "mono"));
      tr.appendChild(makeCell(proc.threads ?? 1, "mono"));
      tr.appendChild(makeCell(proc.sched_policy || "N/A", "mono"));
      const cmd = String(proc.cmdline || "");
      tr.appendChild(makeCell(cmd.length > 70 ? cmd.slice(0, 70) + "..." : cmd, "mono"));
      tbody.appendChild(tr);
    }
  }

  function renderZombies() {
    const tbody = el("zombie-tbody");
    clearNode(tbody);
    const zombies = (state.snapshot.processes || []).filter((p) => p.state === "Z");
    const banner = el("zombie-banner");
    if (zombies.length === 0) {
      banner.textContent = "No Zombies Active";
      banner.className = "badge badge-ok";
    } else {
      banner.textContent = `${zombies.length} Zombie(s) Detected`;
      banner.className = "badge badge-critical";
    }

    for (const z of zombies) {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(z.pid, "mono"));
      tr.appendChild(makeCell(z.ppid, "mono"));
      tr.appendChild(makeCell(z.uid, "mono"));
      tr.appendChild(makeCell(z.name, "mono"));
      tr.appendChild(makeCell(z.cmdline, "mono"));
      tbody.appendChild(tr);
    }
  }

  async function refreshFim() {
    try {
      const resp = await apiFetch("/api/v1/fim/baselines");
      if (!resp.ok) return;
      const data = await resp.json();
      const baselines = data.baselines || [];
      el("kpi-fim").textContent = String(baselines.length);
      const tbody = el("fim-tbody");
      clearNode(tbody);

      for (const b of baselines) {
        const tr = document.createElement("tr");
        tr.appendChild(makeCell(b.path, "mono"));

        const stTd = document.createElement("td");
        stTd.appendChild(makeBadge(b.status, statusVariant(b.status)));
        tr.appendChild(stTd);

        tr.appendChild(makeCell(String(b.sha256 || "").slice(0, 16) + "...", "mono"));
        tr.appendChild(makeCell(b.size_bytes + " B", "mono"));
        tr.appendChild(makeCell(b.mode_octal, "mono"));
        tr.appendChild(makeCell(`${b.uid}:${b.gid}`, "mono"));
        tr.appendChild(makeCell(String(b.updated_at || "").slice(0, 19).replace("T", " "), "mono"));

        const actTd = document.createElement("td");
        const grp = document.createElement("div");
        grp.className = "btn-group";

        const rebBtn = document.createElement("button");
        rebBtn.type = "button";
        rebBtn.className = "btn btn-secondary btn-sm";
        rebBtn.textContent = "Re-baseline";
        rebBtn.addEventListener("click", async () => {
          await apiFetch("/api/v1/fim/rebaseline", { method: "POST", body: JSON.stringify({ path: b.path }) });
          refreshFim();
          refreshAudit();
        });

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-danger btn-sm";
        delBtn.textContent = "Remove";
        delBtn.addEventListener("click", async () => {
          await apiFetch("/api/v1/fim/watch?path=" + encodeURIComponent(b.path), { method: "DELETE" });
          refreshFim();
          refreshAudit();
        });

        grp.appendChild(rebBtn);
        grp.appendChild(delBtn);
        actTd.appendChild(grp);
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      }
    } catch (err) {
      console.error("FIM load error", err);
    }
  }

  async function refreshAlerts() {
    try {
      const params = new URLSearchParams();
      const sev = el("alert-severity-filter").value;
      const st = el("alert-status-filter").value;
      const search = el("alert-search").value.trim();
      if (sev) params.set("severity", sev);
      if (st) params.set("status", st);
      if (search) params.set("search", search);

      const resp = await apiFetch("/api/v1/alerts?" + params.toString());
      if (!resp.ok) return;
      const data = await resp.json();
      el("kpi-alerts").textContent = String(data.open_count ?? 0);

      const tbody = el("alerts-tbody");
      clearNode(tbody);
      for (const a of (data.alerts || [])) {
        const tr = document.createElement("tr");
        tr.appendChild(makeCell(a.id, "mono"));
        tr.appendChild(makeCell(String(a.timestamp || "").slice(0, 19).replace("T", " "), "mono"));
        tr.appendChild(makeCell(a.rule_id, "mono"));

        const sevTd = document.createElement("td");
        sevTd.appendChild(makeBadge(a.severity, severityVariant(a.severity)));
        tr.appendChild(sevTd);

        tr.appendChild(makeCell(a.resource, "mono"));
        tr.appendChild(makeCell(a.summary));

        const stTd = document.createElement("td");
        stTd.appendChild(makeBadge(a.status, statusVariant(a.status)));
        tr.appendChild(stTd);

        const actTd = document.createElement("td");
        const grp = document.createElement("div");
        grp.className = "btn-group";

        const evBtn = document.createElement("button");
        evBtn.type = "button";
        evBtn.className = "btn btn-secondary btn-sm";
        evBtn.textContent = "Evidence";
        evBtn.addEventListener("click", () => {
          let parsed = a.evidence_json;
          try { parsed = JSON.parse(a.evidence_json); } catch {}
          showModal(`Alert #${a.id} — ${a.rule_id}`, {
            timestamp: a.timestamp,
            severity: a.severity,
            resource: a.resource,
            summary: a.summary,
            evidence: parsed
          });
        });

        const ackBtn = document.createElement("button");
        ackBtn.type = "button";
        ackBtn.className = "btn btn-secondary btn-sm";
        ackBtn.textContent = "Ack";
        ackBtn.addEventListener("click", async () => {
          await apiFetch(`/api/v1/alerts/${a.id}/status`, { method: "POST", body: JSON.stringify({ status: "ACKNOWLEDGED" }) });
          refreshAlerts();
          refreshAudit();
        });

        const resBtn = document.createElement("button");
        resBtn.type = "button";
        resBtn.className = "btn btn-secondary btn-sm";
        resBtn.textContent = "Resolve";
        resBtn.addEventListener("click", async () => {
          await apiFetch(`/api/v1/alerts/${a.id}/status`, { method: "POST", body: JSON.stringify({ status: "RESOLVED" }) });
          refreshAlerts();
          refreshAudit();
        });

        grp.appendChild(evBtn);
        grp.appendChild(ackBtn);
        grp.appendChild(resBtn);
        actTd.appendChild(grp);
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      }
    } catch (err) {
      console.error("Alert load error", err);
    }
  }

  async function refreshAudit() {
    try {
      const resp = await apiFetch("/api/v1/audit?limit=80");
      if (!resp.ok) return;
      const data = await resp.json();
      const tbody = el("audit-tbody");
      clearNode(tbody);

      for (const e of (data.entries || [])) {
        const tr = document.createElement("tr");
        tr.appendChild(makeCell(e.id, "mono"));
        tr.appendChild(makeCell(String(e.timestamp || "").slice(0, 19).replace("T", " "), "mono"));
        tr.appendChild(makeCell(e.actor, "mono"));
        tr.appendChild(makeCell(e.action, "mono"));
        tr.appendChild(makeCell(e.resource, "mono"));
        tr.appendChild(makeCell(e.outcome, "mono"));
        tr.appendChild(makeCell(String(e.entry_hash || "").slice(0, 14) + "...", "mono"));
        tbody.appendChild(tr);
      }
    } catch (err) {
      console.error("Audit load error", err);
    }
  }

  async function downloadReport(fmt) {
    const resp = await apiFetch(`/api/v1/reports/export?format=${encodeURIComponent(fmt)}`);
    if (!resp.ok) return;
    const text = await resp.text();
    const blob = new Blob([text], { type: fmt === "csv" ? "text/csv;charset=utf-8" : "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel_alerts.${fmt}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    refreshAudit();
  }

  function wireEvents() {
    el("login-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      const errBox = el("login-error");
      errBox.classList.add("hidden");
      const username = el("login-username").value.trim();
      const password = el("login-password").value;

      if (state.isSetupMode) {
        const confirmPw = el("login-password-confirm").value;
        if (password !== confirmPw) {
          errBox.textContent = "Passwords do not match.";
          errBox.classList.remove("hidden");
          return;
        }
      }

      const endpoint = state.isSetupMode ? "/api/v1/auth/setup" : "/api/v1/auth/login";
      const totpCode = el("login-totp") ? el("login-totp").value.trim() : "";
      const payload = state.isSetupMode
        ? { username, password }
        : { username, password, totp_code: totpCode || null };

      const resp = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(payload)
      });
      const body = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        if (body.requires_2fa) {
          el("login-totp-wrap").classList.remove("hidden");
        }
        errBox.textContent = body.error || "Authentication failed.";
        errBox.classList.remove("hidden");
        return;
      }
      el("login-password").value = "";
      el("login-password-confirm").value = "";
      if (el("login-totp")) el("login-totp").value = "";
      state.isSetupMode = false;
      state.csrfToken = body.csrf_token;
      showApp(body.username);
    });

    el("logout-btn").addEventListener("click", async () => {
      try {
        await apiFetch("/api/v1/auth/logout", { method: "POST" });
      } finally {
        showLogin();
      }
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        state.activeTab = target;
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === "tab-" + target));
        if (target === "fim") refreshFim();
        if (target === "alerts") refreshAlerts();
        if (target === "lab") refreshAudit();
      });
    });

    el("proc-search").addEventListener("input", renderProcesses);
    el("proc-state-filter").addEventListener("change", renderProcesses);
    el("proc-view-toggle").addEventListener("click", () => {
      state.treeMode = !state.treeMode;
      el("proc-view-toggle").textContent = state.treeMode ? "View: Parent-Child Tree" : "View: Flat Table";
      renderProcesses();
    });

    el("fim-add-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      const feedback = el("fim-feedback");
      const pathVal = el("fim-path-input").value.trim();
      if (!pathVal) return;
      const resp = await apiFetch("/api/v1/fim/watch", {
        method: "POST",
        body: JSON.stringify({ path: pathVal })
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        feedback.textContent = "Error: " + (data.error || "Failed to add watch");
        return;
      }
      el("fim-path-input").value = "";
      feedback.textContent = "Baselined and watching via inotify: " + (data.baseline?.path || pathVal);
      refreshFim();
      refreshAudit();
    });

    el("fim-scan-btn").addEventListener("click", async () => {
      await apiFetch("/api/v1/fim/scan", { method: "POST" });
      refreshFim();
      refreshAlerts();
    });

    el("alerts-refresh-btn").addEventListener("click", refreshAlerts);
    el("alert-severity-filter").addEventListener("change", refreshAlerts);
    el("alert-status-filter").addEventListener("change", refreshAlerts);
    el("alert-search").addEventListener("input", refreshAlerts);
    el("export-csv-btn").addEventListener("click", () => downloadReport("csv"));
    el("export-json-btn").addEventListener("click", () => downloadReport("json"));

    document.querySelectorAll(".lab-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const scenario = btn.getAttribute("data-scenario");
        el("lab-output").textContent = `Running controlled OS lab scenario: ${scenario}...`;
        const resp = await apiFetch("/api/v1/lab/run", {
          method: "POST",
          body: JSON.stringify({ scenario })
        });
        const data = await resp.json().catch(() => ({}));
        el("lab-output").textContent = JSON.stringify(data, null, 2);
        refreshAlerts();
        refreshAudit();
      });
    });

    el("syscall-demo-btn").addEventListener("click", async () => {
      const resp = await apiFetch("/api/v1/syscall-demo");
      const data = await resp.json().catch(() => ({}));
      el("lab-output").textContent = JSON.stringify(data, null, 2);
    });

    el("audit-verify-btn").addEventListener("click", async () => {
      const resp = await apiFetch("/api/v1/audit/verify");
      const data = await resp.json().catch(() => ({}));
      el("audit-verify-banner").textContent = data.valid
        ? `VALID: Verified ${data.checked_rows} hash-chained audit rows (Head: ${String(data.head_hash || "").slice(0, 16)}...)`
        : `TAMPER DETECTED at row #${data.broken_at_id}: ${data.reason}`;
      refreshAudit();
    });

    el("audit-refresh-btn").addEventListener("click", refreshAudit);
    el("modal-close-btn").addEventListener("click", hideModal);
    el("detail-modal").addEventListener("click", (evt) => {
      if (evt.target === el("detail-modal")) hideModal();
    });
  }

  async function bootstrap() {
    wireEvents();
    try {
      const resp = await fetch("/api/v1/auth/me", { credentials: "same-origin" });
      if (resp.ok) {
        const data = await resp.json();
        state.csrfToken = data.csrf_token;
        showApp(data.username);
        return;
      }
    } catch {}
    showLogin();
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
