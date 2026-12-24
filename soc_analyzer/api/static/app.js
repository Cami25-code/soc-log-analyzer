// Dashboard SOC : JavaScript simple, aucune dépendance.
// SÉCURITÉ : les preuves affichées sont des lignes de log, donc du texte potentiellement
// contrôlé par un attaquant. Tout est écrit avec textContent / append(texte), jamais innerHTML.
(() => {
  "use strict";

  const SEVERITY = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const SEV_LABEL = { 1: "Low", 2: "Medium", 3: "High", 4: "Critical" };
  const RULES = {
    SSH_BRUTE_FORCE: ["SSH brute force", "Block the source IP at the firewall, then check whether any login from it succeeded."],
    USER_ENUMERATION: ["Account enumeration", "The source is guessing which accounts exist. Block it and check that no probed account has a weak password."],
    SUCCESS_AFTER_FAILURES: ["Login after failures", "Treat the account as compromised: reset its credentials, end its sessions and review what it did."],
    OFF_HOURS_LOGIN: ["Off-hours login", "Ask the user whether this login was theirs. If not, treat the account as compromised."],
    PRIVILEGE_ESCALATION_ATTEMPT: ["Privilege escalation", "Ask the user whether they mistyped. If not, review that account's recent activity."],
    PORT_SCAN: ["Port scan", "Reconnaissance only, no access yet. Block the source and check which services are exposed on the ports it hit."],
  };

  const state = { analyses: [], detail: null, filters: { minSev: 1, rule: "", ip: "" } };
  const $ = (selector) => document.querySelector(selector);

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : value);
    }
    for (const child of children.flat()) if (child !== null && child !== undefined) node.append(child);
    return node;
  }

  // ---------- temps ----------
  // L'API renvoie des dates sans fuseau (UTC, voir README) : on les lit comme de l'UTC.
  const toMs = (iso) => Date.parse(/Z|[+-]\d\d:\d\d$/.test(iso) ? iso : iso + "Z");
  const pad = (n) => String(n).padStart(2, "0");
  const hhmm = (ms) => { const d = new Date(ms); return pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()); };
  const day = (ms) => new Date(ms).toISOString().slice(0, 10);
  const stamp = (ms) => day(ms) + " " + new Date(ms).toISOString().slice(11, 19);

  const plural = (n, one, many) => n + " " + (n === 1 ? one : many);

  // ---------- réseau ----------
  async function api(path, options) {
    const response = await fetch(path, options);
    if (response.status === 204) return null;
    const body = await response.json().catch(() => null);
    if (!response.ok) {
      let detail = body && body.detail;
      if (Array.isArray(detail)) detail = detail.map((d) => d.msg).join("; ");
      throw new Error(detail || "Request failed (" + response.status + ")");
    }
    return body;
  }

  function setStatus(message, ok) {
    const node = $("#status");
    node.textContent = message || "";
    node.className = ok ? "ok" : "";
  }

  async function guarded(action) {
    try { setStatus(""); await action(); } catch (error) { setStatus(error.message); }
  }

  // ---------- chargement ----------
  async function loadSidebar() {
    state.analyses = await api("/api/analyses?limit=200");
    const stats = await api("/api/stats");
    $("#totals").textContent = "Stored: " + plural(stats.analyses, "analysis", "analyses") + ", " + plural(stats.alerts, "alert", "alerts") + ".";
    renderSidebar();
  }

  async function select(id) {
    state.detail = await api("/api/analyses/" + id);
    state.filters = { minSev: 1, rule: "", ip: "" };
    renderSidebar();
    renderMain();
  }

  async function afterCreate(created) {
    setStatus("Analyzed " + created.filename + ": " + created.alert_count + " alerts from " + created.events_parsed + " events.", true);
    await loadSidebar();
    await select(created.id);
  }

  async function remove(detail) {
    if (!window.confirm('Delete "' + detail.filename + '" and its alerts?')) return;
    await api("/api/analyses/" + detail.id, { method: "DELETE" });
    state.detail = null;
    await loadSidebar();
    if (state.analyses.length) await select(state.analyses[0].id);
    else renderMain();
    setStatus("Deleted " + detail.filename + ".", true);
  }

  // ---------- rendu : colonne de gauche ----------
  function renderSidebar() {
    const list = $("#analyses");
    list.replaceChildren();
    if (!state.analyses.length) {
      list.append(el("li", { class: "muted", text: "Nothing analyzed yet." }));
      return;
    }
    for (const a of state.analyses) {
      const current = state.detail && state.detail.id === a.id;
      list.append(el("li", null,
        el("button", { type: "button", "aria-current": current ? "true" : false, onclick: () => guarded(() => select(a.id)) },
          el("span", { class: "name", text: a.filename }),
          el("span", { class: "meta", text: a.alert_count + " alerts, " + a.events_parsed + " events" }),
        ),
      ));
    }
  }

  // ---------- rendu : zone principale ----------
  function filteredAlerts() {
    const f = state.filters;
    return state.detail.alerts.filter((a) =>
      SEVERITY[a.severity] >= f.minSev &&
      (!f.rule || a.rule === f.rule) &&
      (!f.ip || (a.src_ip || "").includes(f.ip.trim())));
  }

  function renderMain() {
    const main = $("#main");
    main.replaceChildren();
    const d = state.detail;
    if (!d) {
      main.append(el("section", { class: "panel empty" },
        el("h2", { text: "No analysis yet" }),
        el("p", { text: "Choose an auth.log or a firewall log (UFW / iptables) and select Analyze file, or run the built-in sample to see what the detections look like." }),
      ));
      return;
    }

    const counts = { 1: 0, 2: 0, 3: 0, 4: 0 };
    for (const a of d.alerts) counts[SEVERITY[a.severity]] += 1;

    main.append(el("section", { class: "panel summary" },
      el("h2", { text: d.filename }),
      el("p", { class: "muted", text: d.alert_count + " alerts from " + d.events_parsed + " events (" + d.total_lines + " lines read)." }),
      el("ul", { class: "counts" },
        [4, 3, 2, 1].filter((s) => counts[s]).map((s) =>
          el("li", { class: "sev-" + s }, el("span", { class: "sev-dot" }), el("strong", { text: counts[s] }), SEV_LABEL[s]))),
      d.skipped_lines ? el("p", { class: "note", text: d.skipped_lines + " lines were not recognized and were ignored. They may contain events this tool does not detect yet." }) : null,
      el("div", { class: "body-actions" }, el("button", { type: "button", class: "btn danger", onclick: () => guarded(() => remove(d)) }, "Delete analysis")),
    ));

    const ribbonPanel = el("section", { class: "panel" }, el("h2", { text: "Alerts over time" }), el("div", { class: "ribbon", id: "ribbon" }));
    const alertsPanel = el("section", { class: "panel", id: "alerts-panel" });
    main.append(ribbonPanel, alertsPanel);
    renderFilters(alertsPanel);
    renderTimeline();
    renderAlerts();
  }

  function renderFilters(panel) {
    const d = state.detail;
    const rules = [...new Set(d.alerts.map((a) => a.rule))];
    const severity = el("select", { id: "f-sev", onchange: (e) => { state.filters.minSev = Number(e.target.value); refresh(); } },
      [1, 2, 3, 4].map((s) => el("option", { value: s, selected: state.filters.minSev === s }, s === 1 ? "All severities" : SEV_LABEL[s] + " and above")));
    const rule = el("select", { id: "f-rule", onchange: (e) => { state.filters.rule = e.target.value; refresh(); } },
      el("option", { value: "" }, "All rules"),
      rules.map((r) => el("option", { value: r, selected: state.filters.rule === r }, (RULES[r] || [r])[0])));
    const ip = el("input", { id: "f-ip", type: "search", placeholder: "e.g. 203.0.113", value: state.filters.ip, oninput: (e) => { state.filters.ip = e.target.value; refresh(); } });
    panel.append(
      el("h2", { id: "alerts-title" }),
      el("div", { class: "filters" },
        el("label", null, "Severity", severity),
        el("label", null, "Rule", rule),
        el("label", null, "Source IP contains", ip)),
      el("ul", { class: "alerts", id: "alerts" }),
    );
  }

  function refresh() { renderTimeline(); renderAlerts(); }

  function renderTimeline() {
    const box = $("#ribbon");
    box.replaceChildren();
    const alerts = filteredAlerts();
    if (!alerts.length) { box.append(el("p", { class: "muted", text: "No alert matches the current filters." })); return; }

    const spans = alerts.map((a) => [toMs(a.first_seen), toMs(a.last_seen)]);
    const lo = Math.min(...spans.map((s) => s[0]));
    const hi = Math.max(...spans.map((s) => s[1]));
    const sameDay = day(lo) === day(hi);
    let start, end, labels;
    if (sameDay) {
      start = Date.parse(day(lo) + "T00:00:00Z");
      end = start + 24 * 3600 * 1000;
      labels = [0, 3, 6, 9, 12, 15, 18, 21, 24].map((h) => [h / 24, pad(h) + ":00"]);
    } else {
      const margin = Math.max((hi - lo) * 0.03, 60000);
      start = lo - margin; end = hi + margin;
      labels = [0, 0.2, 0.4, 0.6, 0.8, 1].map((f) => [f, day(start + f * (end - start)).slice(5) + " " + hhmm(start + f * (end - start))]);
    }
    const span = end - start;

    const lanes = [...new Set(alerts.map((a) => a.rule))];
    const inner = el("div", { class: "ribbon-inner" });
    for (const rule of lanes) {
      const track = el("div", { class: "track" });
      alerts.filter((a) => a.rule === rule).forEach((a) => {
        const s = toMs(a.first_seen), e = toMs(a.last_seen);
        const mark = el("button", {
          type: "button", class: "mark sev-" + SEVERITY[a.severity],
          "aria-label": (RULES[rule] || [rule])[0] + ", " + SEV_LABEL[SEVERITY[a.severity]] + ", " + hhmm(s) + ": " + a.description,
          title: SEV_LABEL[SEVERITY[a.severity]] + " at " + hhmm(s) + ": " + a.description,
          onclick: () => reveal(a.id),
        });
        mark.style.left = ((s - start) / span * 100) + "%";
        mark.style.width = (Math.max(e - s, 0) / span * 100) + "%";
        track.append(mark);
      });
      inner.append(el("div", { class: "lane" }, el("span", { class: "lane-label", text: (RULES[rule] || [rule])[0] }), track));
    }
    const ticks = el("div", { class: "ticks" });
    for (const [fraction, text] of labels) {
      const t = el("span", { text });
      t.style.left = (fraction * 100) + "%";
      ticks.append(t);
    }
    inner.append(el("div", { class: "axis" }, el("span"), ticks));
    box.append(inner);
  }

  function renderAlerts() {
    const list = $("#alerts");
    list.replaceChildren();
    const alerts = filteredAlerts();
    $("#alerts-title").textContent = "Alerts (" + alerts.length + " of " + state.detail.alerts.length + ")";
    if (!alerts.length) { list.append(el("li", { class: "muted", text: "No alert matches the current filters." })); return; }

    for (const a of alerts) {
      const sev = SEVERITY[a.severity];
      const info = RULES[a.rule] || [a.rule, ""];
      const body = el("div", { class: "alert-body", id: "body-" + a.id, hidden: true },
        info[1] ? el("p", { class: "advice", text: info[1] }) : null,
        el("dl", { class: "kv" }, detailRows(a)),
        el("pre", { class: "evidence", text: a.evidence.join("\n") }),
      );
      const head = el("button", { type: "button", class: "alert-head", "aria-expanded": "false", "aria-controls": "body-" + a.id,
          onclick: () => toggle(a.id) },
        el("span", { class: "chip sev-" + sev }, el("span", { class: "sev-dot" }), SEV_LABEL[sev]),
        el("span", null, el("span", { class: "alert-title", text: info[0] }), el("br"), el("span", { class: "alert-desc", text: a.description })),
        el("span", { class: "alert-when", text: stamp(toMs(a.first_seen)) }),
      );
      list.append(el("li", { class: "alert", id: "alert-" + a.id }, head, body));
    }
  }

  function detailRows(a) {
    const rows = [["Source IP", a.src_ip], ["Account", a.user], ["Events", a.count], ["Duration", a.duration_seconds + " s"]];
    for (const [key, value] of Object.entries(a.details || {})) rows.push([key.replace(/_/g, " "), Array.isArray(value) ? value.join(", ") : value]);
    return rows.filter(([, v]) => v !== null && v !== undefined && v !== "")
      .flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: String(v) })]);
  }

  function toggle(id, force) {
    const body = $("#body-" + id);
    const head = $("#alert-" + id + " .alert-head");
    const open = force === undefined ? body.hidden : force;
    body.hidden = !open;
    head.setAttribute("aria-expanded", String(open));
  }

  function reveal(id) {
    const item = $("#alert-" + id);
    if (!item) return;
    toggle(id, true);
    item.scrollIntoView({ block: "center" });
    item.classList.add("flash");
    setTimeout(() => item.classList.remove("flash"), 1500);
  }

  // ---------- formulaire ----------
  function init() {
    $("#year").value = new Date().getFullYear();
    $("#file").addEventListener("change", (e) => {
      $("#file-name").textContent = e.target.files.length ? e.target.files[0].name : "No file chosen";
    });
    $("#upload-form").addEventListener("submit", (e) => {
      e.preventDefault();
      guarded(async () => {
        const file = $("#file").files[0];
        if (!file) throw new Error("Choose a log file first.");
        const form = new FormData();
        form.append("file", file);
        const year = $("#year").value;
        await afterCreate(await api("/api/analyses" + (year ? "?year=" + encodeURIComponent(year) : ""), { method: "POST", body: form }));
      });
    });
    $("#sample").addEventListener("click", () => guarded(async () => {
      await afterCreate(await api("/api/analyses/sample", { method: "POST" }));
    }));
    guarded(async () => {
      await loadSidebar();
      if (state.analyses.length) await select(state.analyses[0].id);
      else renderMain();
    });
  }

  init();
})();
