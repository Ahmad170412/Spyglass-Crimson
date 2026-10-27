(() => {
  const viewNames = ["overview", "website", "ip", "settings"];
  const views = Array.from(document.querySelectorAll("[data-view-panel]"));
  const navItems = Array.from(document.querySelectorAll("[data-view]"));
  const sourceCount = document.getElementById("sourceCount");
  const readinessBar = document.getElementById("readinessBar");
  const meterSegments = Array.from(document.querySelectorAll("#readinessBar .meter-seg"));

  const focusAfterNavTargets = {};

  // Declared up here because `showView` renders a tab's results during module
  // init, before the results section below is evaluated: a `const` there would
  // be in its temporal dead zone and the first render would reject.
  const renderTokens = { website: 0, ip: 0 };
  // Per-tab live scan panel: null until a run is in flight, so a tab switch
  // mid-run refreshes nothing and leaves the running panel in place.
  const scanPanels = { website: null, ip: null };
  const TAB_KINDS = {
    website: ["domain"],
    ip: ["ip", "cidr", "asn"],
  };

  const viewTitles = {
    overview: "Overview",
    website: "Website",
    ip: "IP address",
    settings: "Settings",
  };

  /* API layer ------------------------------------------------------- */

  const API_BASE = "/api";

  async function apiGet(path) {
    const response = await fetch(`${API_BASE}${path}`, {
      headers: { Accept: "application/json" },
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const message = payload && payload.error ? payload.error : `Request failed (${response.status})`;
      throw new Error(message);
    }
    return payload;
  }

  async function apiSend(path, method, body) {
    const response = await fetch(`${API_BASE}${path}`, {
      method,
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const message = payload && payload.error ? payload.error : `Request failed (${response.status})`;
      throw new Error(message);
    }
    return payload;
  }

  /* Source inventory ------------------------------------------------ */

  let sourceInventory = { sources: [], summary: {} };

  async function loadSources() {
    try {
      sourceInventory = await apiGet("/sources");
    } catch (_error) {
      sourceInventory = { sources: [], summary: {} };
    }
    renderOverviewSources();
    syncActiveAvailability();
  }

  function sourceById(id) {
    return sourceInventory.sources.find((item) => item.id === id) || null;
  }

  function aggressiveIds() {
    const ids = sourceInventory.sources
      .filter((item) => item.layer === "aggressive")
      .map((item) => item.id);
    // Fallback if /api/sources is unreachable: keep every module the UI offers
    // recognised as active, or it would be rejected by the API.
    return new Set(ids.length ? ids : ["http", "tls", "axfr", "nmap", "nuclei"]);
  }

  function syncActiveAvailability() {
    document.querySelectorAll("[data-active-source]").forEach((row) => {
      const id = row.dataset.activeSource;
      const item = sourceById(id);
      const available = !item || item.available !== false;
      const input = row.querySelector("input");
      const tag = row.querySelector("[data-active-tag]");

      if (input) {
        input.dataset.available = available ? "1" : "0";
        if (!available) input.checked = false;
      }
      row.classList.toggle("is-unavailable", !available);

      if (tag && item && item.requires_binary) {
        tag.textContent = available ? item.requires_binary : "not installed";
      }
      if (!available && item) {
        row.title = `Install ${item.missing || item.requires_binary} to enable this module.`;
      } else {
        row.removeAttribute("title");
      }
    });

    formRefreshers.forEach((refresh) => refresh());
  }

  function renderOverviewSources() {
    const container = document.querySelector("[data-source-list]");
    if (!container) return;

    const core = sourceInventory.sources.filter((item) => item.layer === "core");
    const enrichment = sourceInventory.sources.filter((item) => item.layer === "enrichment");
    const aggressive = sourceInventory.sources.filter((item) => item.layer === "aggressive");

    container.innerHTML = [
      groupMarkup("Core sources", "Keyless", core),
      groupMarkup("Enrichment", "Optional keys", enrichment),
      groupMarkup("Aggressive", "Authorization required", aggressive),
    ].join("");

    const summary = sourceInventory.summary || {};
    const coreTotal = summary.core || 0;
    const coreReady = summary.core_implemented || 0;
    const enrTotal = summary.enrichment || 0;
    const enrReady = summary.enrichment_implemented || 0;
    const aggTotal = summary.aggressive || 0;
    const aggReady = summary.aggressive_available || 0;

    if (sourceCount) {
      sourceCount.textContent =
        `${coreReady}/${coreTotal} core · ${enrReady}/${enrTotal} enrichment` +
        (aggTotal ? ` · ${aggReady}/${aggTotal} aggressive` : "");
    }

    // The bar has a fixed number of segments; scale it to the real source count
    // so it does not sit pinned at full once the inventory outgrows the meter.
    const onCount = coreTotal
      ? Math.max(
          0,
          Math.min(meterSegments.length, Math.round((meterSegments.length * coreReady) / coreTotal))
        )
      : 0;
    meterSegments.forEach((segment, index) => {
      segment.classList.toggle("is-on", index < onCount);
    });

    if (readinessBar) {
      readinessBar.setAttribute("aria-label", `${coreReady} of ${coreTotal} core sources implemented`);
    }
  }

  function groupMarkup(title, meta, items) {
    if (!items.length) return "";
    return [
      `<div class="source-group">`,
      `<div class="group-head"><h3>${title}</h3><span>${meta}</span></div>`,
      `<div class="source-list">`,
      items.map(rowMarkup).join(""),
      `</div></div>`,
    ].join("");
  }

  function rowMarkup(item) {
    const health = item.health || { status: "unknown" };
    let state;
    if (item.requires_key && !keyConfigured(item.id)) {
      state =
        '<span class="status status--missing"><span class="status-dot"></span>Key needed</span>' +
        `<a class="text-link" href="#settings" data-focus="${escapeHtml(item.id)}Key">Add key</a>`;
    } else if (item.requires_binary && item.available === false) {
      const missing = escapeHtml(item.missing || item.requires_binary);
      const label = item.layer === "aggressive" ? "Not found" : "Not installed";
      state = `<span class="status status--missing" title="${missing} was not found on this machine"><span class="status-dot"></span>${label}</span>`;
    } else if (health.status === "error") {
      state = '<span class="status status--error" title="Last run failed"><span class="status-dot"></span>Error</span>';
    } else if (health.status === "ok") {
      state = '<span class="status status--active"><span class="status-dot"></span>Active</span>';
    } else {
      state = '<span class="status status--ready" title="Implemented, not run yet"><span class="status-dot"></span>Ready</span>';
    }

    return [
      `<div class="source-row" data-source="${escapeHtml(item.id)}">`,
      `<div class="source-main">`,
      `<span class="source-name">${escapeHtml(item.label)}</span>`,
      `<span class="source-detail">${escapeHtml(item.description)}</span>`,
      `</div>`,
      `<span class="source-state">${state}</span>`,
      `</div>`,
    ].join("");
  }

  /* Key state ------------------------------------------------------- */

  let credentials = { credentials: [], backend: "file" };

  async function loadCredentials() {
    try {
      credentials = await apiGet("/credentials");
    } catch (_error) {
      credentials = { credentials: [], backend: "file" };
    }
    renderKeyStates();
    // Key state changes what the overview may claim about keyed sources.
    renderOverviewSources();
  }

  function credFor(provider) {
    return credentials.credentials.find((item) => item.provider === provider) || null;
  }

  function keyConfigured(provider) {
    const item = credFor(provider);
    return Boolean(item && item.configured);
  }

  /* Egress -------------------------------------------------------- */

  async function loadEgress() {
    const state = document.querySelector("[data-egress-state]");
    const detail = document.querySelector("[data-egress-detail]");
    const badge = document.querySelector("[data-egress-badge]");
    if (!state || !detail || !badge) return;

    try {
      const health = await apiGet("/health");
      const egress = health.egress || { mode: "direct" };
      if (egress.mode === "proxy") {
        state.textContent = egress.tor ? "Tor" : "Proxy";
        detail.textContent = `Passive lookups leave this machine through ${escapeHtml(egress.proxy || "the proxy")}.`;
        badge.innerHTML = '<span class="status status--active"><span class="status-dot"></span>Proxied</span>';
      } else {
        state.textContent = "Direct";
        detail.textContent = "Passive lookups connect directly from this machine.";
        badge.innerHTML = '<span class="status status--warn"><span class="status-dot"></span>Direct</span>';
      }
    } catch (error) {
      state.textContent = "Unknown";
      detail.textContent = "Could not read this server's egress configuration.";
      badge.innerHTML = '<span class="status status--error"><span class="status-dot"></span>Error</span>';
    }
  }

  function renderKeyStates() {
    credentials.credentials.forEach((item) => {
      const state = document.querySelector(`[data-key-state="${item.provider}"]`);
      const button = document.querySelector(`[data-save-key="${item.provider}"]`);
      if (state) {
        state.className = item.configured ? "key-state is-set" : "key-state";
        state.innerHTML = item.configured
          ? '<span class="status-dot"></span>Key set'
          : '<span class="status-dot"></span>Not configured';
      }
      if (button) button.textContent = item.configured ? "Replace" : "Save key";
    });
  }

  document.querySelectorAll("[data-save-key]").forEach((button) => {
    button.addEventListener("click", async () => {
      const provider = button.dataset.saveKey;
      const input = document.getElementById(`${provider}Key`);
      const state = document.querySelector(`[data-key-state="${provider}"]`);
      const value = input.value.trim();

      if (!value) {
        if (state) {
          state.className = "key-state is-error";
          state.innerHTML = '<span class="status-dot"></span>Enter a key';
        }
        input.focus();
        return;
      }

      button.disabled = true;
      const original = button.textContent;
      button.textContent = "Saving…";
      try {
        await apiSend(`/credentials/${provider}`, "PUT", { secret: value });
        input.value = "";
        input.placeholder = "Key set — paste a new key to replace";
        await loadCredentials();
      } catch (error) {
        if (state) {
          state.className = "key-state is-error";
          state.innerHTML = '<span class="status-dot"></span>Could not save';
        }
      } finally {
        button.disabled = false;
        button.textContent = original;
      }
    });
  });

  document.querySelectorAll("[data-test-key]").forEach((button) => {
    button.addEventListener("click", async () => {
      const provider = button.dataset.testKey;
      const out = document.querySelector(`[data-key-result="${provider}"]`);
      button.disabled = true;
      if (out) {
        out.textContent = "Testing…";
        out.className = "key-result";
      }
      try {
        const payload = await apiSend(`/credentials/${provider}/test`, "POST", {});
        if (out) {
          out.textContent = payload.message || (payload.ok ? "Key valid" : "Key rejected");
          out.className = payload.ok ? "key-result is-ok" : "key-result is-error";
        }
      } catch (error) {
        if (out) {
          out.textContent = error.message;
          out.className = "key-result is-error";
        }
      } finally {
        button.disabled = false;
      }
    });
  });

  document.querySelectorAll("[data-remove-key]").forEach((button) => {
    button.addEventListener("click", async () => {
      const provider = button.dataset.removeKey;
      const out = document.querySelector(`[data-key-result="${provider}"]`);
      button.disabled = true;
      if (out) {
        out.textContent = "Removing…";
        out.className = "key-result";
      }
      try {
        await apiSend(`/credentials/${provider}`, "DELETE");
        await loadCredentials();
        if (out) {
          out.textContent = "Key removed";
          out.className = "key-result";
        }
        const input = document.getElementById(`${provider}Key`);
        if (input) {
          input.value = "";
          input.placeholder = "Paste API key";
        }
      } catch (error) {
        if (out) {
          out.textContent = error.message;
          out.className = "key-result is-error";
        }
      } finally {
        button.disabled = false;
      }
    });
  });

  /* Views ----------------------------------------------------------- */

  function currentViewFromHash() {
    return (location.hash || "").replace("#", "");
  }

  function showView(name) {
    const targetName = viewNames.includes(name) ? name : "overview";

    views.forEach((view) => {
      const active = view.dataset.viewPanel === targetName;
      view.hidden = !active;
      view.classList.toggle("is-active", active);
    });

    navItems.forEach((item) => {
      const active = item.dataset.view === targetName;
      item.classList.toggle("is-active", active);
      if (active) {
        item.setAttribute("aria-current", "page");
      } else {
        item.removeAttribute("aria-current");
      }
    });

    document.title = `Spyglass-Crimson — ${viewTitles[targetName]}`;
    window.scrollTo({ top: 0, left: 0, behavior: "auto" });

    // Results live inside their own tab, so opening a tab refreshes it — but
    // a run in flight owns the host until it finishes.
    if (
      (targetName === "website" || targetName === "ip") &&
      !scanPanels[targetName]
    ) {
      renderTabResults(targetName);
    }
  }

  if (!location.hash) {
    history.replaceState(null, "", "#overview");
  }

  showView(viewNames.includes(currentViewFromHash()) ? currentViewFromHash() : "overview");

  window.addEventListener("hashchange", () => {
    const name = currentViewFromHash();
    if (viewNames.includes(name)) {
      showView(name);
    }
  });

  document.addEventListener("click", (event) => {
    const trigger = event.target.closest("[data-focus]");
    if (trigger) {
      focusAfterNavTargets.field = trigger.dataset.focus;
      const field = document.getElementById(trigger.dataset.focus);
      if (field) requestAnimationFrame(() => field.focus());
    }
  });

  /* Run orchestration ---------------------------------------------- */

  async function startRun({ target, mode, layer, sources, aggressive, activeSources, options }) {
    const payload = await apiSend("/runs", "POST", {
      target,
      mode,
      layer: layer || null,
      sources: Array.isArray(sources) && sources.length ? sources : null,
      aggressive: Boolean(aggressive),
      active_sources:
        Array.isArray(activeSources) && activeSources.length ? activeSources : null,
      options: options && typeof options === "object" ? options : null,
    });
    // The create response carries the plan, so the first progress frame can
    // list every source before any of them has finished.
    return payload;
  }

  async function pollRun(runId, { onUpdate, interval = 800, timeoutMs = 180000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      let payload;
      try {
        payload = await apiGet(`/runs/${runId}`);
      } catch (error) {
        await sleep(interval);
        continue;
      }
      if (onUpdate) onUpdate(payload);
      if (payload.status === "complete" || payload.status === "error") {
        return payload;
      }
      await sleep(interval);
    }
    throw new Error("Timed out waiting for the run to finish");
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function setRunButton(button, label, busy) {
    if (!button) return;
    button.disabled = Boolean(busy);
    button.classList.toggle("is-busy", Boolean(busy));
    button.innerHTML = busy
      ? `<span class="btn-spinner" aria-hidden="true"></span>${escapeHtml(label)}`
      : escapeHtml(label);
  }

  async function runAndFollow(form, { target, mode, layer, sources, aggressive, activeSources, options }) {
    const runButton = form.querySelector("[data-run]");
    const note = form.querySelector("[data-form-note]");
    const originalLabel = runButton ? runButton.textContent : "";
    const tab = form.dataset.scan === "website" ? "website" : "ip";

    setRunButton(runButton, "Starting…", true);
    if (note) {
      note.textContent = "Creating run…";
      note.classList.remove("is-error");
      note.hidden = false;
    }

    try {
      const created = await startRun({ target, mode, layer, sources, aggressive, activeSources, options });
      activeRunId = created.id;

      if (note) note.textContent = `Run ${created.id} queued.`;
      setRunButton(runButton, "Running…", true);

      // First frame: the whole checklist, every source still queued. Polls
      // then patch only the rows that changed.
      renderTabProgress(tab, created.id, {
        status: "queued",
        target: created.target,
        meta: { plan: created.plan || [] },
        source_runs: [],
        summary: {},
      });
      await pollRun(created.id, {
        onUpdate: (payload) => renderTabProgress(tab, created.id, payload),
      });
      await renderTabResults(tab, created.id);
    } catch (error) {
      failScanPanel(tab);
      if (note) {
        note.textContent = error.message;
        note.classList.add("is-error");
        note.hidden = false;
      }
      setRunButton(runButton, originalLabel, false);
      return;
    }

    setRunButton(runButton, originalLabel, false);
    if (note) note.hidden = true;
  }

  /* Results (rendered inside each tab) ------------------------------ */

  let activeRunId = null;
  let lastResults = null;

  function tabHost(tab) {
    return document.querySelector(`[data-results-host="${tab}"]`);
  }

  function sourceLabel(id) {
    const meta = sourceById(id);
    return meta && meta.label ? meta.label : id;
  }

  function truncateMeta(value, limit = 90) {
    const text = String(value || "").replace(/\s+/g, " ").trim();
    if (!text) return "";
    return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
  }

  function elapsedLabel(ms) {
    const seconds = Math.max(0, Math.floor(ms / 1000));
    const minutes = Math.floor(seconds / 60);
    return `${minutes}:${String(seconds % 60).padStart(2, "0")}`;
  }

  function clearScanPanel(tab) {
    const panel = scanPanels[tab];
    if (!panel) return;
    if (panel.timer) window.clearInterval(panel.timer);
    scanPanels[tab] = null;
  }

  function failScanPanel(tab) {
    const panel = scanPanels[tab];
    if (!panel) return;
    if (panel.timer) window.clearInterval(panel.timer);
    panel.section.classList.add("is-failed");
    panel.section.setAttribute("aria-busy", "false");
    if (panel.stateLabel) panel.stateLabel.textContent = "Failed";
  }

  function matchesTab(tab, run) {
    return (TAB_KINDS[tab] || []).includes(run.target_kind);
  }

  // In-flight view: the panel is built once per run and then patched, so the
  // radar sweep, progress shimmer and running spinner never restart mid-run.
  const SCAN_STATE_LABELS = {
    queued: "Queued",
    running: "Running",
    complete: "Finishing",
    error: "Failed",
  };

  const SCAN_STEP_CLASSES = {
    ok: "is-ok",
    partial: "is-partial",
    empty: "is-quiet",
    not_found: "is-quiet",
    skipped: "is-skipped",
    error: "is-error",
  };

  function renderTabProgress(tab, runId, payload) {
    const host = tabHost(tab);
    if (!host) return;
    renderTokens[tab] += 1;
    host.hidden = false;

    let panel = scanPanels[tab];
    if (!panel || panel.runId !== runId) {
      clearScanPanel(tab);
      panel = buildScanPanel(tab, runId, payload);
      scanPanels[tab] = panel;
    }
    patchScanPanel(panel, payload);
  }

  function buildScanPanel(tab, runId, payload) {
    const host = tabHost(tab);
    host.innerHTML = "";

    const rawPlan = payload.meta && Array.isArray(payload.meta.plan) ? payload.meta.plan : [];
    const plan = rawPlan.map(String);

    const section = document.createElement("section");
    section.className = "scan-live";
    section.setAttribute("aria-busy", "true");
    section.innerHTML = [
      `<div class="res-head">`,
      `<div class="res-head-main">`,
      `<span class="scan-radar" aria-hidden="true">`,
      `<span class="scan-radar-sweep"></span>`,
      `<span class="scan-radar-ping"></span>`,
      `<span class="scan-radar-ping scan-radar-ping--late"></span>`,
      `</span>`,
      `<h2>${escapeHtml(payload.target || runId)}</h2>`,
      `<span class="res-kind" data-scan-state>Queued</span>`,
      `</div>`,
      `<div class="res-head-meta">`,
      `<span class="res-count" data-scan-count>0/${plan.length} sources · 0 records</span>`,
      `<span class="scan-clock" data-scan-clock>0:00</span>`,
      `</div></div>`,
      `<div class="scan-track" role="progressbar" aria-label="Scan progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" data-scan-track>`,
      `<div class="scan-fill" data-scan-fill style="width:0%"><span class="scan-fill-sweep"></span></div>`,
      `</div>`,
      `<ol class="scan-steps" data-scan-steps></ol>`,
    ].join("");
    host.appendChild(section);

    const stepsList = section.querySelector("[data-scan-steps]");
    const steps = plan.map((id) => {
      const li = document.createElement("li");
      li.className = "scan-step is-queued";
      li.innerHTML = [
        `<span class="scan-step-mark" aria-hidden="true"></span>`,
        `<span class="scan-step-name">${escapeHtml(sourceLabel(id))}</span>`,
        `<span class="scan-step-meta">queued</span>`,
      ].join("");
      stepsList.appendChild(li);
      return {
        id,
        el: li,
        meta: li.querySelector(".scan-step-meta"),
        state: "is-queued",
      };
    });

    const startedAt = Date.now();
    const panel = {
      runId,
      section,
      steps,
      lastWidth: -1,
      count: section.querySelector("[data-scan-count]"),
      clock: section.querySelector("[data-scan-clock]"),
      stateLabel: section.querySelector("[data-scan-state]"),
      fill: section.querySelector("[data-scan-fill]"),
      track: section.querySelector("[data-scan-track]"),
      timer: window.setInterval(() => {
        panel.clock.textContent = elapsedLabel(Date.now() - startedAt);
      }, 1000),
    };
    return panel;
  }

  function patchScanPanel(panel, payload) {
    const sourceRuns = payload.source_runs || [];
    const summary = payload.summary || {};
    const finished = new Map(
      sourceRuns.map((item) => [String(item.source), item])
    );

    // Sources run in parallel: a row still marked "running" is in flight, a
    // finished row is done, and a planned source without a row is queued.
    panel.steps.forEach((step) => {
      const item = finished.get(step.id);
      let state;
      let meta;
      if (item && String(item.status || "") === "running") {
        state = "is-running";
        meta = "querying…";
      } else if (item) {
        const status = String(item.status || "ok");
        state = `is-done ${SCAN_STEP_CLASSES[status] || "is-quiet"}`;
        if (item.error) {
          meta = truncateMeta(item.error);
        } else if (status === "empty") {
          meta = "no data";
        } else if (status === "not_found") {
          meta = "not found";
        } else {
          const records = item.record_count || 0;
          meta = `${records} record${records === 1 ? "" : "s"}`;
        }
      } else {
        state = "is-queued";
        meta = "queued";
      }
      if (state !== step.state) {
        step.state = state;
        step.el.className = `scan-step ${state}`;
      }
      if (step.meta.textContent !== meta) step.meta.textContent = meta;
    });

    const total = panel.steps.length;
    const done = panel.steps.filter((step) => step.state.indexOf("is-done") === 0).length;
    const width = total ? Math.round((done / total) * 100) : 0;
    if (width !== panel.lastWidth) {
      panel.lastWidth = width;
      panel.fill.style.width = `${width}%`;
      if (panel.track) panel.track.setAttribute("aria-valuenow", String(width));
    }

    const records = summary.records || 0;
    const count = `${done}/${total} sources · ${records} record${records === 1 ? "" : "s"}`;
    if (panel.count.textContent !== count) panel.count.textContent = count;

    const label = SCAN_STATE_LABELS[payload.status] || "Running";
    if (panel.stateLabel.textContent !== label) panel.stateLabel.textContent = label;
  }

  async function renderTabResults(tab, runId) {
    const host = tabHost(tab);
    if (!host) return;
    const token = ++renderTokens[tab];

    let id = runId || null;
    if (!id) {
      const latest = await apiGet("/runs?limit=50").catch(() => ({ runs: [] }));
      if (token !== renderTokens[tab]) return;
      const match = (latest.runs || []).find((run) => matchesTab(tab, run));
      id = match ? match.id : null;
    }
    if (!id) {
      // Nothing to show yet: keep the tab clean rather than showing a shell.
      host.hidden = true;
      host.innerHTML = "";
      return;
    }

    let payload;
    try {
      payload = await apiGet(`/runs/${id}/results`);
    } catch (error) {
      if (token !== renderTokens[tab]) return;
      host.hidden = false;
      host.innerHTML = `<p class="form-note">Could not load run: ${escapeHtml(error.message)}</p>`;
      return;
    }
    if (token !== renderTokens[tab]) return;
    clearScanPanel(tab);
    lastResults = payload;
    host.hidden = false;
    host.innerHTML = runMarkup(payload);
    // Stagger the cards in, Shodan-style, instead of popping the page.
    host.querySelectorAll(".res-card, .res-sources").forEach((card, index) => {
      card.style.setProperty("--st", String(Math.min(index, 8)));
    });
  }

  async function renderResults() {
    await Promise.all([renderTabResults("website"), renderTabResults("ip")]);
  }

  /* Shodan-style result cards ------------------------------------- */

  function runMarkup(payload) {
    const run = payload.run || {};
    const summary = payload.summary || {};
    const sourceRuns = payload.source_runs || [];
    const observations = payload.observations || [];

    const bySource = {};
    sourceRuns.forEach((item) => {
      bySource[item.source] = item;
    });
    const dataOf = (id) => {
      const data = bySource[id] ? bySource[id].data : null;
      return data && typeof data === "object" ? data : null;
    };
    const perIp = collectPerIp(sourceRuns);

    const head = [
      `<div class="res-head"><div class="res-head-main">`,
      `<h2>${escapeHtml(run.target || "—")}</h2>`,
      `<span class="res-kind">${escapeHtml(kindWord(run.target_kind))}</span>`,
      `</div><div class="res-head-meta">`,
      statusBadge(run.status),
      `<span class="res-count">${summary.complete || 0}/${summary.sources_total || 0} sources · ${summary.records || 0} records</span>`,
      `<button class="btn-ghost" type="button" data-refresh-results>Refresh</button>`,
      `</div></div>`,
    ].join("");

    const cards = [];
    if (run.target_kind === "domain") {
      cards.push(generalDomain(run, dataOf("rdap")));
      cards.push(dnsCard(dataOf("dns")));
      cards.push(
        hostnamesCard(
          [].concat(
            dataOf("subdomains") ? dataOf("subdomains").subdomains || [] : [],
            dataOf("ct") ? dataOf("ct").hostnames || [] : [],
            dataOf("wayback") ? dataOf("wayback").hosts || [] : []
          )
        )
      );
      cards.push(tlsCard(dataOf("tls")));
      cards.push(portsCard(dataOf, perIp));
      cards.push(httpCard(dataOf("http")));
      cards.push(archiveCard(dataOf("wayback"), dataOf("commoncrawl")));
    } else {
      cards.push(generalIp(run, dataOf, perIp));
      if (perIp.size) cards.push(addressesCard(perIp));
      cards.push(hostnamesCard(ipHostnames(perIp, dataOf)));
      cards.push(portsCard(dataOf, perIp));
      cards.push(servicesCard(perIp, dataOf));
    }
    cards.push(vulnsCard(dataOf("nvd")));
    cards.push(findingsCard(observations));
    cards.push(sourcesCard(sourceRuns, summary));

    return head + cards.filter(Boolean).join("");
  }

  function kindWord(kind) {
    const words = {
      domain: "Website",
      ip: "IP address",
      cidr: "CIDR range",
      asn: "ASN",
    };
    return words[kind] || kind || "";
  }

  function txt(value) {
    if (value === null || value === undefined || value === "") return "";
    return escapeHtml(String(value));
  }

  function resCard(strong, rest, body, tone) {
    if (!body) return "";
    return [
      `<section class="res-card${tone ? ` res-card--${tone}` : ""}">`,
      `<h3 class="res-title"><span class="res-mark" aria-hidden="true"></span>`,
      `${escapeHtml(strong)}<span class="res-title-rest">${escapeHtml(rest)}</span></h3>`,
      `<div class="res-body">${body}</div>`,
      `</section>`,
    ].join("");
  }

  function resRows(pairs, options = {}) {
    const rows = (pairs || []).filter(
      (pair) =>
        pair &&
        pair[1] !== "" &&
        pair[1] !== null &&
        pair[1] !== undefined &&
        pair[1] !== false
    );
    if (!rows.length) return "";
    return (
      `<dl class="res-rows${options.mono ? " res-rows--mono" : ""}">` +
      rows
        .map(
          ([label, value]) =>
            `<div class="res-row"><dt>${escapeHtml(label)}</dt><dd>${value}</dd></div>`
        )
        .join("") +
      `</dl>`
    );
  }

  function chips(items, limit = 24) {
    const list = (items || []).filter(
      (item) => item !== null && item !== undefined && item !== ""
    );
    const shown = list.slice(0, limit);
    const extra = list.length - shown.length;
    return (
      shown.map((item) => `<span class="res-chip">${escapeHtml(String(item))}</span>`).join("") +
      (extra > 0 ? `<span class="res-chip res-chip--more">+${extra}</span>` : "")
    );
  }

  function chipBox(items, limit) {
    const html = chips(items, limit);
    return html ? `<div class="res-chips">${html}</div>` : "";
  }

  function fmtDate(value) {
    if (!value) return "";
    const raw = String(value);
    const match = /^(\d{4}-\d{2}-\d{2})(?:T(\d{2}:\d{2}))?/.exec(raw);
    if (!match) return raw;
    return match[2] ? `${match[1]} ${match[2]}` : match[1];
  }

  function uniqueNames(list) {
    const seen = new Set();
    const output = [];
    (list || []).forEach((name) => {
      const value = String(name || "")
        .toLowerCase()
        .replace(/\.$/, "");
      if (!value || seen.has(value)) return;
      seen.add(value);
      output.push(value);
    });
    return output;
  }

  function generalDomain(run, rdap) {
    const events = (rdap && rdap.events) || {};
    const rows = [
      ["Domain", txt((rdap && rdap.name) || run.target)],
      ["Registrar", txt(rdap && rdap.registrar ? rdap.registrar.name : "")],
      ["Registered", txt(fmtDate(events.registered))],
      ["Expires", txt(fmtDate(events.expires))],
      ["Updated", txt(fmtDate(events.updated))],
    ];
    if (rdap && Array.isArray(rdap.status) && rdap.status.length) {
      rows.push(["Status", chipBox(rdap.status, 6)]);
    }
    if (rdap && typeof rdap.dnssec === "boolean") {
      rows.push(["DNSSEC", rdap.dnssec ? "Signed" : "Not signed"]);
    }
    if (rdap && Array.isArray(rdap.nameservers) && rdap.nameservers.length) {
      rows.push(["Nameservers", chipBox(rdap.nameservers, 8)]);
    }
    if (rdap && rdap.abuse_email) rows.push(["Abuse contact", txt(rdap.abuse_email)]);
    return resCard("General", "Information", resRows(rows), "amber");
  }

  function dnsCard(dns) {
    if (!dns || !dns.records) return "";
    const rec = dns.records;
    const rows = [];
    const plain = (label, values) => {
      const list = (values || []).filter(Boolean);
      if (!list.length) return;
      rows.push([
        label,
        list.length > 6
          ? chipBox(list, 6)
          : list.map((value) => txt(value)).join("<br>"),
      ]);
    };
    plain("A", rec.A);
    plain("AAAA", rec.AAAA);
    plain("CNAME", rec.CNAME);
    plain("NS", rec.NS);
    if (Array.isArray(rec.MX) && rec.MX.length) {
      rows.push([
        "MX",
        rec.MX.map((item) => `${escapeHtml(item.priority)} ${escapeHtml(item.host || ".")}`).join("<br>"),
      ]);
    }
    if (Array.isArray(rec.TXT) && rec.TXT.length) {
      const shown = rec.TXT.slice(0, 4).map((value) => txt(value)).join("<br>");
      const more =
        rec.TXT.length > 4
          ? `<br><span class="res-dim">+${rec.TXT.length - 4} more</span>`
          : "";
      rows.push(["TXT", shown + more]);
    }
    if (Array.isArray(rec.CAA) && rec.CAA.length) {
      rows.push([
        "CAA",
        rec.CAA.map((item) => `${escapeHtml(item.tag)} ${escapeHtml(item.value)}`).join("<br>"),
      ]);
    }
    if (Array.isArray(rec.SOA) && rec.SOA.length) {
      const soa = rec.SOA[0];
      rows.push(["SOA", `${txt(soa.mname)}<br><span class="res-dim">serial ${txt(soa.serial)}</span>`]);
    }
    if (dns.spf) rows.push(["SPF", txt(dns.spf)]);
    if (dns.dmarc) rows.push(["DMARC", txt(dns.dmarc)]);
    return resCard("DNS", "Records", resRows(rows), "blue");
  }

  function hostnamesCard(names) {
    const list = uniqueNames(names);
    if (!list.length) return "";
    return resCard(
      "Hostnames",
      `· ${list.length}`,
      `<div class="res-chips">${chips(list, 60)}</div>`,
      "blue"
    );
  }

  function tlsCard(tls) {
    if (!tls) return "";
    const cert = tls.certificate;
    const rows = [];
    if (cert) {
      rows.push(["Subject", txt(cert.subject_cn || tls.host)]);
      rows.push(["Issuer", txt(cert.issuer_cn || cert.issuer)]);
      const expiry = txt(fmtDate(cert.not_after));
      if (expiry && cert.days_until_expiry !== null && cert.days_until_expiry !== undefined) {
        rows.push([
          "Valid until",
          `${expiry} <span class="res-dim">(${cert.days_until_expiry} days)</span>`,
        ]);
      } else if (expiry) {
        rows.push(["Valid until", expiry]);
      }
      rows.push(["Valid from", txt(fmtDate(cert.not_before))]);
      if (Array.isArray(cert.sans) && cert.sans.length) {
        const extra =
          cert.san_count && cert.san_count > cert.sans.length
            ? `<span class="res-chip res-chip--more">+${cert.san_count - cert.sans.length}</span>`
            : "";
        rows.push([
          "Subject alt names",
          `<div class="res-chips">${chips(cert.sans, 8)}${extra}</div>`,
        ]);
      }
      if (typeof cert.matches_host === "boolean") {
        rows.push(["Matches host", cert.matches_host ? "Yes" : "No"]);
      }
    }
    rows.push(["Protocol", txt(tls.protocol)]);
    rows.push(["Cipher", txt(tls.cipher && tls.cipher.name)]);
    rows.push([
      "Validated",
      tls.verified
        ? "Yes"
        : `<span class="res-flag res-flag--bad">No</span>${
            tls.verify_error ? ` <span class="res-dim">${escapeHtml(tls.verify_error)}</span>` : ""
          }`,
    ]);
    return resCard("TLS", "Certificate", resRows(rows), "magenta");
  }

  function portsCard(dataOf, perIp) {
    const nmap = dataOf("nmap");
    const tiles = [];
    const blocks = [];
    const seen = new Set();

    if (nmap && Array.isArray(nmap.open_ports)) {
      nmap.open_ports.forEach((port) => {
        const protocol = (port.protocol || "tcp").toLowerCase();
        const key = `${port.port}/${protocol}`;
        if (seen.has(key)) return;
        seen.add(key);
        tiles.push(`<span class="res-port">${escapeHtml(port.port)}</span>`);
        const detail = [port.product, port.version].filter(Boolean).join(" ");
        blocks.push(
          `<div class="res-port-block">` +
            `<div class="res-port-head"><span class="res-port-name">// ${escapeHtml(port.port)} / ${escapeHtml(
              protocol.toUpperCase()
            )}</span><span class="res-port-meta">${escapeHtml(port.service || "unknown")}</span></div>` +
            (detail ? `<div class="res-port-body">${escapeHtml(detail)}</div>` : "") +
            `</div>`
        );
      });
    }

    // InternetDB confirms ports too; keep them visually distinct from ours.
    const observed = perIp.size
      ? Array.from(perIp.values()).reduce((all, facts) => all.concat(facts.ports || []), [])
      : dataOf("internetdb")
        ? dataOf("internetdb").ports || []
        : [];
    observed.forEach((port) => {
      const key = `${port}/tcp`;
      if (seen.has(key)) return;
      seen.add(key);
      tiles.push(`<span class="res-port res-port--muted">${escapeHtml(port)}</span>`);
    });

    if (!tiles.length) return "";
    const note =
      nmap && nmap.host_up === false
        ? `<p class="form-note">Host reported down — ${nmap.ports_scanned || 0} ports probed.</p>`
        : "";
    const meta =
      nmap && nmap.ports_scanned
        ? `<p class="res-note">${nmap.open_ports.length} open of ${nmap.ports_scanned} probed by nmap</p>`
        : "";
    return resCard(
      "Open",
      "Ports",
      note + meta + `<div class="res-ports">${tiles.join("")}</div>` + blocks.join(""),
      "blue"
    );
  }

  function httpCard(http) {
    if (!http) return "";
    const rows = [
      ["Status", txt(http.status_code)],
      ["Title", txt(http.title)],
      ["Server", txt(http.server)],
      ["Content type", txt(http.content_type)],
      ["Redirect", txt(http.redirect)],
    ];
    if (Array.isArray(http.missing_security_headers) && http.missing_security_headers.length) {
      rows.push(["Missing headers", chipBox(http.missing_security_headers, 8)]);
    }
    return resCard("Web", "Response", resRows(rows), "magenta");
  }

  function archiveCard(wayback, commoncrawl) {
    const waybackCount = wayback ? wayback.url_count || 0 : 0;
    const crawlCount = commoncrawl ? commoncrawl.url_count || 0 : 0;
    if (!waybackCount && !crawlCount) return "";

    const rows = [];
    const samples = [];
    const seenUrls = new Set();
    const addUrl = (url) => {
      if (!url || seenUrls.has(url) || samples.length >= 8) return;
      seenUrls.add(url);
      samples.push(url);
    };
    if (waybackCount) {
      rows.push(["Wayback", txt(`${waybackCount} URL(s) · ${wayback.host_count || 0} host(s)`)]);
      const span = [fmtDate(wayback.first_seen), fmtDate(wayback.last_seen)].filter(Boolean);
      if (span.length) rows.push(["Observed", txt(span.join(" → "))]);
      (wayback.urls || []).forEach((item) => addUrl(item.url));
    }
    if (crawlCount) {
      rows.push([
        "Common Crawl",
        txt(`${crawlCount} URL(s) · ${commoncrawl.host_count || 0} host(s)`),
      ]);
      (commoncrawl.urls || []).forEach((item) => addUrl(item.url));
    }
    const list = samples.length
      ? `<ul class="res-list">${samples.map((url) => `<li>${escapeHtml(url)}</li>`).join("")}</ul>`
      : "";
    return resCard("Archived", "URLs", resRows(rows) + list, "magenta");
  }

  function generalIp(run, dataOf, perIp) {
    const rows = [];
    const seen = new Set();
    const push = (label, value) => {
      if (value === "" || value === null || value === undefined || value === false) return;
      if (seen.has(label)) return;
      seen.add(label);
      rows.push([label, value]);
    };

    if (run.target_kind === "cidr" || run.target_kind === "asn") {
      push("Range", txt(run.target));
      push("Addresses sampled", txt(String(perIp.size || 0)));
    } else {
      push("Address", txt(run.target));
    }

    const rdap = dataOf("rdap");
    const asn = dataOf("asn");
    const ptr = dataOf("ptr");
    const db = dataOf("internetdb");
    const tor = dataOf("tor");
    const drop = dataOf("spamhaus");
    const blocklist = dataOf("blocklists");
    const noise = dataOf("greynoise");
    const shodan = dataOf("shodan");

    if (ptr && Array.isArray(ptr.ptr) && ptr.ptr.length) {
      push("Reverse DNS", chipBox(ptr.ptr, 6));
    }
    if (asn) {
      push("ASN", asn.asn ? txt(`AS${asn.asn}`) : "");
      push("AS name", txt(asn.as_name));
      push("Announced prefix", txt(asn.prefix));
      push("Registry", txt(asn.registry));
      push("Country", txt(asn.country));
    }
    if (rdap) {
      // RDAP returns the organization as {name, ...}; older paths return a
      // plain string. Render the name, never "[object Object]".
      const org = rdap.organization;
      push("Organization", txt(org && typeof org === "object" ? org.name : org));
      push("Country", txt(rdap.country));
      if (Array.isArray(rdap.cidrs) && rdap.cidrs.length) {
        push("Netblock", chipBox(rdap.cidrs, 4));
      }
      push("Abuse contact", txt(rdap.abuse_email));
    }
    if (shodan) {
      push("ISP", txt(shodan.isp));
      push("City", txt(shodan.city));
      push("Last seen", txt(fmtDate(shodan.last_update)));
    }
    if (db && Array.isArray(db.hostnames) && db.hostnames.length) {
      push("Hostnames", chipBox(db.hostnames, 8));
    }
    if (tor || perIp.size) {
      const listed = perIp.size
        ? Array.from(perIp.values()).some((facts) => facts.tor_exit)
        : Boolean(tor && tor.is_tor_exit);
      push("Tor exit", listed ? `<span class="res-flag res-flag--bad">Yes</span>` : "No");
    }
    if (drop || perIp.size) {
      const listed = perIp.size
        ? Array.from(perIp.values()).some((facts) => facts.drop)
        : Boolean(drop && drop.listed);
      push(
        "Spamhaus DROP",
        listed
          ? `<span class="res-flag res-flag--bad">Listed</span>${
              perIp.size
                ? ""
                : chipBox((drop.matches || []).map((item) => item.cidr), 4)
            }`
          : "Not listed"
      );
    }
    if (blocklist || perIp.size) {
      const listed = perIp.size
        ? Array.from(perIp.values()).some((facts) => facts.blocklisted)
        : Boolean(blocklist && blocklist.listed);
      push(
        "Attack blocklist",
        listed
          ? `<span class="res-flag res-flag--bad">Listed</span>${
              perIp.size
                ? ""
                : chipBox(
                    (blocklist.matches || []).map((item) => `${item.cidr} (${item.feed})`),
                    4
                  )
            }`
          : "Not listed"
      );
    }
    if (noise) {
      const classification = String(noise.classification || "unknown");
      const label =
        classification === "malicious" || classification === "benign"
          ? `<span class="res-flag${classification === "malicious" ? " res-flag--bad" : ""}">${escapeHtml(
              classification
            )}</span>`
          : escapeHtml(classification);
      push(
        "GreyNoise",
        noise.seen
          ? `${label}${
              noise.last_seen
                ? ` <span class="res-dim">· last seen ${escapeHtml(fmtDate(noise.last_seen))}</span>`
                : ""
            }`
          : "Not seen"
      );
    }

    return resCard("General", "Information", resRows(rows), "amber");
  }

  function addressesCard(perIp) {
    const rows = [];
    perIp.forEach((facts, ip) => {
      const bits = [];
      if (Array.isArray(facts.ptr) && facts.ptr.length) bits.push(escapeHtml(facts.ptr[0]));
      if (facts.asn) bits.push(`AS${escapeHtml(facts.asn)}`);
      if (facts.as_name) bits.push(escapeHtml(facts.as_name));
      if (Array.isArray(facts.ports) && facts.ports.length) {
        bits.push(`${facts.ports.length} port${facts.ports.length === 1 ? "" : "s"}`);
      }
      if (facts.tor_exit) bits.push("Tor exit");
      if (facts.drop) bits.push("DROP-listed");
      if (facts.blocklisted) bits.push("blocklisted");
      if (facts.classification && facts.classification !== "unknown") {
        bits.push(escapeHtml(facts.classification));
      }
      if (Array.isArray(facts.vulns) && facts.vulns.length) {
        bits.push(`${facts.vulns.length} CVE(s)`);
      }
      rows.push([
        ip,
        bits.length ? bits.join(" · ") : `<span class="res-dim">no findings</span>`,
      ]);
    });
    if (!rows.length) return "";
    return resCard(
      "Sampled",
      `· ${rows.length} addresses`,
      resRows(rows, { mono: true }),
      "amber"
    );
  }

  function ipHostnames(perIp, dataOf) {
    const names = [];
    if (perIp.size) {
      perIp.forEach((facts) => {
        names.push(...(facts.hostnames || []), ...(facts.ptr || []));
      });
      return names;
    }
    const db = dataOf("internetdb");
    const ptr = dataOf("ptr");
    const shodan = dataOf("shodan");
    if (db) names.push(...(db.hostnames || []));
    if (ptr) names.push(...(ptr.ptr || []));
    if (shodan) names.push(...(shodan.hostnames || []));
    return names;
  }

  function vulnsCard(nvd) {
    if (!nvd || !Array.isArray(nvd.matches) || !nvd.matches.length) return "";
    const rows = nvd.matches
      .slice(0, 20)
      .map((match) => {
        const severity = String(match.severity || "info");
        const score = match.score == null ? "—" : Number(match.score).toFixed(1);
        const products = (match.products || []).join(", ");
        const ports = Array.isArray(match.ports) && match.ports.length
          ? ` · port ${match.ports.join(", ")}`
          : "";
        return (
          `<a class="res-cve res-cve--${escapeHtml(severity)}" ` +
          `href="${escapeHtml(match.url || "https://nvd.nist.gov")}" ` +
          `target="_blank" rel="noopener noreferrer">` +
          `<span class="res-cve-id">${escapeHtml(match.cve)}</span>` +
          `<span class="res-sev res-sev--${escapeHtml(severity)}">${score}</span>` +
          `<span class="res-cve-products">${escapeHtml(products + ports)}</span>` +
          `</a>`
        );
      })
      .join("");
    const note =
      `<p class="res-note">Matched by service version — potential, not verified. ` +
      `Template checks verify.</p>`;
    const more =
      nvd.matches.length > 20 || nvd.truncated
        ? `<p class="res-note">Showing ${Math.min(20, nvd.matches.length)} of ` +
          `${nvd.matches.length} matches${nvd.truncated ? " · list truncated" : ""}.</p>`
        : "";
    return resCard("Vulnerabilities", `· ${nvd.matches.length}`, note + rows + more, "red");
  }

  function servicesCard(perIp, dataOf) {
    const vulns = [];
    const tags = [];
    const cpes = [];
    if (perIp.size) {
      perIp.forEach((facts) => {
        vulns.push(...(facts.vulns || []));
        tags.push(...(facts.tags || []));
      });
    } else {
      const db = dataOf("internetdb");
      if (db) {
        vulns.push(...(db.vulns || []));
        tags.push(...(db.tags || []));
        cpes.push(...(db.cpes || []));
      }
    }
    const uniq = (list) => Array.from(new Set(list.filter(Boolean)));
    const cve = uniq(vulns);
    const tagList = uniq(tags);
    const productList = uniq(cpes);
    if (!cve.length && !tagList.length && !productList.length) return "";

    const rows = [];
    if (cve.length) rows.push(["CVEs", chipBox(cve, 20)]);
    if (tagList.length) rows.push(["Tags", chipBox(tagList, 12)]);
    if (productList.length) rows.push(["Products", chipBox(productList, 12)]);
    return resCard("Exposed", "Services", resRows(rows), "magenta");
  }

  function findingsCard(observations) {
    if (!observations.length) return "";
    const body = observations
      .map((item) => {
        const severity = String(item.severity || "info");
        return (
          `<div class="res-finding res-finding--${escapeHtml(severity)}">` +
          `<div class="res-finding-head"><span class="res-sev">${escapeHtml(severity)}</span>` +
          `<span class="res-finding-title">${escapeHtml(item.title)}</span></div>` +
          (item.detail
            ? `<p class="res-finding-detail">${escapeHtml(item.detail)}</p>`
            : "") +
          `</div>`
        );
      })
      .join("");
    return resCard("Findings", `· ${observations.length}`, body, "red");
  }

  function sourcesCard(sourceRuns, summary) {
    if (!sourceRuns.length) return "";
    const rows = sourceRuns
      .map((item) => {
        const meta = sourceById(item.source);
        const label = meta && meta.label ? meta.label : item.source;
        const detail = item.error
          ? escapeHtml(item.error)
          : `${item.record_count || 0} record${(item.record_count || 0) === 1 ? "" : "s"}`;
        const data =
          item.data && typeof item.data === "object"
            ? `<details class="source-data"><summary>View data</summary><pre>${escapeHtml(
                trimJson(item.data)
              )}</pre></details>`
            : "";
        return (
          `<div class="source-row">` +
          `<div class="source-main"><span class="source-name">${escapeHtml(label)}</span>` +
          `<span class="source-detail">${detail}</span>${data}</div>` +
          `<span class="source-state">${statusBadge(item.status)}</span>` +
          `</div>`
        );
      })
      .join("");
    const counts = `${summary.complete || 0} complete · ${summary.skipped || 0} skipped · ${
      summary.failed || 0
    } failed · ${summary.records || 0} records`;
    return (
      `<details class="res-sources"><summary>Sources &amp; status</summary>` +
      `<div class="res-body"><p class="form-note">${counts}</p>` +
      `<div class="source-list">${rows}</div></div></details>`
    );
  }

  // Per-address facts for range targets: each per-IP source stores one payload
  // per sampled address under `results`, so merge them by address here.
  function collectPerIp(sourceRuns) {
    const map = new Map();
    sourceRuns.forEach((item) => {
      const data = item.data;
      if (!data || typeof data !== "object" || !Array.isArray(data.results)) return;
      data.results.forEach((entry) => {
        if (!entry || typeof entry !== "object" || !entry.ip) return;
        const key = String(entry.ip);
        if (!map.has(key)) {
          map.set(key, { ports: [], hostnames: [], ptr: [], vulns: [], tags: [] });
        }
        const facts = map.get(key);
        const addAll = (target, values) => {
          (values || []).forEach((value) => {
            if (value && facts[target].indexOf(value) === -1) facts[target].push(value);
          });
        };
        addAll("ports", entry.ports);
        addAll("hostnames", entry.hostnames);
        addAll("ptr", entry.ptr);
        addAll("vulns", entry.vulns);
        addAll("tags", entry.tags);
        if (entry.asn) facts.asn = entry.asn;
        if (entry.as_name) facts.as_name = entry.as_name;
        if (entry.is_tor_exit) facts.tor_exit = true;
        if (entry.classification && entry.classification !== "unknown") {
          facts.classification = entry.classification;
        }
        if (entry.listed && Array.isArray(entry.matches) && entry.matches.length) {
          if (item.source === "spamhaus") facts.drop = true;
          if (item.source === "blocklists") facts.blocklisted = true;
        }
      });
    });
    return map;
  }

  function trimJson(value) {
    const text = JSON.stringify(value, null, 2);
    if (text.length <= 6000) return text;
    return `${text.slice(0, 6000)}\n… truncated`;
  }

  const STATUS_LABELS = {
    ok: ["Active", "status--active"],
    complete: ["Complete", "status--active"],
    running: ["Running", "status--warn"],
    queued: ["Queued", "status--idle"],
    partial: ["Partial", "status--warn"],
    empty: ["Empty", "status--warn"],
    not_found: ["Not found", "status--idle"],
    skipped: ["Skipped", "status--idle"],
    error: ["Error", "status--error"],
  };

  function statusBadge(status) {
    const [label, className] = STATUS_LABELS[status] || [
      status || "—",
      "status--missing",
    ];
    return `<span class="status ${className}"><span class="status-dot"></span>${escapeHtml(label)}</span>`;
  }

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  /* Scan forms ------------------------------------------------------ */

  const formRefreshers = [];

  function setupScan(form) {
    const modeButtons = Array.from(form.querySelectorAll("[data-mode]"));
    const modeNote = form.querySelector("[data-mode-note]");
    const authStrip = form.querySelector("[data-auth-strip]");
    const authCheck = form.querySelector("[data-auth-check]");
    const runButton = form.querySelector("[data-run]");
    const summary = form.querySelector("[data-scan-summary]");
    const note = form.querySelector("[data-form-note]");
    const target = form.querySelector(".target-input");
    const toolInputs = Array.from(form.querySelectorAll('input[name$="-tool"]'));
    const aggressiveRows = Array.from(form.querySelectorAll("[data-aggressive]"));
    const versionOption = form.querySelector("[data-tool-opt]");
    const versionInput = versionOption
      ? versionOption.querySelector("[data-version-detect]")
      : null;
    const nmapRow = form.querySelector('[data-active-source="nmap"]');
    const kind = form.dataset.scan;

    let mode = "passive";
    let authorized = false;

    function aggressiveSelected() {
      return aggressiveRows.some((row) => row.querySelector("input").checked);
    }

    function selectedTools() {
      return toolInputs.filter((input) => input.checked);
    }

    function updateSummary() {
      const count = selectedTools().length;
      summary.textContent = `${count} tool${count === 1 ? "" : "s"} selected`;
    }

    function showNote(message, isError = false) {
      note.textContent = message;
      note.classList.toggle("is-error", isError);
      note.hidden = false;
    }

    function refresh() {
      modeButtons.forEach((button) => {
        const active = button.dataset.mode === mode;
        button.classList.toggle("is-selected", active);
        button.setAttribute("aria-pressed", String(active));
      });

      const aggressive = mode === "aggressive";
      mirrorNote(aggressive);

      if (!aggressive) {
        authorized = false;
        authCheck.checked = false;
      }

      authStrip.hidden = !aggressive;

      aggressiveRows.forEach((row) => {
        const input = row.querySelector("input");
        const available = input.dataset.available !== "0";
        const unlocked = aggressive && authorized && available;
        input.disabled = !unlocked;
        row.classList.toggle("is-locked", !unlocked);
        if (unlocked) {
          input.checked = true;
        } else {
          input.checked = false;
        }
      });

      // Version detection is an opt-in on the Port scan: it only arms when
      // the scan itself is armed, and drops back to off otherwise.
      if (versionOption && versionInput) {
        const nmapInput = nmapRow ? nmapRow.querySelector("input") : null;
        const armed = Boolean(nmapInput && nmapInput.checked && !nmapInput.disabled);
        versionOption.classList.toggle("is-off", !armed);
        versionInput.disabled = !armed;
        if (!armed) versionInput.checked = false;
      }

      // While a run is in flight the button shows the spinner; a background
      // refresh (sources/keys reloading) must not steal it back.
      if (!runButton.classList.contains("is-busy")) {
        if (aggressive && !authorized) {
          runButton.disabled = true;
          runButton.textContent = "Confirm authorization";
        } else {
          runButton.disabled = false;
          runButton.textContent = aggressive ? "Run aggressive recon" : "Run passive recon";
        }
      }

      updateSummary();
      note.hidden = true;
    }

    function mirrorNote(aggressive) {
      modeNote.textContent = aggressive
        ? "Active modules send traffic from this machine: HTTPS probe, top-100 TCP port scan, and rate-limited templates. Authorization is required."
        : "Public records only. No packets are sent to the target.";
    }

    modeButtons.forEach((button) => {
      button.addEventListener("click", () => {
        mode = button.dataset.mode;
        refresh();
      });
    });

    authCheck.addEventListener("change", () => {
      authorized = authCheck.checked;
      refresh();
    });

    toolInputs.forEach((input) => {
      input.addEventListener("change", () => {
        updateSummary();
        note.hidden = true;
      });
    });

    target.addEventListener("input", () => {
      note.hidden = true;
    });

    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      const value = target.value.trim();
      const valid = kind === "website" ? isValidWebsite(value) : isValidIpTarget(value);

      if (!valid) {
        showNote(
          kind === "website"
            ? "Enter a domain or public URL, such as example.com."
            : "Enter an IP, CIDR, or ASN, such as 8.8.8.8 or AS15169.",
          true
        );
        target.focus();
        return;
      }

      if (mode === "aggressive" && !authorized) {
        showNote("Confirm authorization before running aggressive checks.", true);
        authCheck.focus();
        return;
      }

      const selected = selectedTools();
      if (!selected.length) {
        showNote("Select at least one tool to run.", true);
        return;
      }

      if (mode === "aggressive" && !selected.some((input) => aggressiveIds().has(input.value))) {
        showNote(
          "Select at least one active module, or switch to passive mode.",
          true
        );
        return;
      }

      if (mode === "aggressive") {
        // The gate is server-side: record the authorization before asking for
        // an active run, otherwise the API answers 403.
        try {
          await apiSend("/authorizations", "POST", {
            target: value,
            note: "confirmed in dashboard",
          });
        } catch (error) {
          showNote(error.message, true);
          return;
        }
      }

      // Aggressive ids never travel in `sources`; the `aggressive` flag adds the
      // module after the server checks the gate.
      const activeIds = aggressiveIds();
      const selectedActive = selected
        .map((input) => input.value)
        .filter((source) => activeIds.has(source));
      const passiveSources = selected
        .map((input) => input.value)
        .filter((source) => !activeIds.has(source));

      await runAndFollow(form, {
        target: value,
        mode: kind === "website" ? "website" : "passive",
        layer: null,
        sources: passiveSources.length ? passiveSources : null,
        aggressive: mode === "aggressive",
        activeSources: selectedActive,
        options: {
          version_detect: Boolean(versionInput && versionInput.checked),
        },
      });
    });

    refresh();
    formRefreshers.push(refresh);
  }

  function isValidWebsite(value) {
    // Mirror the server: strip scheme, path, query and fragment, then accept
    // any host with a public suffix — including punycode TLDs (xn--…) and a
    // port, which the API also accepts. Credentials and single labels do not
    // match, so the API stays the authority on the final answer.
    const candidate = value
      .replace(/^https?:\/\//i, "")
      .split("/")[0]
      .split("?")[0]
      .split("#")[0]
      .replace(/:\d{1,5}$/, "")
      .trim()
      .toLowerCase();
    return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(
      candidate
    );
  }

  function isValidIpTarget(value) {
    const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/;
    const asn = /^as\d+$/i;
    const ipv6 = /^[0-9a-f:]+(?:\/\d{1,3})?$/i;
    return ipv4.test(value) || asn.test(value) || (value.includes(":") && ipv6.test(value));
  }

  document.querySelectorAll("[data-scan]").forEach(setupScan);

  document.addEventListener("click", (event) => {
    const trigger = event.target.closest("[data-refresh-results]");
    if (!trigger) return;
    const host = trigger.closest("[data-results-host]");
    if (host) renderTabResults(host.dataset.resultsHost);
  });

  loadSources();
  loadCredentials();
  loadEgress();
  renderResults();
})();
