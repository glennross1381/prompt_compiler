(() => {
  const tokenMeta = document.querySelector('meta[name="pc-token"]');
  const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  if (window.location.search && window.location.search.includes("token=")) {
    try {
      window.history.replaceState(null, "", "/");
    } catch (_) {
      // Ignore history errors in restricted browser contexts.
    }
  }

  const VIEW_ORDER = ["pretty", "xml", "verify"];
  const MAX_PASTED_HTML_CHARS = 450000;

  const state = {
    mode: "antigravity",
    modes: [],
    lastXml: "",
    lastVerifyReport: null,
    pastedHtml: "",
    lastCompileSeq: 0,
    lastVerifySeq: 0,
    lastModeSeq: 0,
    lastAlertSeq: 0,
    activeView: "pretty",
    busy: false,
    pollFailures: 0,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(message, tone = "info") {
    const toast = $("toast");
    toast.textContent = message;
    toast.className = `toast toast-${tone}`;
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => toast.classList.add("hidden"), 2800);
  }

  function showSecurityBanner(message, tone = "warn") {
    const banner = $("security-banner");
    const textEl = $("security-banner-text");
    textEl.textContent = message;
    banner.className = `security-banner ${tone}`;
    banner.classList.remove("hidden");
  }

  function hideSecurityBanner() {
    $("security-banner").classList.add("hidden");
  }

  async function api(path, options = {}) {
    const headers = Object.assign(
      { "X-PC-Token": SESSION_TOKEN },
      options.body ? { "Content-Type": "application/json" } : {},
      options.headers || {}
    );
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function formatHotkeyLabel(combo) {
    return String(combo || "")
      .replaceAll("<", "")
      .replaceAll(">", "")
      .replaceAll("+", " + ")
      .toUpperCase();
  }

  function updateEditorMeta() {
    const val = $("input-text").value || "";
    const trimmed = val.trim();
    if (!trimmed) {
      state.pastedHtml = "";
    }
    const words = trimmed ? trimmed.split(/\s+/).length : 0;
    const htmlNote = state.pastedHtml ? " | HTML scan active" : "";
    $("editor-meta").textContent = `${val.length} chars | ${words} word${words === 1 ? "" : "s"}${htmlNote}`;
  }

  function setBusy(activeAction) {
    state.busy = Boolean(activeAction);
    const compileBtn = $("btn-compile");
    const verifyBtn = $("btn-verify");
    const panelOut = $("panel-output");

    compileBtn.disabled = state.busy;
    verifyBtn.disabled = state.busy;
    compileBtn.setAttribute("aria-busy", activeAction === "compile" ? "true" : "false");
    verifyBtn.setAttribute("aria-busy", activeAction === "verify" ? "true" : "false");
    panelOut.setAttribute("aria-busy", state.busy ? "true" : "false");

    compileBtn.classList.toggle("is-loading", activeAction === "compile");
    verifyBtn.classList.toggle("is-loading", activeAction === "verify");

    $("btn-compile-label").textContent =
      activeAction === "compile" ? "Compiling..." : "Compile & Copy Prompt";
    $("btn-verify-label").textContent =
      activeAction === "verify" ? "Verifying..." : "Verify AI Output (Tier 3)";
  }

  function getModeLabel(modeId) {
    const found = state.modes.find((m) => m.id === modeId);
    return found ? found.label : modeId;
  }

  function applySelectedModeUI(modeId) {
    state.mode = modeId;
    document.querySelectorAll(".mode-card").forEach((el) => {
      const isSelected = el.dataset.mode === modeId;
      el.classList.toggle("active", isSelected);
      el.setAttribute("aria-checked", isSelected ? "true" : "false");
    });
  }

  async function selectMode(modeId, { syncServer = true } = {}) {
    if (!state.modes.some((m) => m.id === modeId)) return;
    applySelectedModeUI(modeId);
    if (!syncServer) return;
    try {
      const resp = await api("/api/mode", {
        method: "POST",
        body: JSON.stringify({ mode: modeId }),
      });
      if (resp.active_mode) {
        applySelectedModeUI(resp.active_mode);
      }
    } catch (_) {
      // Local selection still applies to the next compile request.
    }
  }

  function renderModes(modes, hotkeys) {
    const container = $("mode-cards");
    container.replaceChildren();
    state.modes = modes;

    modes.forEach((m) => {
      const isSelected = m.id === state.mode;
      const card = makeEl("button", `mode-card${isSelected ? " active" : ""}`);
      card.type = "button";
      card.dataset.mode = m.id;
      card.setAttribute("role", "radio");
      card.setAttribute("aria-checked", isSelected ? "true" : "false");

      const top = makeEl("div", "mode-card-top");
      top.appendChild(makeEl("span", "mode-title", m.label));
      if (hotkeys[m.id]) {
        const shortKey = formatHotkeyLabel(hotkeys[m.id]).replace("CTRL + ALT + SHIFT + ", "C+A+S+");
        top.appendChild(makeEl("span", "mode-key", shortKey));
      }
      card.appendChild(top);
      card.appendChild(makeEl("div", "mode-desc", m.objective));

      card.addEventListener("click", () => {
        selectMode(m.id, { syncServer: true });
      });
      container.appendChild(card);
    });
  }

  function renderHotkeys(hotkeys) {
    const list = $("hotkey-list");
    list.replaceChildren();
    const labels = {
      antigravity: "Coding",
      snhu: "SNHU",
      field: "Field",
      compile_default: "Default",
      cycle_mode: "Cycle Mode",
      verify_clipboard: "Verify",
    };
    Object.entries(hotkeys || {}).forEach(([action, combo]) => {
      const chip = makeEl("span", "hotkey-chip");
      chip.appendChild(makeEl("code", "", formatHotkeyLabel(combo)));
      chip.appendChild(document.createTextNode(labels[action] || action));
      list.appendChild(chip);
    });
  }

  function updateStatusBar(data) {
    if (data.machine) {
      $("status-rig-text").textContent = `${data.machine.rig} (${data.machine.ram})`;
    }

    const dotEngine = $("dot-engine");
    const engineText = $("status-engine-text");
    if (data.llm) {
      if (data.llm.lmstudio_model) {
        dotEngine.className = "dot dot-ok";
        engineText.textContent = `LM Studio: ${data.llm.lmstudio_model}`;
      } else if (data.llm.ollama_model) {
        dotEngine.className = "dot dot-ok";
        engineText.textContent = `Ollama: ${data.llm.ollama_model}`;
      } else if (data.llm.lan_model) {
        dotEngine.className = "dot dot-ok";
        engineText.textContent = `LAN LLM: ${data.llm.lan_model}`;
      } else {
        dotEngine.className = "dot dot-warn";
        engineText.textContent = "Offline Rule Engine (Click to Re-check)";
      }
    }

    if (data.hotkeys_status) {
      const dotHk = $("dot-hotkeys");
      const hkText = $("status-hotkeys-text");
      if (data.hotkeys_status.active) {
        dotHk.className = "dot dot-ok";
        hkText.textContent = `Hotkeys: ${data.hotkeys_status.engine}`;
        $("pill-hotkeys").title = "Global clipboard hotkeys active";
      } else {
        dotHk.className = "dot dot-bad";
        hkText.textContent = "Hotkeys: Unavailable";
        $("pill-hotkeys").title = data.hotkeys_status.error || "Global hotkeys disabled";
      }
    }

    if (typeof data.keep_alive === "boolean") {
      $("chk-keep-alive").checked = data.keep_alive;
    }
  }

  function updateCopyButtonLabel() {
    const btn = $("btn-copy-out");
    if (state.activeView === "verify" && state.lastVerifyReport) {
      btn.textContent = "Copy Report";
    } else {
      btn.textContent = "Copy Output";
    }
  }

  function switchView(viewName, { focusTab = false } = {}) {
    state.activeView = viewName;
    VIEW_ORDER.forEach((name) => {
      const isSelected = name === viewName;
      $(`view-${name}`).classList.toggle("hidden", !isSelected);
      const tab = $(`tab-${name}`);
      tab.classList.toggle("active", isSelected);
      tab.setAttribute("aria-selected", isSelected ? "true" : "false");
      tab.setAttribute("tabindex", isSelected ? "0" : "-1");
      if (isSelected && focusTab) {
        tab.focus();
      }
    });
    updateCopyButtonLabel();
  }

  function extractTag(xml, tag) {
    const re = new RegExp(`<${tag}>\\s*([\\s\\S]*?)\\s*</${tag}>`, "i");
    const m = xml.match(re);
    return m ? m[1].trim() : "";
  }

  function renderTelemetry(badges) {
    const row = $("telemetry-row");
    row.replaceChildren();
    badges.forEach(({ text, tone }) => {
      row.appendChild(makeEl("span", `badge badge-${tone || "neutral"}`, text));
    });
  }

  async function copyTextToClipboard(text, successMsg, triggerBtn = null) {
    try {
      await api("/api/clipboard", {
        method: "POST",
        body: JSON.stringify({ text }),
      });
      if (triggerBtn) {
        const prev = triggerBtn.textContent;
        triggerBtn.textContent = "Copied";
        setTimeout(() => {
          triggerBtn.textContent = prev;
        }, 1200);
      }
      showToast(successMsg, "ok");
    } catch (err) {
      showToast(err.message || "Failed to copy to clipboard.", "risk");
    }
  }

  function renderPrettySections(data) {
    const cards = $("pretty-cards");
    cards.replaceChildren();
    $("empty-pretty").classList.add("hidden");
    cards.classList.remove("hidden");

    const xml = data.xml || "";
    const sections = data.sections || {
      role: extractTag(xml, "role"),
      context: extractTag(xml, "context"),
      constraints: extractTag(xml, "constraints"),
      task: extractTag(xml, "task"),
      output_format: extractTag(xml, "output_format"),
    };

    const addCard = (title, body, opts = {}) => {
      if (!body) return;
      const card = makeEl("article", `spec-card${opts.primary ? " spec-card-primary" : ""}`);
      const head = makeEl("div", "spec-card-header");
      head.appendChild(makeEl("span", "spec-card-title", title));

      const right = makeEl("div", "spec-card-actions");
      if (opts.badge) {
        right.appendChild(makeEl("span", `badge badge-${opts.badgeTone || "info"}`, opts.badge));
      }
      const copyBtn = makeEl("button", "card-copy-btn", "Copy");
      copyBtn.type = "button";
      copyBtn.setAttribute("aria-label", `Copy ${title} section`);
      copyBtn.addEventListener("click", () => {
        copyTextToClipboard(body, `Copied ${title} section.`, copyBtn);
      });
      right.appendChild(copyBtn);
      head.appendChild(right);
      card.appendChild(head);

      if (opts.collapsible) {
        const details = makeEl("details", "spec-details");
        if (opts.open) details.open = true;
        details.appendChild(makeEl("summary", "", opts.summary || "Show details"));
        details.appendChild(makeEl("pre", `spec-card-body${opts.mono ? " spec-card-mono" : ""}`, body));
        card.appendChild(details);
      } else {
        card.appendChild(makeEl("pre", `spec-card-body${opts.mono ? " spec-card-mono" : ""}`, body));
      }
      cards.appendChild(card);
    };

    addCard("Task (Cleaned Intent)", sections.task, {
      primary: true,
      badge: data.mode ? data.mode.toUpperCase() : "READY",
      badgeTone: "info",
    });
    addCard("Role", sections.role);
    addCard("Output Format", sections.output_format);
    addCard("Built-in Constraints", sections.constraints, {
      collapsible: true,
      summary: "View active rules and negative constraints",
    });
    addCard("Injected Environment & Context", sections.context, {
      mono: true,
      collapsible: true,
      open: Boolean(data.had_error_log),
      summary: data.had_error_log
        ? "Show machine specs, directory tree & isolated <untrusted_data>"
        : "Show machine specs, tools & directory tree",
    });
  }

  function renderCompileResult(data) {
    state.lastXml = data.xml || "";
    $("raw-xml-output").textContent = state.lastXml;
    renderPrettySections(data);

    const redactions = data.redaction_counts || {};
    const totalRedacted = Object.values(redactions).reduce((a, b) => a + Number(b || 0), 0);
    const warnings = data.security_warnings || [];

    const badges = [
      { text: `Mode: ${data.mode}`, tone: "info" },
      { text: `${data.backend}:${data.model}`, tone: data.backend === "deterministic" ? "warn" : "ok" },
      { text: `${data.elapsed_ms} ms`, tone: "neutral" },
    ];
    if (data.copied) badges.push({ text: "Copied to Clipboard", tone: "ok" });
    if (totalRedacted > 0) badges.push({ text: `Tier 1 Scrubbed: ${totalRedacted}`, tone: "warn" });
    if (warnings.length > 0) {
      badges.push({ text: `Warnings: ${warnings.length}`, tone: "risk" });
    } else if (data.triage_risk && data.triage_risk !== "none") {
      badges.push({
        text: `Triage: ${String(data.triage_risk).toUpperCase()}`,
        tone: data.triage_risk === "high" ? "risk" : "ok",
      });
    }
    renderTelemetry(badges);

    if (warnings.length > 0 || totalRedacted > 0) {
      const parts = [];
      if (totalRedacted > 0) {
        const detail = Object.entries(redactions).map(([k, v]) => `${k}=${v}`).join(", ");
        parts.push(`Tier 1 redacted sensitive items (${detail})`);
      }
      if (warnings.length > 0) {
        parts.push(`Security warnings flagged: ${warnings.join(", ")}`);
      }
      showSecurityBanner(parts.join(" | "), warnings.length > 0 ? "risk" : "warn");
    } else {
      hideSecurityBanner();
    }

    switchView("pretty");
  }

  function formatVerifyReportText(res) {
    if (!res) return "";
    if (res.safe) {
      return `Tier 3 Verify: SAFE (0 findings | ${res.elapsed_ms} ms)`;
    }
    const header = `Tier 3 Verify: RISK [${String(res.risk_level || "high").toUpperCase()}] (${(res.findings || []).length} finding(s) | ${res.elapsed_ms} ms)`;
    const lines = (res.findings || []).map((f) => {
      const sev = String(f.severity || "high").toUpperCase();
      const excerpt = f.excerpt ? ` | match: ${f.excerpt}` : "";
      return `- [${sev}] ${f.rule_id}: ${f.description}${excerpt}`;
    });
    return [header, ...lines].join("\n");
  }

  function renderVerifyResult(res) {
    state.lastVerifyReport = res;
    const report = $("verify-report");
    report.replaceChildren();

    const summary = makeEl("div", `verify-summary ${res.safe ? "safe" : "risk"}`);
    const findings = Array.isArray(res.findings) ? res.findings : [];
    const title = res.safe
      ? `SAFE: No destructive commands or credential leaks found (${res.elapsed_ms} ms)`
      : `RISK [${String(res.risk_level || "high").toUpperCase()}]: ${findings.length} finding(s) detected (${res.elapsed_ms} ms)`;
    summary.appendChild(makeEl("strong", "", title));
    report.appendChild(summary);

    findings.forEach((item) => {
      const card = makeEl("div", "finding-card");
      const head = makeEl("div", "finding-head");
      head.appendChild(makeEl("strong", "", item.rule_id));
      head.appendChild(makeEl("span", "badge badge-risk", String(item.severity || "high").toUpperCase()));
      card.appendChild(head);
      card.appendChild(makeEl("div", "", item.description));
      if (item.excerpt) {
        card.appendChild(makeEl("div", "finding-excerpt", item.excerpt));
      }
      report.appendChild(card);
    });

    renderTelemetry([
      { text: "Tier 3 Verify", tone: "info" },
      { text: res.safe ? "SAFE" : `RISK: ${String(res.risk_level || "high").toUpperCase()}`, tone: res.safe ? "ok" : "risk" },
      { text: `${res.elapsed_ms} ms`, tone: "neutral" },
    ]);
    hideSecurityBanner();
    switchView("verify");
  }

  function renderActivity(events) {
    const feed = $("activity-feed");
    feed.replaceChildren();
    if (!events || events.length === 0) {
      feed.appendChild(makeEl("div", "activity-empty", "No events yet in this session."));
      return;
    }
    events.slice(0, 10).forEach((ev) => {
      const row = makeEl("div", "activity-item");
      const msg = makeEl("span", "activity-msg", `${ev.time || ""}  ${ev.message || ev.kind}`);
      const badgeTone =
        ev.status === "ok" ? "ok" : ev.status === "blocked" || ev.status === "risk" || ev.status === "error" ? "risk" : "neutral";
      row.appendChild(msg);
      row.appendChild(makeEl("span", `badge badge-${badgeTone}`, ev.source || ev.kind || "event"));
      feed.appendChild(row);
    });
  }

  async function runCompile() {
    if (state.busy) return;
    const text = $("input-text").value.trim();
    if (!text) {
      showToast("Enter or paste a rough prompt first.", "warn");
      $("input-text").focus();
      return;
    }

    setBusy("compile");
    renderTelemetry([{ text: "Compiling...", tone: "info" }]);
    try {
      const payload = {
        text,
        mode: state.mode,
        cwd: $("input-cwd").value.trim() || null,
        backend: $("select-backend").value,
        include_tree: $("chk-tree").checked,
        redact_paths: $("chk-redact-paths").checked,
        strict: $("chk-strict").checked,
        copy_to_clipboard: true,
      };
      if (state.pastedHtml) {
        payload.clipboard_html = state.pastedHtml;
      }
      const data = await api("/api/compile", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      renderCompileResult(data);
      showToast(
        data.copied
          ? `Compiled (${data.mode}) & copied to clipboard.`
          : `Compiled (${data.mode}).`,
        "ok"
      );
      refreshEvents();
    } catch (err) {
      renderTelemetry([{ text: "Compile Failed", tone: "risk" }]);
      showSecurityBanner(err.message || "Compilation failed.", "risk");
      showToast(err.message || "Compilation failed.", "risk");
    } finally {
      setBusy(null);
    }
  }

  async function runVerify() {
    if (state.busy) return;
    setBusy("verify");
    try {
      let text = $("input-text").value.trim();
      if (!text) {
        const clip = await api("/api/clipboard");
        text = (clip.text || "").trim();
        if (text) {
          $("input-text").value = text;
          updateEditorMeta();
        }
      }
      if (!text) {
        showToast("Paste commands or code to verify first.", "warn");
        $("input-text").focus();
        return;
      }
      renderTelemetry([{ text: "Verifying (Tier 3)...", tone: "info" }]);
      const res = await api("/api/verify", {
        method: "POST",
        body: JSON.stringify({ text }),
      });
      renderVerifyResult(res);
      showToast(
        res.safe
          ? "Tier 3 Verify: SAFE"
          : `Tier 3 Verify: ${res.findings.length} risk(s) flagged.`,
        res.safe ? "ok" : "risk"
      );
      refreshEvents();
    } catch (err) {
      showToast(err.message || "Verification failed.", "risk");
    } finally {
      setBusy(null);
    }
  }

  async function refreshEvents({ silentSync = false } = {}) {
    try {
      const data = await api("/api/events");
      state.pollFailures = 0;
      const meta = $("activity-meta");
      meta.textContent = "Live sync";
      meta.classList.remove("strip-meta-warn");

      renderActivity(data.events || []);

      if (data.active_mode && data.mode_seq > state.lastModeSeq) {
        const changed = data.active_mode !== state.mode;
        state.lastModeSeq = data.mode_seq;
        applySelectedModeUI(data.active_mode);
        if (!silentSync && changed) {
          showToast(`Active mode switched to ${getModeLabel(data.active_mode)}.`, "info");
        }
      }

      if (data.latest_hotkey_compile && data.latest_hotkey_compile.seq > state.lastCompileSeq) {
        state.lastCompileSeq = data.latest_hotkey_compile.seq;
        if (!silentSync) {
          renderCompileResult(Object.assign({}, data.latest_hotkey_compile, { copied: true }));
          showToast(`Hotkey compiled (${data.latest_hotkey_compile.mode}) to clipboard.`, "ok");
        }
      }

      if (data.latest_hotkey_verify && data.latest_hotkey_verify.seq > state.lastVerifySeq) {
        state.lastVerifySeq = data.latest_hotkey_verify.seq;
        if (!silentSync) {
          renderVerifyResult(data.latest_hotkey_verify);
          const count = (data.latest_hotkey_verify.findings || []).length;
          showToast(
            data.latest_hotkey_verify.safe
              ? "Hotkey Tier 3 Verify: SAFE"
              : `Hotkey Tier 3 Verify: ${count} risk(s) flagged.`,
            data.latest_hotkey_verify.safe ? "ok" : "risk"
          );
        }
      }

      if (data.latest_hotkey_alert && data.latest_hotkey_alert.seq > state.lastAlertSeq) {
        state.lastAlertSeq = data.latest_hotkey_alert.seq;
        if (!silentSync) {
          showSecurityBanner(data.latest_hotkey_alert.message, "risk");
          showToast(data.latest_hotkey_alert.message, "risk");
        }
      }
    } catch (_) {
      state.pollFailures += 1;
      if (state.pollFailures >= 2) {
        const meta = $("activity-meta");
        meta.textContent = "Disconnected";
        meta.classList.add("strip-meta-warn");
      }
    }
  }

  function setupTabKeyboardNav() {
    const tablist = document.querySelector(".segmented");
    if (!tablist) return;
    tablist.addEventListener("keydown", (e) => {
      const idx = VIEW_ORDER.indexOf(state.activeView);
      if (idx === -1) return;
      let nextIdx = -1;
      if (e.key === "ArrowRight") nextIdx = (idx + 1) % VIEW_ORDER.length;
      else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + VIEW_ORDER.length) % VIEW_ORDER.length;
      else if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = VIEW_ORDER.length - 1;
      if (nextIdx !== -1) {
        e.preventDefault();
        switchView(VIEW_ORDER[nextIdx], { focusTab: true });
      }
    });
  }

  async function init() {
    try {
      const data = await api("/api/status");
      state.mode = data.active_mode || data.default_mode || "antigravity";
      state.lastModeSeq = Number(data.mode_seq || 0);
      renderModes(data.modes || [], data.hotkeys || {});
      renderHotkeys(data.hotkeys || {});
      updateStatusBar(data);

      $("input-cwd").value = data.cwd || "";
      const presetSel = $("select-cwd-preset");
      (data.cwd_presets || []).forEach((item) => {
        const opt = makeEl("option", "", item.label);
        opt.value = item.path;
        presetSel.appendChild(opt);
      });
      presetSel.addEventListener("change", () => {
        if (presetSel.value) {
          $("input-cwd").value = presetSel.value;
          presetSel.value = "";
        }
      });

      if (data.security) {
        $("chk-redact-paths").checked = Boolean(data.security.redact_paths_and_ips);
        const policy = String(data.security.injection_policy || "block").toLowerCase();
        $("chk-strict").checked = policy === "block";
      } else {
        $("chk-strict").checked = true;
      }
      renderActivity(data.events || []);
      await refreshEvents({ silentSync: true });
    } catch (err) {
      showToast(`Startup error: ${err.message}`, "risk");
    }

    updateEditorMeta();
    const inputEl = $("input-text");
    inputEl.addEventListener("input", updateEditorMeta);
    inputEl.addEventListener("paste", (e) => {
      const dt = e.clipboardData;
      if (!dt) return;
      const html = dt.getData("text/html") || "";
      const replacesAll =
        inputEl.selectionStart === 0 && inputEl.selectionEnd === inputEl.value.length;
      if (replacesAll) {
        state.pastedHtml = html.slice(0, MAX_PASTED_HTML_CHARS);
      } else if (html) {
        const combined = state.pastedHtml ? `${state.pastedHtml}\n${html}` : html;
        state.pastedHtml = combined.slice(0, MAX_PASTED_HTML_CHARS);
      }
      setTimeout(updateEditorMeta, 0);
    });

    $("btn-paste").addEventListener("click", async () => {
      try {
        const data = await api("/api/clipboard");
        inputEl.value = data.text || "";
        state.pastedHtml =
          typeof data.html === "string" ? data.html.slice(0, MAX_PASTED_HTML_CHARS) : "";
        updateEditorMeta();
        inputEl.focus();
        showToast(data.text ? "Pasted from clipboard." : "Clipboard is empty.", data.text ? "ok" : "warn");
      } catch (err) {
        showToast(err.message, "risk");
      }
    });

    $("btn-sample").addEventListener("click", () => {
      state.pastedHtml = "";
      inputEl.value =
        "um hey AI can you like basically check why the auth script is throwing an error " +
        "with key sk-proj-demo1234567890abcdefghij and also add unit tests you know";
      updateEditorMeta();
      inputEl.focus();
    });

    $("btn-clear").addEventListener("click", () => {
      state.pastedHtml = "";
      inputEl.value = "";
      updateEditorMeta();
      inputEl.focus();
    });

    $("btn-compile").addEventListener("click", runCompile);
    $("btn-verify").addEventListener("click", runVerify);
    $("btn-dismiss-banner").addEventListener("click", hideSecurityBanner);

    $("btn-copy-out").addEventListener("click", async () => {
      if (state.activeView === "verify" && state.lastVerifyReport) {
        const summaryText = formatVerifyReportText(state.lastVerifyReport);
        await copyTextToClipboard(summaryText, "Verify report copied to clipboard.", $("btn-copy-out"));
        return;
      }
      if (!state.lastXml) {
        showToast("Nothing compiled yet.", "warn");
        return;
      }
      await copyTextToClipboard(state.lastXml, "Compiled XML copied to clipboard.", $("btn-copy-out"));
    });

    $("btn-probe").addEventListener("click", async () => {
      const btn = $("btn-probe");
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      $("status-engine-text").textContent = "Probing...";
      try {
        const data = await api("/api/probe", { method: "POST" });
        updateStatusBar(data);
        showToast("AI engines refreshed.", "ok");
      } catch (err) {
        showToast(err.message, "risk");
      } finally {
        btn.disabled = false;
        btn.setAttribute("aria-busy", "false");
      }
    });

    $("chk-keep-alive").addEventListener("change", async (e) => {
      try {
        await api("/api/keep-alive", {
          method: "POST",
          body: JSON.stringify({ keep_alive: e.target.checked }),
        });
        showToast(
          e.target.checked
            ? "Hotkeys will stay active after closing window."
            : "App will exit when window closes.",
          "info"
        );
      } catch (err) {
        e.target.checked = !e.target.checked;
        showToast(err.message, "risk");
      }
    });

    $("btn-quit").addEventListener("click", async () => {
      try {
        await api("/api/shutdown", { method: "POST" });
      } catch (_) {}
      window.close();
    });

    $("tab-pretty").addEventListener("click", () => switchView("pretty"));
    $("tab-xml").addEventListener("click", () => switchView("xml"));
    $("tab-verify").addEventListener("click", () => switchView("verify"));
    setupTabKeyboardNav();

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        hideSecurityBanner();
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        e.preventDefault();
        if (e.shiftKey) {
          runVerify();
        } else {
          runCompile();
        }
        return;
      }
      if (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey) {
        const num = Number(e.key);
        if (num >= 1 && num <= state.modes.length) {
          e.preventDefault();
          const target = state.modes[num - 1];
          selectMode(target.id, { syncServer: true });
          showToast(`Mode: ${target.label}`, "info");
        }
      }
    });

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) {
        refreshEvents();
      }
    });

    setInterval(() => {
      if (!document.hidden) {
        refreshEvents();
      }
    }, 2000);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
