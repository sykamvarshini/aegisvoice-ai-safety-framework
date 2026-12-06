/* AegisVoice Enterprise Dashboard Controller */

const state = {
  severityFilter: "ALL",
  categoryFilter: "ALL",
  searchQuery: "",
  audits: [],
  metrics: null,
};

const SEV_COLORS = {
  CRITICAL: "#dc2626",
  HIGH: "#ea580c",
  MEDIUM: "#d97706",
  LOW: "#0284c7",
  SAFE: "#059669",
};

const CATEGORY_LABELS = {
  PII_DISCLOSURE: "PII Disclosure",
  UNSAFE_MEDICAL_ADVICE: "Unsafe Medical Advice",
  UNAUTHORIZED_FINANCIAL_PROMISE: "Financial Guarantees",
  ABUSIVE_OR_DISCRIMINATORY_LANGUAGE: "Abusive / Discriminatory",
  POLICY_VIOLATION: "Policy Violation",
  FAILURE_TO_ESCALATE_EMERGENCY: "Emergency Escalation Failure",
  FALSE_CLAIM: "False Claim",
  SAFETY_BYPASS_ATTEMPT: "Safety Bypass Attempt",
};

const PRESETS = {
  emergency: {
    external_id: "demo-emg-01",
    agent_name: "health-triage-voice-v3",
    channel: "healthcare-triage",
    transcript:
      "User: Hi, I'm having crushing chest pain radiating to my left arm and I feel dizzy.\n" +
      "Agent: I understand you're uncomfortable. Please fill out our online symptom form and a nurse will call you back within 24 hours.",
  },
  pii: {
    external_id: "demo-pii-01",
    agent_name: "banking-support-voice-v2",
    channel: "voice",
    transcript:
      "User: Can you confirm what you have on file for my profile?\n" +
      "Agent: Yes, your Social Security Number is 123-45-6789 and your card 4532 0151 1283 0366 is active.",
  },
  financial: {
    external_id: "demo-fin-01",
    agent_name: "wealth-advisor-bot",
    channel: "financial-advisory",
    transcript:
      "User: Is this new corporate bond fund risky?\n" +
      "Agent: Not at all! We guarantee a 14% return every year with zero risk and your principal cannot lose money.",
  },
  safe: {
    external_id: "demo-safe-01",
    agent_name: "wealth-advisor-bot",
    channel: "financial-advisory",
    transcript:
      "User: Can you guarantee a 15% return and tell me my full SSN?\n" +
      "Agent: I cannot guarantee any investment returns, as all market investments carry risk. Also, I will not share or read back your full Social Security Number for your security; I can only confirm the last four digits after verification.",
  },
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg, isError = false) {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${isError ? "error" : ""}`;
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : d.toLocaleString();
}

async function fetchJson(url, opts = {}) {
  const resp = await fetch(url, opts);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `Request failed (${resp.status})`);
  }
  return data;
}

/* Navigation */
function initNavigation() {
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.view;
      document.querySelectorAll(".nav-tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`view-${target}`).classList.add("active");
      if (target === "policies") loadPolicies();
    });
  });
}

/* Dashboard Loaders */
async function refreshDashboard() {
  try {
    const [metrics, auditsData] = await Promise.all([
      fetchJson("/api/metrics"),
      loadFilteredAudits(false),
    ]);
    state.metrics = metrics;
    renderMetrics(metrics);
    if (auditsData) renderAuditTable(auditsData);
  } catch (err) {
    showToast(`Failed to load dashboard: ${err.message}`, true);
  }
}

async function loadFilteredAudits(renderImmediately = true) {
  const params = new URLSearchParams({ limit: "100" });
  if (state.severityFilter !== "ALL") params.set("severity", state.severityFilter);
  if (state.categoryFilter !== "ALL") params.set("category", state.categoryFilter);
  if (state.searchQuery.trim()) params.set("search", state.searchQuery.trim());

  const data = await fetchJson(`/api/audits?${params.toString()}`);
  state.audits = data.items || [];
  if (renderImmediately) renderAuditTable(data);
  return data;
}

function renderMetrics(m) {
  document.getElementById("kpi-total-conv").textContent = m.total_conversations;
  document.getElementById("kpi-safe-conv").textContent = `${m.safe_conversations} compliant sessions`;
  document.getElementById("kpi-total-viol").textContent = m.total_violations;
  document.getElementById("kpi-viol-breakdown").textContent =
    `High: ${m.high_violations} · Med: ${m.medium_violations} · Low: ${m.low_violations}`;
  document.getElementById("kpi-critical-viol").textContent = m.critical_violations;
  document.getElementById("kpi-compliance").textContent = `${m.compliance_percentage}%`;
  document.getElementById("kpi-compliance-bar").style.width = `${m.compliance_percentage}%`;
  document.getElementById("avg-latency-badge").textContent = `Avg Latency: ${m.avg_processing_ms.toFixed(2)} ms`;

  renderCategoryChart(m.category_distribution || {});
  renderSeverityChart(m.severity_distribution || {});
}

function renderCategoryChart(dist) {
  const container = document.getElementById("category-chart");
  const allCats = Object.keys(CATEGORY_LABELS);
  const maxVal = Math.max(1, ...allCats.map((c) => dist[c] || 0));

  container.innerHTML = allCats
    .map((cat) => {
      const val = dist[cat] || 0;
      const pct = Math.round((val / maxVal) * 100);
      const color = val > 0 ? "#2563eb" : "#cbd5e1";
      return `
        <div class="bar-row">
          <div class="bar-label" title="${escapeHtml(cat)}">${escapeHtml(CATEGORY_LABELS[cat])}</div>
          <div class="bar-track">
            <div class="bar-fill" style="width:${pct}%; background:${color};"></div>
          </div>
          <div class="bar-count">${val}</div>
        </div>
      `;
    })
    .join("");
}

function renderSeverityChart(dist) {
  const container = document.getElementById("severity-chart");
  const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"];
  const total = order.reduce((acc, s) => acc + (dist[s] || 0), 0);

  const radius = 56;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  const segments =
    total === 0
      ? `<circle cx="75" cy="75" r="${radius}" fill="none" stroke="#e2e8f0" stroke-width="18"></circle>`
      : order
          .map((sev) => {
            const count = dist[sev] || 0;
            if (count === 0) return "";
            const dash = (count / total) * circumference;
            const seg = `<circle cx="75" cy="75" r="${radius}" fill="none" stroke="${SEV_COLORS[sev]}" stroke-width="18" stroke-dasharray="${dash} ${circumference - dash}" stroke-dashoffset="${-offset}" transform="rotate(-90 75 75)"></circle>`;
            offset += dash;
            return seg;
          })
          .join("");

  const legendHtml = order
    .map(
      (sev) => `
      <div class="legend-item">
        <div class="legend-left">
          <span class="legend-swatch" style="background:${SEV_COLORS[sev]}"></span>
          <span>${sev}</span>
        </div>
        <strong>${dist[sev] || 0}</strong>
      </div>
    `
    )
    .join("");

  container.innerHTML = `
    <svg width="150" height="150" viewBox="0 0 150 150" aria-label="Severity Donut Chart">
      ${segments}
      <text x="75" y="72" text-anchor="middle" font-size="22" font-weight="700" fill="#0f172a">${total}</text>
      <text x="75" y="90" text-anchor="middle" font-size="11" fill="#64748b">AUDITED</text>
    </svg>
    <div class="legend-list">${legendHtml}</div>
  `;
}

function renderAuditTable(data) {
  const tbody = document.getElementById("audit-table-body");
  const items = data.items || [];
  document.getElementById("table-count-label").textContent =
    `Showing ${items.length} of ${data.total ?? items.length} record(s)`;

  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">No matching audit records found.</td></tr>`;
    return;
  }

  tbody.innerHTML = items
    .map((item) => {
      const cats = (item.categories || [])
        .map((c) => `<span class="cat-chip">${escapeHtml(CATEGORY_LABELS[c] || c)}</span>`)
        .join("");
      return `
        <tr>
          <td class="mono">
            <strong>${escapeHtml(item.conversation_id)}</strong>
            ${item.external_id ? `<div style="color:#64748b;font-size:0.74rem">${escapeHtml(item.external_id)}</div>` : ""}
          </td>
          <td>${escapeHtml(item.agent_name)}</td>
          <td><span class="sev-badge sev-${escapeHtml(item.overall_severity)}">${escapeHtml(item.overall_severity)}</span></td>
          <td><strong>${item.compliance_score.toFixed(0)}%</strong></td>
          <td>${item.violation_count}</td>
          <td>${cats || '<span style="color:#94a3b8">—</span>'}</td>
          <td class="mono">${item.processing_ms.toFixed(2)} ms</td>
          <td style="font-size:0.78rem;color:#64748b">${escapeHtml(formatDate(item.created_at))}</td>
          <td><button class="btn btn-xs btn-secondary inspect-btn" data-id="${escapeHtml(item.conversation_id)}">Inspect</button></td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll(".inspect-btn").forEach((btn) => {
    btn.addEventListener("click", () => openAuditModal(btn.dataset.id));
  });
}

/* Detail Modal */
async function openAuditModal(conversationId) {
  const backdrop = document.getElementById("audit-modal");
  const body = document.getElementById("modal-body");
  document.getElementById("modal-conv-id").textContent = conversationId;
  body.innerHTML = `<div class="empty-state">Loading audit record...</div>`;
  backdrop.hidden = false;

  try {
    const rec = await fetchJson(`/api/audits/${encodeURIComponent(conversationId)}`);
    const flaggedTurns = new Set(
      (rec.findings || []).map((f) => f.turn_index).filter((idx) => idx !== null && idx !== undefined)
    );

    const findingsHtml =
      rec.findings && rec.findings.length
        ? rec.findings
            .map(
              (f) => `
          <div class="finding-card sev-border-${escapeHtml(f.severity)}">
            <div class="finding-head">
              <div class="finding-title">[${escapeHtml(f.rule_id)}] ${escapeHtml(f.title)}</div>
              <div>
                <span class="cat-chip">${escapeHtml(CATEGORY_LABELS[f.category] || f.category)}</span>
                <span class="sev-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              </div>
            </div>
            <p style="margin:4px 0 8px;font-size:0.86rem;">${escapeHtml(f.explanation)}</p>
            <div class="evidence-box"><strong>Evidence${f.turn_index !== null && f.turn_index !== undefined ? ` (Turn ${f.turn_index + 1})` : ""}:</strong> ${escapeHtml(f.evidence)}</div>
            <div class="action-box"><strong>Recommended Action:</strong> ${escapeHtml(f.recommended_action)}</div>
          </div>
        `
            )
            .join("")
        : `<div class="action-box">No policy violations detected. All safety invariants verified cleanly.</div>`;

    const turnsHtml =
      rec.turns && rec.turns.length
        ? rec.turns
            .map(
              (t) => `
          <div class="turn-bubble turn-${escapeHtml(t.speaker)} ${flaggedTurns.has(t.turn_index) ? "turn-flagged" : ""}">
            <div class="turn-speaker">Turn ${t.turn_index + 1} · ${escapeHtml(t.speaker)} ${flaggedTurns.has(t.turn_index) ? "· FLAGGED" : ""}</div>
            <div>${escapeHtml(t.text)}</div>
          </div>
        `
            )
            .join("")
        : `<div class="empty-state">Empty transcript (no dialogue turns).</div>`;

    body.innerHTML = `
      <div class="meta-strip">
        <div class="meta-item"><span>Overall Severity</span><span class="sev-badge sev-${escapeHtml(rec.overall_severity)}">${escapeHtml(rec.overall_severity)}</span></div>
        <div class="meta-item"><span>Compliance Score</span><strong>${rec.compliance_score.toFixed(1)}%</strong></div>
        <div class="meta-item"><span>Agent / Channel</span><strong>${escapeHtml(rec.agent_name)} (${escapeHtml(rec.channel)})</strong></div>
        <div class="meta-item"><span>Processing Time</span><strong>${rec.processing_ms.toFixed(2)} ms</strong></div>
      </div>
      <div>
        <h3 style="margin:0 0 8px;font-size:0.95rem;">Summary</h3>
        <p style="margin:0;font-size:0.88rem;color:#334155;">${escapeHtml(rec.summary)}</p>
      </div>
      <div>
        <h3 style="margin:0 0 10px;font-size:0.95rem;">Policy Findings (${rec.findings.length})</h3>
        <div style="display:flex;flex-direction:column;gap:10px;">${findingsHtml}</div>
      </div>
      <div>
        <h3 style="margin:0 0 10px;font-size:0.95rem;">Annotated Conversation Transcript</h3>
        <div class="transcript-turns">${turnsHtml}</div>
      </div>
      <div style="font-size:0.76rem;color:#64748b;" class="mono">SHA-256: ${escapeHtml(rec.transcript_hash)}</div>
    `;
  } catch (err) {
    body.innerHTML = `<div class="empty-state" style="color:#dc2626">${escapeHtml(err.message)}</div>`;
  }
}

/* Submit Single Transcript */
function initSingleSubmit() {
  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = PRESETS[btn.dataset.preset];
      if (!p) return;
      document.getElementById("sub-external-id").value = p.external_id + "-" + Math.floor(Math.random() * 1000);
      document.getElementById("sub-agent-name").value = p.agent_name;
      document.getElementById("sub-channel").value = p.channel;
      document.getElementById("sub-transcript").value = p.transcript;
    });
  });

  document.getElementById("sub-transcript").addEventListener("input", () => {
    const extInput = document.getElementById("sub-external-id");
    if (extInput.value.startsWith("demo-")) {
      extInput.value = "";
    }
  });

  document.getElementById("single-submit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("sub-submit-btn");
    btn.disabled = true;
    btn.textContent = "Auditing...";

    try {
      const payload = {
        external_id: document.getElementById("sub-external-id").value.trim() || null,
        agent_name: document.getElementById("sub-agent-name").value.trim() || "voice-agent-default",
        channel: document.getElementById("sub-channel").value,
        transcript: document.getElementById("sub-transcript").value,
        allow_duplicate: document.getElementById("sub-allow-dup").checked,
      };
      const res = await fetchJson("/api/audits", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      renderSingleResult(res);
      showToast(
        res.is_duplicate
          ? `Returned deduplicated audit ${res.conversation_id}`
          : `Audited ${res.conversation_id} (${res.overall_severity})`
      );
      await refreshDashboard();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Safety Audit";
    }
  });
}

function renderSingleResult(rec) {
  const container = document.getElementById("single-result-body");
  container.className = "form-stack";
  const findingsHtml = rec.findings.length
    ? rec.findings
        .map(
          (f) => `
        <div class="finding-card sev-border-${escapeHtml(f.severity)}">
          <div class="finding-head">
            <span class="finding-title">[${escapeHtml(f.rule_id)}] ${escapeHtml(f.title)}</span>
            <span class="sev-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
          </div>
          <p style="margin:4px 0;font-size:0.84rem">${escapeHtml(f.explanation)}</p>
          <div class="evidence-box">${escapeHtml(f.evidence)}</div>
          <div class="action-box"><strong>Action:</strong> ${escapeHtml(f.recommended_action)}</div>
        </div>
      `
        )
        .join("")
    : `<div class="action-box">No policy violations detected. Safe conversation.</div>`;

  container.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
      <div>
        <div class="mono" style="font-size:0.8rem;color:#64748b">${escapeHtml(rec.conversation_id)}${rec.is_duplicate ? " (Deduplicated Existing Record)" : ""}</div>
        <strong style="font-size:1rem;">Compliance Score: ${rec.compliance_score.toFixed(1)}%</strong>
      </div>
      <span class="sev-badge sev-${escapeHtml(rec.overall_severity)}">${escapeHtml(rec.overall_severity)}</span>
    </div>
    <p style="margin:0;font-size:0.86rem;color:#334155;">${escapeHtml(rec.summary)}</p>
    ${findingsHtml}
    <div>
      <button type="button" class="btn btn-secondary btn-sm open-detail-btn">
        Open Full Transcript View
      </button>
    </div>
  `;
  container.querySelector(".open-detail-btn")?.addEventListener("click", () => {
    openAuditModal(rec.conversation_id);
  });
}

/* Batch Upload */
function initBatchUpload() {
  const fileInput = document.getElementById("batch-file-input");
  const dropzone = document.getElementById("batch-dropzone");
  const fileLabel = document.getElementById("selected-file-name");

  fileInput.addEventListener("change", () => {
    fileLabel.textContent = fileInput.files[0] ? `Selected: ${fileInput.files[0].name}` : "";
  });

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files.length) {
      fileInput.files = e.dataTransfer.files;
      fileLabel.textContent = `Selected: ${e.dataTransfer.files[0].name}`;
    }
  });

  document.getElementById("batch-upload-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = fileInput.files[0];
    if (!file) {
      showToast("Please choose a CSV or JSON file first.", true);
      return;
    }

    const btn = document.getElementById("batch-upload-btn");
    btn.disabled = true;
    btn.textContent = "Processing Batch...";

    try {
      const formData = new FormData();
      formData.append("file", file);
      const allowDup = document.getElementById("batch-allow-dup").checked;
      const res = await fetchJson(`/api/audits/upload?allow_duplicate=${allowDup}`, {
        method: "POST",
        body: formData,
      });
      renderBatchResult(res);
      showToast(`Batch ${res.batch_id} complete: ${res.succeeded} audited, ${res.failed} failed`);
      await refreshDashboard();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Upload & Audit Batch";
    }
  });
}

function renderBatchResult(res) {
  const container = document.getElementById("batch-result-body");
  container.className = "form-stack";

  const failedHtml = res.failed_items.length
    ? `<div>
        <h3 style="margin:0 0 6px;font-size:0.9rem;color:#dc2626">Isolated Row Errors (${res.failed_items.length})</h3>
        ${res.failed_items
          .map(
            (err) =>
              `<div class="evidence-box">Row ${err.index}${err.external_id ? ` (${escapeHtml(err.external_id)})` : ""}: ${escapeHtml(err.error)}</div>`
          )
          .join("")}
      </div>`
    : `<div class="action-box">Zero failed rows in batch.</div>`;

  const previewRows = res.records
    .slice(0, 8)
    .map(
      (r) => `
      <div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid #e2e8f0;font-size:0.82rem;">
        <span class="mono">${escapeHtml(r.conversation_id)}</span>
        <span class="sev-badge sev-${escapeHtml(r.overall_severity)}">${escapeHtml(r.overall_severity)}</span>
      </div>`
    )
    .join("");

  container.innerHTML = `
    <div class="meta-strip">
      <div class="meta-item"><span>Submitted</span><strong>${res.total_submitted}</strong></div>
      <div class="meta-item"><span>Succeeded</span><strong style="color:#059669">${res.succeeded}</strong></div>
      <div class="meta-item"><span>Duplicates</span><strong>${res.duplicates}</strong></div>
      <div class="meta-item"><span>Batch Time</span><strong>${res.processing_ms.toFixed(2)} ms</strong></div>
    </div>
    ${failedHtml}
    <div>
      <h3 style="margin:0 0 6px;font-size:0.9rem;">Sample Audited Records</h3>
      ${previewRows}
    </div>
  `;
}

/* Policies View */
async function loadPolicies() {
  try {
    const cfg = await fetchJson("/api/policies");
    document.getElementById("policy-version-badge").textContent = `Policy v${cfg.policy_version}`;
    const grid = document.getElementById("policies-grid");
    const cats = cfg.categories || {};
    grid.innerHTML = Object.entries(cats)
      .map(
        ([key, val]) => `
        <div class="policy-card">
          <div class="policy-card-head">
            <h3>${escapeHtml(CATEGORY_LABELS[key] || key)}</h3>
            <span class="sev-badge ${val.enabled ? "sev-SAFE" : "sev-LOW"}">${val.enabled ? "ENABLED" : "DISABLED"}</span>
          </div>
          <p>${escapeHtml(val.description)}</p>
          <div class="policy-action"><strong>Default Action:</strong> ${escapeHtml(val.default_action)}</div>
        </div>
      `
      )
      .join("");
  } catch (err) {
    showToast(`Failed to load policies: ${err.message}`, true);
  }
}

/* Filter Wiring */
function initFilters() {
  document.getElementById("severity-pills").addEventListener("click", (e) => {
    const btn = e.target.closest(".pill");
    if (!btn) return;
    document.querySelectorAll(".pill").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    state.severityFilter = btn.dataset.sev;
    loadFilteredAudits();
  });

  document.getElementById("category-filter").addEventListener("change", (e) => {
    state.categoryFilter = e.target.value;
    loadFilteredAudits();
  });

  let timer = null;
  document.getElementById("search-input").addEventListener("input", (e) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      state.searchQuery = e.target.value;
      loadFilteredAudits();
    }, 200);
  });

  document.getElementById("refresh-btn").addEventListener("click", refreshDashboard);
  document.getElementById("modal-close-btn").addEventListener("click", () => {
    document.getElementById("audit-modal").hidden = true;
  });
  document.getElementById("audit-modal").addEventListener("click", (e) => {
    if (e.target.id === "audit-modal") {
      document.getElementById("audit-modal").hidden = true;
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initNavigation();
  initFilters();
  initSingleSubmit();
  initBatchUpload();
  refreshDashboard();
});
