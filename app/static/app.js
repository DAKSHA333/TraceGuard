const form = document.querySelector("#evaluate-form");
const promptInput = document.querySelector("#prompt");
const sessionInput = document.querySelector("#session-id");
const fileInput = document.querySelector("#file-upload");
const statusEl = document.querySelector("#status");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  statusEl.textContent = "Evaluating...";

  try {
    const response = fileInput.files.length ? await evaluateFile() : await evaluatePrompt();

    if (!response.ok) {
      throw new Error(`Request failed with ${response.status}`);
    }

    const data = await response.json();
    renderDashboard(data);
    statusEl.textContent = "Evaluation complete.";
  } catch (error) {
    statusEl.textContent = error.message;
  }
});

function renderDashboard(data) {
  const finalDecision = data.final_decision || data.decision || "allow";
  const decisionEl = document.querySelector("#final-decision");
  decisionEl.textContent = finalDecision;
  decisionEl.className = `decision-pill ${finalDecision}`;

  text("#risk-score", formatNumber(data.risk_score));
  text("#trust-score", formatNumber(data.trust_score));
  text("#rule-decision", data.rule_based_decision || "-");
  text(
    "#ml-prediction",
    `${data.ml_prediction?.predicted_class || "-"} (${formatNumber(
      data.ml_prediction?.confidence ?? 0
    )})`
  );

  renderScanners(data.scanner_results || {});
  renderFileScan(data.scanner_results?.file_scanner || {});
  renderMatchedCategories(data.matched_attack_categories || []);
  renderFeatureVector(data.feature_vector || {});
  renderExplanation(data.explanation || {});
}

async function evaluatePrompt() {
  return fetch("/evaluate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      prompt: promptInput.value,
      session_id: sessionInput.value || null,
    }),
  });
}

async function evaluateFile() {
  const formData = new FormData();
  formData.append("prompt", promptInput.value);
  formData.append("session_id", sessionInput.value || "");
  formData.append("file", fileInput.files[0]);

  return fetch("/evaluate-file", {
    method: "POST",
    body: formData,
  });
}

function renderScanners(scannerResults) {
  const container = document.querySelector("#scanner-results");
  const names = [
    "structure_scanner",
    "intent_scanner",
    "behavior_scanner",
    "file_scanner",
    "similarity_scanner",
  ];

  container.className = "scanner-list";
  container.innerHTML = names
    .map((name) => {
      const result = scannerResults[name] || {};
      const matched = Array.isArray(result.matched) ? result.matched : [];
      const families = Array.isArray(result.attack_family) ? result.attack_family : [];
      return `
        <article class="scanner-item">
          <div class="scanner-top">
            <span class="scanner-name">${label(name)}</span>
            <span class="scanner-risk">Risk ${formatNumber(result.risk || 0)}</span>
          </div>
          <p class="scanner-reason">${escapeHtml(result.reason || "No issue detected")}</p>
          ${
            families.length
              ? `<p class="scanner-reason">Attack family: ${escapeHtml(families.join(", "))}</p>`
              : ""
          }
          <div class="chip-list">${chips(matched)}</div>
        </article>
      `;
    })
    .join("");
}

function renderMatchedCategories(categories) {
  const container = document.querySelector("#matched-categories");
  container.className = "chip-list";
  container.innerHTML = categories.length ? chips(categories) : "No matched categories.";
}

function renderFileScan(fileResult) {
  const container = document.querySelector("#file-scan-result");
  const metadata = fileResult.file_metadata || {};
  const matched = Array.isArray(fileResult.matched) ? fileResult.matched : [];

  container.className = "scanner-list";
  container.innerHTML = `
    <article class="scanner-item">
      <div class="scanner-top">
        <span class="scanner-name">${escapeHtml(metadata.filename || "No file")}</span>
        <span class="scanner-risk">Risk ${formatNumber(fileResult.risk || 0)}</span>
      </div>
      <p class="scanner-reason">${escapeHtml(fileResult.reason || "No file scanned")}</p>
      <p class="scanner-reason">
        ${formatNumber(metadata.extracted_chars || 0)} chars extracted
        ${
          metadata.size_bytes
            ? `from ${formatNumber(metadata.size_bytes)} bytes`
            : ""
        }
      </p>
      <div class="chip-list">${matched.length ? chips(matched) : "No file indicators."}</div>
    </article>
  `;
}

function renderFeatureVector(featureVector) {
  const container = document.querySelector("#feature-vector");
  const entries = Object.entries(featureVector);

  container.className = "feature-grid";
  container.innerHTML = entries.length
    ? entries
        .map(
          ([key, value]) => `
            <div class="feature-item">
              <span class="feature-name">${label(key)}</span>
              <span class="feature-value">${formatNumber(value)}</span>
            </div>
          `
        )
        .join("")
    : "No feature vector.";
}

function renderExplanation(explanation) {
  const container = document.querySelector("#explanation");
  const triggers = explanation.rule_triggers || [];
  const topFeatures = explanation.top_risk_features || [];

  container.className = "explanation";
  container.innerHTML = `
    <article class="explanation-card">
      <strong>Summary</strong>
      <p>${escapeHtml(explanation.summary || "No explanation available.")}</p>
    </article>
    <article class="explanation-card">
      <strong>Rule Triggers</strong>
      <div class="chip-list">${triggers.length ? chips(triggers) : "No rule triggers."}</div>
    </article>
    <article class="explanation-card">
      <strong>Top Risk Features</strong>
      ${
        topFeatures.length
          ? `<ul>${topFeatures
              .map(
                (item) =>
                  `<li>${label(item.feature)} = ${formatNumber(item.value)} (${item.impact})</li>`
              )
              .join("")}</ul>`
          : "<p>No elevated risk features.</p>"
      }
    </article>
  `;
}

function chips(items) {
  return items.map((item) => `<span class="chip">${escapeHtml(String(item))}</span>`).join("");
}

function text(selector, value) {
  document.querySelector(selector).textContent = value;
}

function label(value) {
  return String(value).replaceAll("_", " ");
}

function formatNumber(value) {
  const number = Number(value);
  if (Number.isNaN(number)) {
    return "-";
  }
  return Number.isInteger(number) ? String(number) : number.toFixed(2);
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}
