/* ============================================================================
 * SentinelMail AI - 3-File Frontend Application (Dual-Mode: Demo / FastAPI)
 * ============================================================================ */

const STORAGE_KEYS = {
  BACKEND_URL: "etd_backend_url",
  TOKEN: "etd_token",
  USER: "etd_user",
  DEMO_USERS: "etd_demo_users",
  DEMO_ANALYSES: "etd_demo_analyses",
  DEMO_QUIZZES: "etd_demo_quizzes",
};

const QUIZ_BANK = [
  {
    id: 1,
    question:
      "You receive an email with display name 'PayPal Security' from 'support@gmail.com' asking to verify your account immediately. What is the biggest red flag?",
    options: [
      "PayPal's official security alerts would not originate from a free gmail.com domain",
      "Security teams never mention accounts in emails",
      "Gmail addresses cannot send formatted HTML emails",
      "Official alerts always require downloading a ZIP attachment",
    ],
    correctIndex: 0,
    explanation:
      "Attackers spoof trusted brand display names while sending from free webmail or lookalike domains.",
  },
  {
    id: 2,
    question: "Which URL is MOST suspicious when claiming to be an official bank login page?",
    options: [
      "https://www.hdfcbank.com/personal/login",
      "http://198.51.100.24/hdfc-verify/login",
      "https://netbanking.hdfcbank.com",
      "https://support.hdfcbank.com/help",
    ],
    correctIndex: 1,
    explanation:
      "Legitimate banks use HTTPS on their official domain—never an unencrypted HTTP raw IP address.",
  },
  {
    id: 3,
    question:
      "Why do phishing emails frequently use phrases like 'Account suspended in 24 hours' or 'Immediate action required'?",
    options: [
      "To comply with international banking rules",
      "To create panic and urgency so the victim acts without verifying",
      "To speed up mail server routing",
      "To encrypt email attachments",
    ],
    correctIndex: 1,
    explanation:
      "Artificial urgency is a classic social engineering tactic designed to bypass careful verification.",
  },
  {
    id: 4,
    question:
      "What is the safest action if you receive an unexpected email saying your university or bank password expired?",
    options: [
      "Click the embedded link and enter your old and new password",
      "Reply directly asking if the email is authentic",
      "Open a new browser tab and manually type the official website address",
      "Forward the link to classmates to see if it loads",
    ],
    correctIndex: 2,
    explanation:
      "Never trust embedded links in unexpected alerts—always navigate independently to the official portal.",
  },
  {
    id: 5,
    question: "Look closely at 'https://micros0ft-security-update.xyz/login'. What techniques are combined?",
    options: [
      "Typosquatting ('0' replacing 'o') and an unrelated high-abuse '.xyz' domain",
      "Valid subdomain delegation from microsoft.com",
      "Hardware two-factor authentication enforcement",
      "End-to-end PGP signature verification",
    ],
    correctIndex: 0,
    explanation:
      "Character substitution (homoglyphs/typosquatting) paired with cheap unrelated TLDs is a hallmark of credential phishing.",
  },
];

let currentUser = null;
let weeklyChartInstance = null;
let riskChartInstance = null;

/* ------------------------- Utility Helpers ------------------------- */

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getBackendUrl() {
  return (localStorage.getItem(STORAGE_KEYS.BACKEND_URL) || "").trim().replace(/\/+$/, "");
}

function isBackendMode() {
  return Boolean(getBackendUrl());
}

function showAlert(message, type = "error") {
  const el = document.getElementById("global-alert");
  el.textContent = message;
  el.className = `alert ${type === "success" ? "alert-success" : "alert-error"}`;
  el.classList.remove("hidden");
  clearTimeout(showAlert._timer);
  showAlert._timer = setTimeout(() => el.classList.add("hidden"), 5000);
}

function readJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function writeJson(key, val) {
  localStorage.setItem(key, JSON.stringify(val));
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const hashBuffer = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function apiRequest(path, options = {}) {
  const base = getBackendUrl();
  const token = localStorage.getItem(STORAGE_KEYS.TOKEN);
  const headers = {
    "Content-Type": "application/json",
    ...(options.headers || {}),
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(`${base}${path}`, { ...options, headers });
  if (res.status === 204) return null;

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401) {
      localStorage.removeItem(STORAGE_KEYS.TOKEN);
      localStorage.removeItem(STORAGE_KEYS.USER);
      currentUser = null;
      syncAuthUI();
    }
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

/* ---------------- Client-Side Heuristic Analyzer (Demo Fallback) ---------------- */

const SHORTENER_DOMAINS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "shorturl.at",
]);
const SUSPICIOUS_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".work"];
const BRAND_DOMAINS = {
  paypal: "paypal.com",
  microsoft: "microsoft.com",
  google: "google.com",
  apple: "apple.com",
  amazon: "amazon.com",
  netflix: "netflix.com",
  github: "github.com",
  hdfc: "hdfcbank.com",
  sbi: "sbi.co.in",
};
const PHISH_KEYWORDS = {
  urgent: 14,
  suspended: 18,
  verify: 14,
  immediately: 12,
  password: 12,
  "click here": 16,
  confirm: 10,
  locked: 15,
  unauthorized: 16,
  "wire transfer": 20,
  "gift card": 22,
  expire: 12,
  "security alert": 14,
  winner: 18,
  prize: 18,
};

function extractUrls(text) {
  const matches = text.match(/(https?:\/\/[^\s<>"'\)\]]+|www\.[^\s<>"'\)\]]+)/gi) || [];
  return [...new Set(matches.map((u) => u.replace(/[.,;:!?]+$/, "")))].slice(0, 15);
}

function inspectUrlLocal(rawUrl) {
  const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `http://${rawUrl}`;
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return {
      url: rawUrl,
      domain: "invalid",
      is_suspicious: true,
      flags: ["Malformed URL syntax"],
      reputation_status: "unavailable",
      reputation_note: "Client-side demo mode: Safe Browsing API requires backend.",
    };
  }

  const host = (parsed.hostname || "").toLowerCase();
  const flags = [];

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    flags.push("Uses raw IP address instead of a domain name");
  }
  if (parsed.username || parsed.password || rawUrl.includes("@")) {
    flags.push("Contains '@' credential/redirect obfuscation");
  }
  if (host.includes("xn--")) {
    flags.push("Contains punycode ('xn--') lookalike encoding");
  }
  if (SHORTENER_DOMAINS.has(host)) {
    flags.push(`Uses URL shortener (${host}) hiding final destination`);
  }
  if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
    flags.push("Uses a commonly abused top-level domain");
  }
  if (host.split(".").length >= 4) {
    flags.push("Excessive subdomains detected");
  }
  if (parsed.protocol === "http:") {
    flags.push("Unencrypted HTTP link (not HTTPS)");
  }

  return {
    url: rawUrl,
    domain: host || "unknown",
    is_suspicious: flags.length > 0,
    flags,
    reputation_status: "unavailable",
    reputation_note: "Reputation API unavailable in standalone browser mode (static pattern checks ran).",
  };
}

function inspectSenderLocal(senderRaw) {
  const match = senderRaw.trim().match(/^(.*?)<([^<>]+)>$/);
  const displayName = match ? match[1].trim().replace(/^"|"$/g, "") : "";
  const email = (match ? match[2] : senderRaw).trim().toLowerCase();
  const isValid = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email);
  const domain = email.includes("@") ? email.split("@").pop() : "";
  const warnings = [];

  if (!isValid) warnings.push("Sender address does not match standard email format");
  if (domain && SUSPICIOUS_TLDS.some((tld) => domain.endsWith(tld))) {
    warnings.push(`Sender domain '${domain}' uses a high-abuse TLD`);
  }
  if (domain && (domain.match(/-/g) || []).length >= 2) {
    warnings.push(`Sender domain '${domain}' contains multiple hyphens`);
  }

  const displayLower = displayName.toLowerCase();
  for (const [brand, official] of Object.entries(BRAND_DOMAINS)) {
    if (displayLower.includes(brand) && domain && !domain.endsWith(official)) {
      warnings.push(`Display name mentions '${brand}', but domain is '${domain}' instead of '${official}'`);
    }
    if (domain && /\d/.test(domain.split(".")[0]) && domain.includes(brand.slice(0, 4))) {
      warnings.push(`Possible typosquatting/digit substitution in '${domain}'`);
    }
  }

  return {
    sender_email: email,
    display_name: displayName,
    domain: domain || "unknown",
    is_valid_format: isValid,
    is_suspicious: warnings.length > 0,
    warnings,
  };
}

function runHeuristicAnalysisLocal(sender, subject, content) {
  const combined = `${subject} ${content}`.toLowerCase();
  const matchedWords = [];
  let textScore = 8;

  for (const [term, weight] of Object.entries(PHISH_KEYWORDS)) {
    if (combined.includes(term)) {
      matchedWords.push(term);
      textScore += weight;
    }
  }
  const mlProb = Math.min(0.95, Number((textScore / 100).toFixed(4)));
  const urls = extractUrls(content);
  const urlFindings = urls.map(inspectUrlLocal);
  const senderRes = inspectSenderLocal(sender);

  let riskScore = Math.round(mlProb * 65);
  const reasons = [];

  if (mlProb >= 0.5) {
    reasons.push(`Heuristic scanner flagged suspicious phishing phrases (${(mlProb * 100).toFixed(1)}% text score).`);
  }
  if (matchedWords.length) {
    reasons.push(`Suspicious keywords found: ${matchedWords.slice(0, 6).join(", ")}`);
  }

  const suspUrls = urlFindings.filter((u) => u.is_suspicious);
  if (suspUrls.length) {
    riskScore += Math.min(25, suspUrls.length * 12);
    reasons.push(`${suspUrls.length} URL(s) show suspicious structural indicators.`);
  }
  if (senderRes.is_suspicious) {
    riskScore += Math.min(25, senderRes.warnings.length * 12);
    reasons.push(...senderRes.warnings);
  }

  riskScore = Math.max(0, Math.min(100, riskScore));
  const riskLevel = riskScore >= 65 ? "High" : riskScore >= 35 ? "Medium" : "Low";
  const classification = riskScore >= 40 ? "Phishing" : "Legitimate";
  const confidence = Number(
    Math.max(52, Math.min(98.5, classification === "Phishing" ? riskScore : 100 - riskScore * 0.8)).toFixed(1)
  );

  if (!reasons.length) {
    reasons.push(
      "No major phishing keywords, suspicious URLs, or sender spoofing indicators found in client-side checks. Note: automated checks cannot guarantee safety."
    );
  }

  const actions =
    riskLevel === "High"
      ? [
          "Do NOT click links or open attachments.",
          "Do NOT enter passwords, OTPs, or payment details.",
          "Verify via the organization's official website typed manually.",
        ]
      : riskLevel === "Medium"
      ? [
          "Treat with caution and independently verify the sender.",
          "Navigate manually to the official site instead of clicking email links.",
        ]
      : [
          "Low-risk automated indicators, though unexpected requests still warrant verification.",
        ];

  return {
    id: Date.now(),
    user_id: currentUser.id,
    user_email: currentUser.email,
    sender,
    subject,
    classification,
    risk_level: riskLevel,
    confidence,
    risk_score: riskScore,
    model_mode: "client_heuristic_demo",
    ml_phishing_probability: mlProb,
    suspicious_words: matchedWords,
    reasons,
    recommended_actions: actions,
    url_analysis: urlFindings,
    sender_analysis: senderRes,
    ai_explanation:
      `Client-Side Heuristic Summary: Classified as ${classification} (${riskLevel} risk). ` +
      `Connect the FastAPI backend with GEMINI_API_KEY and a trained Scikit-learn model for full ML + AI assistant output.`,
    ai_explanation_status: "unavailable",
    analyzed_at: new Date().toISOString(),
  };
}

/* ------------------------- Navigation & Auth UI ------------------------- */

function syncAuthUI() {
  const loggedIn = Boolean(currentUser);
  document.querySelectorAll(".auth-only").forEach((el) => el.classList.toggle("hidden", !loggedIn));
  document.querySelectorAll(".admin-only").forEach((el) =>
    el.classList.toggle("hidden", !(loggedIn && currentUser.role === "admin"))
  );

  document.getElementById("user-card").classList.toggle("hidden", !loggedIn);
  document.getElementById("guest-actions").classList.toggle("hidden", loggedIn);

  if (loggedIn) {
    document.getElementById("user-name").textContent = currentUser.name;
    document.getElementById("user-email").textContent = currentUser.email;
    document.getElementById("user-role").textContent = currentUser.role;
    document.getElementById("hero-cta-btn").textContent = "Analyze an Email Now";
  } else {
    document.getElementById("hero-cta-btn").textContent = "Get Started Free";
  }

  const dot = document.getElementById("mode-dot");
  const modeText = document.getElementById("mode-text");
  if (isBackendMode()) {
    dot.className = "dot dot-green";
    modeText.innerHTML = `Mode: <strong>FastAPI Backend Connected</strong> (${escapeHtml(getBackendUrl())})`;
  } else {
    dot.className = "dot dot-amber";
    modeText.innerHTML =
      "Mode: <strong>Client-Side Heuristic Demo</strong> (Browser storage; connect FastAPI backend for real ML &amp; DB)";
  }
}

async function navigate(viewName, param = null) {
  const protectedViews = ["dashboard", "analyze", "result", "history", "admin"];
  if (protectedViews.includes(viewName) && !currentUser) {
    showAlert("Please log in first to access this page.");
    viewName = "login";
  }
  if (viewName === "admin" && currentUser?.role !== "admin") {
    showAlert("Administrator privileges required.");
    viewName = "dashboard";
  }

  document.querySelectorAll(".view").forEach((v) => v.classList.add("hidden"));
  const target = document.getElementById(`view-${viewName}`);
  if (target) target.classList.remove("hidden");

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.nav === viewName);
  });

  document.getElementById("sidebar").classList.remove("open");

  if (viewName === "dashboard") await loadDashboard();
  if (viewName === "history") await loadHistory();
  if (viewName === "result" && param) await renderAnalysisResult(param);
  if (viewName === "awareness") await loadAwarenessPage();
  if (viewName === "admin") await loadAdminDashboard();
}

/* ------------------------- Feature Loaders ------------------------- */

async function loadDashboard() {
  let stats;
  if (isBackendMode()) {
    try {
      stats = await apiRequest("/api/dashboard/stats");
    } catch (err) {
      return showAlert(err.message);
    }
  } else {
    const all = readJson(STORAGE_KEYS.DEMO_ANALYSES, []).filter((a) => a.user_id === currentUser.id);
    const phishing = all.filter((a) => a.classification === "Phishing").length;
    const legit = all.filter((a) => a.classification === "Legitimate").length;
    const high = all.filter((a) => a.risk_level === "High").length;
    const medium = all.filter((a) => a.risk_level === "Medium").length;
    const low = all.filter((a) => a.risk_level === "Low").length;

    const buckets = {};
    for (let i = 6; i >= 0; i--) {
      const d = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
      buckets[d] = { date: d, total: 0, phishing: 0, legitimate: 0 };
    }
    all.forEach((a) => {
      const key = (a.analyzed_at || "").slice(0, 10);
      if (buckets[key]) {
        buckets[key].total += 1;
        if (a.classification === "Phishing") buckets[key].phishing += 1;
        else buckets[key].legitimate += 1;
      }
    });

    stats = {
      total_emails: all.length,
      phishing_count: phishing,
      legitimate_count: legit,
      high_risk_count: high,
      medium_risk_count: medium,
      low_risk_count: low,
      recent_analyses: all.slice(0, 5),
      weekly_activity: Object.values(buckets),
    };
  }

  document.getElementById("stat-total").textContent = stats.total_emails;
  document.getElementById("stat-phishing").textContent = stats.phishing_count;
  document.getElementById("stat-legit").textContent = stats.legitimate_count;
  document.getElementById("stat-high").textContent = stats.high_risk_count;

  renderCharts(stats);
  renderHistoryTable(document.getElementById("dashboard-recent"), stats.recent_analyses, false);
}

function renderCharts(stats) {
  if (typeof Chart === "undefined") return;
  if (weeklyChartInstance) weeklyChartInstance.destroy();
  if (riskChartInstance) riskChartInstance.destroy();

  const wCtx = document.getElementById("weekly-chart").getContext("2d");
  weeklyChartInstance = new Chart(wCtx, {
    type: "bar",
    data: {
      labels: stats.weekly_activity.map((d) => d.date.slice(5)),
      datasets: [
        {
          label: "Phishing",
          data: stats.weekly_activity.map((d) => d.phishing),
          backgroundColor: "rgba(251, 113, 133, 0.75)",
        },
        {
          label: "Legitimate",
          data: stats.weekly_activity.map((d) => d.legitimate),
          backgroundColor: "rgba(52, 211, 153, 0.75)",
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { labels: { color: "#cbd5e1" } } },
      scales: {
        x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e2d50" } },
        y: { beginAtZero: true, ticks: { stepSize: 1, color: "#94a3b8" }, grid: { color: "#1e2d50" } },
      },
    },
  });

  const rCtx = document.getElementById("risk-chart").getContext("2d");
  riskChartInstance = new Chart(rCtx, {
    type: "doughnut",
    data: {
      labels: ["High Risk", "Medium Risk", "Low Risk"],
      datasets: [
        {
          data: [stats.high_risk_count, stats.medium_risk_count, stats.low_risk_count],
          backgroundColor: ["#fb7185", "#fbbf24", "#34d399"],
          borderColor: "#0b1329",
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1" } } },
    },
  });
}

function renderHistoryTable(container, rows, allowDelete = true) {
  if (!rows.length) {
    container.innerHTML = `<p class="muted">No email analyses recorded yet. Run your first scan!</p>`;
    return;
  }

  container.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Date</th>
          <th>Sender</th>
          <th>Subject</th>
          <th>Result</th>
          <th>Risk</th>
          <th>Confidence</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        ${rows
          .map(
            (r) => `
          <tr>
            <td>${escapeHtml(new Date(r.analyzed_at).toLocaleDateString())}</td>
            <td>${escapeHtml(r.sender)}</td>
            <td>${escapeHtml(r.subject)}</td>
            <td><strong>${escapeHtml(r.classification)}</strong></td>
            <td><span class="risk-badge risk-${escapeHtml(r.risk_level)}">${escapeHtml(r.risk_level)}</span></td>
            <td>${escapeHtml(r.confidence)}%</td>
            <td>
              <div class="btn-group">
                <button class="btn btn-sm btn-secondary view-detail-btn" data-id="${r.id}">Details</button>
                ${
                  allowDelete
                    ? `<button class="btn btn-sm btn-danger-outline delete-item-btn" data-id="${r.id}">Delete</button>`
                    : ""
                }
              </div>
            </td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table>
  `;

  container.querySelectorAll(".view-detail-btn").forEach((btn) => {
    btn.addEventListener("click", () => navigate("result", Number(btn.dataset.id)));
  });

  container.querySelectorAll(".delete-item-btn").forEach((btn) => {
    btn.addEventListener("click", () => deleteAnalysisItem(Number(btn.dataset.id)));
  });
}

async function loadHistory() {
  const container = document.getElementById("history-container");
  if (isBackendMode()) {
    try {
      const rows = await apiRequest("/api/analysis/history");
      renderHistoryTable(container, rows, true);
    } catch (err) {
      showAlert(err.message);
    }
  } else {
    const rows = readJson(STORAGE_KEYS.DEMO_ANALYSES, []).filter((a) => a.user_id === currentUser.id);
    renderHistoryTable(container, rows, true);
  }
}

async function deleteAnalysisItem(id) {
  if (isBackendMode()) {
    try {
      await apiRequest(`/api/analysis/${id}`, { method: "DELETE" });
    } catch (err) {
      return showAlert(err.message);
    }
  } else {
    const updated = readJson(STORAGE_KEYS.DEMO_ANALYSES, []).filter((a) => a.id !== id);
    writeJson(STORAGE_KEYS.DEMO_ANALYSES, updated);
  }
  showAlert("Analysis record deleted.", "success");
  loadHistory();
}

async function renderAnalysisResult(idOrObj) {
  let item = typeof idOrObj === "object" ? idOrObj : null;
  if (!item) {
    if (isBackendMode()) {
      try {
        item = await apiRequest(`/api/analysis/${idOrObj}`);
      } catch (err) {
        return showAlert(err.message);
      }
    } else {
      item = readJson(STORAGE_KEYS.DEMO_ANALYSES, []).find((a) => a.id === idOrObj);
    }
  }
  if (!item) return showAlert("Analysis record not found.");

  const wordsHtml = item.suspicious_words?.length
    ? item.suspicious_words.map((w) => `<span class="chip">${escapeHtml(w)}</span>`).join("")
    : `<span class="muted">None flagged</span>`;

  const urlsHtml = item.url_analysis?.length
    ? item.url_analysis
        .map(
          (u) => `
      <div class="quiz-question">
        <div><code>${escapeHtml(u.url)}</code></div>
        <div class="muted mt-sm">
          Domain: <strong>${escapeHtml(u.domain)}</strong> |
          Status: <strong>${u.is_suspicious ? "Suspicious" : "No static anomalies"}</strong> |
          Reputation: <strong>${escapeHtml(u.reputation_status)}</strong>
        </div>
        ${
          u.flags?.length
            ? `<ul class="clean-list mt-sm">${u.flags.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul>`
            : ""
        }
        <div class="muted mt-sm">${escapeHtml(u.reputation_note)}</div>
      </div>`
        )
        .join("")
    : `<p class="muted">No URLs detected in this email.</p>`;

  document.getElementById("result-container").innerHTML = `
    <div class="card">
      <div class="section-header">
        <div>
          <span class="risk-badge risk-${escapeHtml(item.risk_level)}">${escapeHtml(item.risk_level)} Risk</span>
          <h3 class="mt-sm">${escapeHtml(item.classification)} (${escapeHtml(item.confidence)}% Confidence)</h3>
          <p class="muted">Risk Score: ${escapeHtml(item.risk_score)}/100 • Mode: <code>${escapeHtml(item.model_mode)}</code></p>
        </div>
      </div>
      <div class="mt-md muted">
        <strong>Sender:</strong> ${escapeHtml(item.sender)}<br/>
        <strong>Subject:</strong> ${escapeHtml(item.subject)}
      </div>
    </div>

    <div class="grid-2 mt-md">
      <div class="card">
        <h3>Why It Was Classified This Way</h3>
        <ul class="clean-list mt-sm">
          ${item.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}
        </ul>
        <h4 class="mt-md">Suspicious Words / Phrases</h4>
        <div class="chip-list">${wordsHtml}</div>
      </div>

      <div class="card">
        <h3>Recommended Safety Actions</h3>
        <ul class="clean-list mt-sm">
          ${item.recommended_actions.map((a) => `<li>${escapeHtml(a)}</li>`).join("")}
        </ul>
        <h4 class="mt-md">AI Explanation Assistant</h4>
        <p class="muted mt-sm">${escapeHtml(item.ai_explanation || "Unavailable")}</p>
      </div>
    </div>

    <div class="grid-2 mt-md">
      <div class="card">
        <h3>Sender Domain Analysis</h3>
        <p class="muted mt-sm">
          Email: <code>${escapeHtml(item.sender_analysis?.sender_email)}</code><br/>
          Domain: <strong>${escapeHtml(item.sender_analysis?.domain)}</strong><br/>
          Format Valid: <strong>${item.sender_analysis?.is_valid_format ? "Yes" : "No"}</strong>
        </p>
        ${
          item.sender_analysis?.warnings?.length
            ? `<ul class="clean-list mt-sm">${item.sender_analysis.warnings
                .map((w) => `<li>${escapeHtml(w)}</li>`)
                .join("")}</ul>`
            : `<p class="muted mt-sm">No sender spoofing indicators detected.</p>`
        }
      </div>

      <div class="card">
        <h3>Extracted URL Analysis (${item.url_analysis?.length || 0})</h3>
        <div class="mt-sm">${urlsHtml}</div>
      </div>
    </div>
  `;
}

async function loadAwarenessPage() {
  const form = document.getElementById("quiz-form");
  form.innerHTML =
    QUIZ_BANK.map(
      (q, idx) => `
      <div class="quiz-question">
        <div><strong>Q${idx + 1}.</strong> ${escapeHtml(q.question)}</div>
        ${q.options
          .map(
            (opt, oIdx) => `
          <label class="quiz-option">
            <input type="radio" name="q_${q.id}" value="${oIdx}" required />
            <span>${escapeHtml(opt)}</span>
          </label>`
          )
          .join("")}
      </div>`
    ).join("") + `<button type="submit" class="btn btn-primary">Submit Quiz</button>`;

  await renderQuizHistory();
}

async function renderQuizHistory() {
  const el = document.getElementById("quiz-history-list");
  if (!currentUser) {
    el.textContent = "Log in to save and view your quiz score history.";
    return;
  }

  let rows = [];
  if (isBackendMode()) {
    try {
      rows = await apiRequest("/api/quiz/history");
    } catch {
      rows = [];
    }
  } else {
    rows = readJson(STORAGE_KEYS.DEMO_QUIZZES, []).filter((q) => q.user_id === currentUser.id);
  }

  if (!rows.length) {
    el.textContent = "No quiz attempts recorded yet.";
    return;
  }

  el.innerHTML = rows
    .slice(0, 6)
    .map(
      (r) =>
        `<div>• Score: <strong>${r.score}/${r.total_questions}</strong> (${new Date(
          r.completed_at
        ).toLocaleString()})</div>`
    )
    .join("");
}

async function loadAdminDashboard() {
  let data;
  if (isBackendMode()) {
    try {
      data = await apiRequest("/api/admin/stats");
    } catch (err) {
      return showAlert(err.message);
    }
  } else {
    const users = readJson(STORAGE_KEYS.DEMO_USERS, []);
    const analyses = readJson(STORAGE_KEYS.DEMO_ANALYSES, []);
    data = {
      total_users: users.length,
      total_analyses: analyses.length,
      phishing_count: analyses.filter((a) => a.classification === "Phishing").length,
      high_risk_count: analyses.filter((a) => a.risk_level === "High").length,
      recent_activity: analyses.slice(0, 10),
      model_info: {
        status: "client_heuristic_demo",
        message: "Running in standalone browser demo mode. Connect FastAPI backend to inspect Scikit-learn metrics.",
      },
    };
  }

  document.getElementById("admin-users").textContent = data.total_users;
  document.getElementById("admin-analyses").textContent = data.total_analyses;
  document.getElementById("admin-phishing").textContent = data.phishing_count;
  document.getElementById("admin-high").textContent = data.high_risk_count;

  const m = data.model_info || {};
  document.getElementById("admin-model-card").innerHTML = `
    <h3>ML Model Diagnostics</h3>
    <p class="muted mt-sm">Status: <code>${escapeHtml(m.status || "unknown")}</code></p>
    ${
      m.metrics
        ? `<p class="muted mt-sm">Algorithm: ${escapeHtml(m.algorithm)} | Accuracy: <strong>${(
            m.metrics.accuracy * 100
          ).toFixed(1)}%</strong> | Precision: <strong>${(m.metrics.precision * 100).toFixed(
            1
          )}%</strong> | Recall: <strong>${(m.metrics.recall * 100).toFixed(
            1
          )}%</strong> | F1: <strong>${(m.metrics.f1_score * 100).toFixed(1)}%</strong></p>`
        : `<p class="muted mt-sm">${escapeHtml(m.message || "")}</p>`
    }
  `;

  const actCard = document.getElementById("admin-activity-card");
  if (!data.recent_activity.length) {
    actCard.innerHTML = `<h3>Recent System Activity</h3><p class="muted mt-sm">No activity yet.</p>`;
  } else {
    actCard.innerHTML = `
      <h3>Recent System Activity</h3>
      <table class="mt-sm">
        <thead>
          <tr><th>User</th><th>Sender</th><th>Subject</th><th>Verdict</th><th>Risk</th></tr>
        </thead>
        <tbody>
          ${data.recent_activity
            .map(
              (a) => `
            <tr>
              <td>${escapeHtml(a.user_email || "user")}</td>
              <td>${escapeHtml(a.sender)}</td>
              <td>${escapeHtml(a.subject)}</td>
              <td>${escapeHtml(a.classification)}</td>
              <td><span class="risk-badge risk-${escapeHtml(a.risk_level)}">${escapeHtml(a.risk_level)}</span></td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>
    `;
  }
}

/* ------------------------- Event Bindings ------------------------- */

document.addEventListener("DOMContentLoaded", async () => {
  // Restore user session
  const savedUser = readJson(STORAGE_KEYS.USER, null);
  if (savedUser) {
    if (isBackendMode() && localStorage.getItem(STORAGE_KEYS.TOKEN)) {
      try {
        currentUser = await apiRequest("/api/auth/me");
        writeJson(STORAGE_KEYS.USER, currentUser);
      } catch {
        currentUser = null;
      }
    } else if (!isBackendMode()) {
      currentUser = savedUser;
    }
  }
  syncAuthUI();

  // Sidebar & Nav clicks
  document.querySelectorAll("[data-nav]").forEach((el) => {
    el.addEventListener("click", () => navigate(el.dataset.nav));
  });

  document.getElementById("menu-toggle").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });

  document.getElementById("hero-cta-btn").addEventListener("click", () => {
    navigate(currentUser ? "analyze" : "register");
  });

  // Backend Settings Drawer
  document.getElementById("backend-url-input").value = getBackendUrl();
  document.getElementById("toggle-backend-panel").addEventListener("click", () => {
    document.getElementById("backend-panel").classList.toggle("hidden");
  });

  document.getElementById("save-backend-btn").addEventListener("click", async () => {
    const val = document.getElementById("backend-url-input").value.trim().replace(/\/+$/, "");
    if (!val) return showAlert("Enter a valid backend URL or click 'Use Demo Mode'.");
    localStorage.setItem(STORAGE_KEYS.BACKEND_URL, val);
    localStorage.removeItem(STORAGE_KEYS.TOKEN);
    localStorage.removeItem(STORAGE_KEYS.USER);
    currentUser = null;
    syncAuthUI();
    showAlert("Backend URL saved. Please log in or register on your connected server.", "success");
    navigate("login");
  });

  document.getElementById("clear-backend-btn").addEventListener("click", () => {
    localStorage.removeItem(STORAGE_KEYS.BACKEND_URL);
    localStorage.removeItem(STORAGE_KEYS.TOKEN);
    localStorage.removeItem(STORAGE_KEYS.USER);
    currentUser = null;
    document.getElementById("backend-url-input").value = "";
    syncAuthUI();
    showAlert("Switched to standalone client-side demo mode.", "success");
    navigate("home");
  });

  // Register
  document.getElementById("register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = document.getElementById("reg-name").value.trim();
    const email = document.getElementById("reg-email").value.trim().toLowerCase();
    const password = document.getElementById("reg-password").value;

    if (isBackendMode()) {
      try {
        const res = await apiRequest("/api/auth/register", {
          method: "POST",
          body: JSON.stringify({ name, email, password }),
        });
        localStorage.setItem(STORAGE_KEYS.TOKEN, res.access_token);
        writeJson(STORAGE_KEYS.USER, res.user);
        currentUser = res.user;
      } catch (err) {
        return showAlert(err.message);
      }
    } else {
      const users = readJson(STORAGE_KEYS.DEMO_USERS, []);
      if (users.some((u) => u.email === email)) {
        return showAlert("An account with this email already exists.");
      }
      const passwordHash = await sha256Hex(password);
      const newUser = {
        id: Date.now(),
        name,
        email,
        passwordHash,
        role: users.length === 0 ? "admin" : "user",
        created_at: new Date().toISOString(),
      };
      users.push(newUser);
      writeJson(STORAGE_KEYS.DEMO_USERS, users);
      currentUser = { id: newUser.id, name: newUser.name, email: newUser.email, role: newUser.role };
      writeJson(STORAGE_KEYS.USER, currentUser);
    }

    syncAuthUI();
    showAlert("Account created successfully!", "success");
    navigate("dashboard");
  });

  // Login
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = document.getElementById("login-email").value.trim().toLowerCase();
    const password = document.getElementById("login-password").value;

    if (isBackendMode()) {
      try {
        const res = await apiRequest("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ email, password }),
        });
        localStorage.setItem(STORAGE_KEYS.TOKEN, res.access_token);
        writeJson(STORAGE_KEYS.USER, res.user);
        currentUser = res.user;
      } catch (err) {
        return showAlert(err.message);
      }
    } else {
      const users = readJson(STORAGE_KEYS.DEMO_USERS, []);
      const passwordHash = await sha256Hex(password);
      const found = users.find((u) => u.email === email && u.passwordHash === passwordHash);
      if (!found) return showAlert("Invalid email or password.");
      currentUser = { id: found.id, name: found.name, email: found.email, role: found.role };
      writeJson(STORAGE_KEYS.USER, currentUser);
    }

    syncAuthUI();
    showAlert("Logged in successfully.", "success");
    navigate("dashboard");
  });

  // Logout
  document.getElementById("logout-btn").addEventListener("click", () => {
    localStorage.removeItem(STORAGE_KEYS.TOKEN);
    localStorage.removeItem(STORAGE_KEYS.USER);
    currentUser = null;
    syncAuthUI();
    navigate("login");
  });

  // Sample email loaders
  document.getElementById("load-phish-sample").addEventListener("click", () => {
    document.getElementById("email-sender").value = "PayPal Security <alert@paypa1-support.xyz>";
    document.getElementById("email-subject").value = "URGENT: Your PayPal account has been suspended!";
    document.getElementById("email-content").value =
      "Dear Customer, Unusual sign-in detected. Verify your password immediately within 24 hours or your funds will be locked: http://198.51.100.42/paypal-login/verify";
  });

  document.getElementById("load-legit-sample").addEventListener("click", () => {
    document.getElementById("email-sender").value = "prof.sharma@university.edu";
    document.getElementById("email-subject").value = "CS401 Project Report Submission Guidelines";
    document.getElementById("email-content").value =
      "Hello students, Please submit your final year project report PDF on the university portal before Friday 5:00 PM. Feel free to ask questions during lab hours.";
  });

  // Analyze Email Form
  document.getElementById("analyze-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const sender = document.getElementById("email-sender").value.trim();
    const subject = document.getElementById("email-subject").value.trim();
    const content = document.getElementById("email-content").value.trim();

    let result;
    if (isBackendMode()) {
      try {
        result = await apiRequest("/api/analysis/analyze", {
          method: "POST",
          body: JSON.stringify({ sender, subject, content }),
        });
      } catch (err) {
        return showAlert(err.message);
      }
    } else {
      result = runHeuristicAnalysisLocal(sender, subject, content);
      const list = readJson(STORAGE_KEYS.DEMO_ANALYSES, []);
      list.unshift(result);
      writeJson(STORAGE_KEYS.DEMO_ANALYSES, list);
    }

    navigate("result", result);
  });

  // Quick URL Checker
  document.getElementById("url-check-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = document.getElementById("single-url-input").value.trim();
    let res;
    if (isBackendMode()) {
      try {
        res = await apiRequest("/api/analysis/check-url", {
          method: "POST",
          body: JSON.stringify({ url }),
        });
      } catch (err) {
        return showAlert(err.message);
      }
    } else {
      res = inspectUrlLocal(url);
    }

    const box = document.getElementById("single-url-result");
    box.classList.remove("hidden");
    box.innerHTML = `
      <div class="quiz-question">
        <span class="risk-badge ${res.is_suspicious ? "risk-High" : "risk-Low"}">
          ${res.is_suspicious ? "Suspicious URL" : "No Static Red Flags"}
        </span>
        <div class="mt-sm muted">Domain: <strong>${escapeHtml(res.domain)}</strong></div>
        <div class="muted mt-sm">${escapeHtml(res.reputation_note)}</div>
        ${
          res.flags?.length
            ? `<ul class="clean-list mt-sm">${res.flags.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul>`
            : ""
        }
      </div>
    `;
  });

  // Quiz Submission
  document.getElementById("quiz-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const answers = {};
    QUIZ_BANK.forEach((q) => {
      const checked = document.querySelector(`input[name="q_${q.id}"]:checked`);
      answers[q.id] = checked ? Number(checked.value) : -1;
    });

    let result;
    if (isBackendMode() && currentUser) {
      try {
        result = await apiRequest("/api/quiz/submit", {
          method: "POST",
          body: JSON.stringify({ answers }),
        });
      } catch (err) {
        return showAlert(err.message);
      }
    } else {
      let score = 0;
      const feedback = QUIZ_BANK.map((q) => {
        const selected = answers[q.id];
        const isCorrect = selected === q.correctIndex;
        if (isCorrect) score += 1;
        return {
          question_id: q.id,
          question: q.question,
          is_correct: isCorrect,
          explanation: q.explanation,
        };
      });

      result = {
        score,
        total_questions: QUIZ_BANK.length,
        percentage: Math.round((score / QUIZ_BANK.length) * 100),
        feedback,
        completed_at: new Date().toISOString(),
      };

      if (currentUser) {
        const qList = readJson(STORAGE_KEYS.DEMO_QUIZZES, []);
        qList.unshift({
          id: Date.now(),
          user_id: currentUser.id,
          score,
          total_questions: QUIZ_BANK.length,
          completed_at: result.completed_at,
        });
        writeJson(STORAGE_KEYS.DEMO_QUIZZES, qList);
      }
    }

    const badge = document.getElementById("quiz-score-badge");
    badge.textContent = `Score: ${result.score}/${result.total_questions} (${result.percentage}%)`;
    badge.classList.remove("hidden");

    const fb = document.getElementById("quiz-feedback");
    fb.classList.remove("hidden");
    fb.innerHTML = result.feedback
      .map(
        (f, i) => `
      <div class="alert ${f.is_correct ? "alert-success" : "alert-error"}">
        <strong>Q${i + 1}: ${f.is_correct ? "Correct" : "Incorrect"}</strong> — ${escapeHtml(f.explanation)}
      </div>`
      )
      .join("");

    await renderQuizHistory();
  });

  navigate("home");
});
