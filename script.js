// ==========================================
// CYBERNEX 2.0 - COMPLETE JAVASCRIPT
// AI SECURITY COPILOT 4.0
// LOGIN + SECURITY DASHBOARD
// ==========================================

// BACKEND CONFIGURATION
const API_URL = "https://YOUR-RENDER-BACKEND-URL";

// ==========================================
// AUTHENTICATION SYSTEM
// ==========================================

let authToken = sessionStorage.getItem("cybernex_token");

function getTokenExpiry(token) {
    try {
        const encoded = token.split(".")[0];
        const decoded = atob(
            encoded.replace(/-/g, "+").replace(/_/g, "/")
        );
        return JSON.parse(decoded).exp || 0;
    } catch {
        return 0;
    }
}

function checkLoginSession() {
    const loginScreen = document.getElementById("loginScreen");
    const appShell = document.getElementById("appShell");

    if (
        authToken &&
        getTokenExpiry(authToken) > Date.now() / 1000
    ) {
        loginScreen.hidden = true;
        appShell.hidden = false;
        renderHistory();
    } else {
        sessionStorage.removeItem("cybernex_token");
        authToken = null;

        loginScreen.hidden = false;
        appShell.hidden = true;
    }
}

async function login(event) {
    event.preventDefault();

    const code = document.getElementById("accessCode").value;
    const message = document.getElementById("loginMessage");

    message.textContent = "Verifying access code...";

    try {
        const response = await fetch(`${API_URL}/api/login`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                access_code: code
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Incorrect access code");
        }

        authToken = data.access_token;

        sessionStorage.setItem("cybernex_token", authToken);

        document.getElementById("accessCode").value = "";
        message.textContent = "";

        checkLoginSession();

    } catch (error) {
        message.textContent = error.message;
    }
}

function logout() {
    sessionStorage.removeItem("cybernex_token");

    authToken = null;

    document.getElementById("appShell").hidden = true;
    document.getElementById("loginScreen").hidden = false;

    document.getElementById("accessCode").value = "";
    document.getElementById("loginMessage").textContent = "";
}

function requireActiveLogin() {
    if (
        !authToken ||
        getTokenExpiry(authToken) <= Date.now() / 1000
    ) {
        logout();
        throw new Error("Your session expired. Please log in again.");
    }
}

// ==========================================
// GENERAL FUNCTIONS
// ==========================================

const HISTORY_KEY = "cybernex_history";

let historyData = [];

try {
    historyData = JSON.parse(
        localStorage.getItem(HISTORY_KEY) || "[]"
    );

    if (!Array.isArray(historyData)) {
        historyData = [];
    }
} catch {
    historyData = [];
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

function validDomain(domain) {
    const pattern =
        /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

    return pattern.test(domain);
}

function showPage(page, button) {
    requireActiveLogin();

    document.querySelectorAll(".page").forEach(section => {
        section.classList.remove("active");
    });

    const selected = document.getElementById(page);

    if (selected) {
        selected.classList.add("active");
    }

    document.querySelectorAll("nav button").forEach(btn => {
        btn.classList.remove("active");
    });

    if (button) {
        button.classList.add("active");
    }
}

function saveHistory(type, target, result) {
    historyData.unshift({
        type,
        target,
        result,
        date: new Date().toLocaleString()
    });

    historyData = historyData.slice(0, 50);

    localStorage.setItem(
        HISTORY_KEY,
        JSON.stringify(historyData)
    );

    renderHistory();
}

function renderHistory() {
    const total = document.getElementById("total");
    const recent = document.getElementById("recent");
    const historyResult = document.getElementById("historyResult");

    if (total) {
        total.textContent = historyData.length;
    }

    if (recent) {
        recent.innerHTML = historyData.length
            ? historyData.slice(0, 5).map(item => `
                <p>
                    <strong>${escapeHTML(item.type)}</strong> -
                    ${escapeHTML(item.target)}
                    <br>
                    <small>${escapeHTML(item.date)}</small>
                </p>
            `).join("")
            : "No activity yet.";
    }

    if (historyResult) {
        historyResult.innerHTML = historyData.length
            ? historyData.map(item => `
                <div class="result">
                    <strong>${escapeHTML(item.type)}</strong>
                    <p>${escapeHTML(item.target)}</p>
                    <p>${escapeHTML(item.result)}</p>
                    <small>${escapeHTML(item.date)}</small>
                </div>
            `).join("")
            : "<p>No scan history available.</p>";
    }
}

function clearHistory() {
    requireActiveLogin();

    if (!confirm("Are you sure you want to clear scan history?")) {
        return;
    }

    historyData = [];

    localStorage.removeItem(HISTORY_KEY);

    renderHistory();
}

// ==========================================
// WEBSITE TLS CHECKER
// ==========================================

async function checkWebsite() {
    requireActiveLogin();

    const domain = document.getElementById("domain")
        .value.trim().toLowerCase();

    const result = document.getElementById("websiteResult");

    if (!validDomain(domain)) {
        result.innerHTML = "<p>Enter a valid domain name.</p>";
        return;
    }

    result.innerHTML = "<p>Checking TLS certificate...</p>";

    try {
        const response = await fetch(
            `${API_URL}/api/tls?host=${encodeURIComponent(domain)}`,
            {
                headers: {
                    "Authorization": `Bearer ${authToken}`
                }
            }
        );

        const data = await response.json();

        if (response.status === 401) {
            logout();
            throw new Error("Session expired. Please log in again.");
        }

        if (!response.ok) {
            throw new Error(data.detail || "TLS check failed");
        }

        result.innerHTML = `
            <div class="result">
                <h2>TLS Security Results</h2>
                <p><strong>Domain:</strong> ${escapeHTML(data.domain)}</p>
                <p><strong>TLS Version:</strong> ${escapeHTML(data.tls_version)}</p>
                <p><strong>Certificate Status:</strong> ${escapeHTML(data.certificate_status)}</p>
                <p><strong>Certificate Valid:</strong> ${data.certificate_valid ? "Yes" : "No"}</p>
                <p><strong>Hostname Valid:</strong> ${data.hostname_valid ? "Yes" : "No"}</p>
                <p><strong>Issuer:</strong> ${escapeHTML(data.issuer)}</p>
                <p><strong>Subject:</strong> ${escapeHTML(data.subject)}</p>
                <p><strong>Issued At:</strong> ${escapeHTML(data.issued_at)}</p>
                <p><strong>Expires At:</strong> ${escapeHTML(data.expires_at)}</p>
                <p><strong>Days Remaining:</strong> ${escapeHTML(data.days_remaining)}</p>
                <p><strong>Checked IP:</strong> ${escapeHTML(data.checked_ip)}</p>
            </div>
        `;

        saveHistory("TLS Check", domain, data.certificate_status);

    } catch (error) {
        result.innerHTML = `<p>${escapeHTML(error.message)}</p>`;
    }
}

// ==========================================
// PHISHING DETECTOR
// ==========================================

function checkPhishing() {
    requireActiveLogin();

    const input = document.getElementById("url").value.trim();
    const result = document.getElementById("phishingResult");

    if (!input) {
        result.innerHTML = "<p>Enter a URL.</p>";
        return;
    }

    try {
        const url = new URL(
            /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(input)
                ? input
                : "https://" + input
        );

        if (!
