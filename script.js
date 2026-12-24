// ==========================================
// CYBERNEX 2.0
// COMPLETE JAVASCRIPT
// LOGIN + SECURITY DASHBOARD + AI
// ==========================================

// ==========================================
// BACKEND CONFIGURATION
// ==========================================

// Replace with your actual Render Public URL.
const API_URL = "https://cybernexh.onrender.com";

const HISTORY_KEY = "cybernex_history";
const TOKEN_KEY = "cybernex_token";

// ==========================================
// AUTHENTICATION
// ==========================================

let authToken = sessionStorage.getItem(TOKEN_KEY);

// Supports CYBERNEX custom tokens and standard JWTs.
function getTokenExpiry(token) {
    try {
        const parts = token.split(".");
        const candidates = parts.length === 3
            ? [parts[1], parts[0]]
            : [parts[0], parts[1]];

        for (const encoded of candidates) {
            if (!encoded) continue;

            try {
                const normalized = encoded
                    .replace(/-/g, "+")
                    .replace(/_/g, "/");

                const decoded = atob(
                    normalized + "=".repeat((4 - normalized.length % 4) % 4)
                );

                const payload = JSON.parse(decoded);

                if (payload.exp) return Number(payload.exp);
            } catch {
                continue;
            }
        }

        return 0;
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
        sessionStorage.removeItem(TOKEN_KEY);
        authToken = null;

        loginScreen.hidden = false;
        appShell.hidden = true;
    }
}

// ==========================================
// LOGIN
// ==========================================

async function login(event) {
    if (event) event.preventDefault();

    const input = document.getElementById("accessCode");
    const message = document.getElementById("loginMessage");
    const button = document.querySelector(
        "#loginScreen button[type='submit']"
    );

    const code = input.value.trim();

    if (!code) {
        message.textContent = "Please enter your access code.";
        return;
    }

    message.textContent = "Connecting to CYBERNEX server...";

    button.disabled = true;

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
            throw new Error(data.detail || "Login failed.");
        }

        if (!data.access_token) {
            throw new Error("Authentication token not received.");
        }

        const newToken = data.access_token;

        if (getTokenExpiry(newToken) <= Date.now() / 1000) {
            throw new Error("Invalid or expired authentication token.");
        }

        authToken = newToken;

        sessionStorage.setItem(TOKEN_KEY, authToken);

        input.value = "";
        message.textContent = "";

        checkLoginSession();

    } catch (error) {
        console.error("Login error:", error);

        message.textContent =
            error.name === "TypeError"
                ? "Cannot connect to backend. Check API URL and CORS."
                : error.message;

    } finally {
        button.disabled = false;
    }
}

// ==========================================
// LOGOUT
// ==========================================

function logout() {
    sessionStorage.removeItem(TOKEN_KEY);

    authToken = null;

    document.getElementById("appShell").hidden = true;
    document.getElementById("loginScreen").hidden = false;

    document.getElementById("accessCode").value = "";
    document.getElementById("loginMessage").textContent = "";
}

// ==========================================
// LOGIN PROTECTION
// ==========================================

function requireActiveLogin() {
    if (
        !authToken ||
        getTokenExpiry(authToken) <= Date.now() / 1000
    ) {
        logout();
        throw new Error("Session expired. Please log in again.");
    }
}

// ==========================================
// API HELPER
// ==========================================

async function apiRequest(endpoint, options = {}) {
    requireActiveLogin();

    const response = await fetch(`${API_URL}${endpoint}`, {
        ...options,
        headers: {
            ...(options.headers || {}),
            "Authorization": `Bearer ${authToken}`
        }
    });

    if (response.status === 401) {
        logout();
        throw new Error("Session expired. Please log in again.");
    }

    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.detail || "Server request failed.");
    }

    return data;
}

// ==========================================
// HISTORY
// ==========================================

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

// ==========================================
// SECURITY HELPERS
// ==========================================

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
    return /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(domain);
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

// ==========================================
// RENDER HISTORY
// ==========================================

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

// ==========================================
// CLEAR HISTORY
// ==========================================

function clearHistory() {
    requireActiveLogin();

    if (!confirm("Clear all scan history?")) return;

    historyData = [];

    localStorage.removeItem(HISTORY_KEY);

    renderHistory();
}

// ==========================================
// PAGE NAVIGATION
// ==========================================

function showPage(page, button) {
    requireActiveLogin();

    document.querySelectorAll(".page").forEach(section => {
        section.classList.remove("active");
    });

    const selected = document.getElementById(page);

    if (!selected) {
        console.error("Page not found:", page);
        return;
    }

    selected.classList.add("active");

    document.querySelectorAll(".sidebar-nav button").forEach(btn => {
        btn.classList.remove("active");
    });

    if (button) {
        button.classList.add("active");
    }
}

// ==========================================
// WEBSITE TLS CHECKER
// ==========================================

async function checkWebsite() {
    const domain = document.getElementById("domain")
        .value.trim().toLowerCase();

    const result = document.getElementById("websiteResult");

    if (!validDomain(domain)) {
        result.textContent = "Enter a valid domain name.";
        return;
    }

    result.textContent = "Checking TLS certificate...";

    try {
        const data = await apiRequest(
            `/api/tls?host=${encodeURIComponent(domain)}`
        );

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
        result.textContent = error.message;
    }
}

// ==========================================
// PHISHING DETECTOR
// ==========================================

async function checkPhishing() {
    const input = document.getElementById("url").value.trim();
    const result = document.getElementById("phishingResult");

    if (!input) {
        result.textContent = "Enter a URL.";
        return;
    }

    let parsedURL;

    try {
        parsedURL = new URL(
            /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(input)
                ? input
                : "https://" + input
        );

        if (!["http:", "https:"].includes(parsedURL.protocol)) {
            throw new Error("Only HTTP and HTTPS URLs are supported.");
        }

    } catch (error) {
        result.textContent = error.message || "Invalid URL.";
        return;
    }

    result.textContent = "Analyzing URL for phishing threats...";

    try {
        const data = await apiRequest("/api/phishing", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                url: parsedURL.href
            })
        });

        result.innerHTML = `
            <div class="result">
                <h2>Phishing Analysis</h2>
                <p><strong>URL:</strong> ${escapeHTML(parsedURL.href)}</p>
                <p><strong>Risk Level:</strong> ${escapeHTML(data.risk_level || data.verdict || "Unknown")}</p>
                <p><strong>Risk Score:</strong> ${escapeHTML(data.risk_score ?? "Unavailable")}</p>
                <p><strong>Details:</strong> ${escapeHTML(data.message || data.analysis || "Analysis completed.")}</p>
            </div>
        `;

        saveHistory(
            "Phishing Check",
            parsedURL.href,
            data.risk_level || data.verdict || "Analysis completed"
        );

    } catch (error) {
        result.textContent = error.message;
    }
}

// ==========================================
// IP INTELLIGENCE
// ==========================================

async function checkIP() {
    requireActiveLogin();

    const ip = document.getElementById("ipAddress").value.trim();
    const result = document.getElementById("ipResult");

    if (!ip) {
        result.textContent = "Enter an IP address.";
        return;
    }

    result.textContent = "Retrieving IP intelligence...";

    try {
        const response = await fetch(
            `https://ipwho.is/${encodeURIComponent(ip)}`
        );

        const data = await response.json();

        if (!data.success) {
            throw new Error(data.message || "IP lookup failed.");
        }

        result.innerHTML = `
            <div class="result">
                <h2>IP Intelligence Results</h2>
                <p><strong>IP:</strong> ${escapeHTML(data.ip)}</p>
                <p><strong>Country:</strong> ${escapeHTML(data.country)}</p>
                <p><strong>Region:</strong> ${escapeHTML(data.region)}</p>
                <p><strong>City:</strong> ${escapeHTML(data.city)}</p>
                <p><strong>ISP:</strong> ${escapeHTML(data.connection?.isp)}</p>
                <p><strong>Organization:</strong> ${escapeHTML(data.connection?.org)}</p>
                <p><strong>Timezone:</strong> ${escapeHTML(data.timezone?.id)}</p>
            </div>
        `;

        saveHistory("IP Lookup", ip, data.country || "Completed");

    } catch (error) {
        result.textContent = error.message;
    }
}

// ==========================================
// PASSWORD STRENGTH CHECKER
// ==========================================

function checkPassword() {
    requireActiveLogin();

    const password = document.getElementById("password").value;

    const strengthText = document.getElementById("strengthText");
    const strengthBar = document.getElementById("strengthBar");
    const advice = document.getElementById("passwordAdvice");

    if (!password) {
        strengthText.textContent = "Waiting for input";
        strengthBar.style.width = "0%";
        advice.textContent = "Enter a sample password.";
        return;
    }

    let score = 0;

    if (password.length >= 8) score++;
    if (password.length >= 12) score++;
    if (/[A-Z]/.test(password)) score++;
    if (/[a-z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;

    let label;
    let percentage;

    if (score <= 2) {
        label = "Weak";
        percentage = 25;
    } else if (score <= 4) {
        label = "Moderate";
        percentage = 60;
    } else {
        label = "Strong";
        percentage = 100;
    }

    strengthText.textContent = label;
    strengthBar.style.width = percentage + "%";

    advice.textContent =
        label === "Strong"
            ? "Good complexity. Use a unique password and a password manager."
            : label === "Moderate"
                ? "Improve length and include more character types."
                : "Use a longer, unique password with varied characters.";

    saveHistory("Password Check", "Sample password", label);
}

// ==========================================
// SUBDOMAIN DISCOVERY
// ==========================================

async function findSubdomains() {
    requireActiveLogin();

    const domain = document.getElementById("subdomainInput")
        .value.trim().toLowerCase();

    const result = document.getElementById("subdomainResult");

    if (!validDomain(domain)) {
        result.textContent = "Enter a valid domain.";
        return;
    }

    result.textContent = "Searching public certificate records...";

    try {
        const response = await fetch(
            `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`
        );

        if (!response.ok) {
            throw new Error("Certificate search is unavailable.");
        }

        const records = await response.json();

        const names = [...new Set(
            records.flatMap(record =>
                record.name_value.split("\n")
            )
            .map(name => name.trim().toLowerCase())
            .filter(name =>
                name.endsWith("." + domain) || name === domain
            )
        )].sort();

        result.innerHTML = names.length
            ? `<div class="result">
                <h2>Discovered Hostnames</h2>
                <p>Total found: ${names.length}</p>
                ${names.map(name =>
                    `<p>${escapeHTML(name)}</p>`
                ).join("")}
              </div>`
            : "<p>No public hostnames found.</p>";

        saveHistory(
            "Subdomain Discovery",
            domain,
            `${names.length} hostnames found`
        );

    } catch (error) {
        result.textContent = error.message;
    }
}

// ==========================================
// CYBERNEX AI ASSISTANT
// ==========================================

let assistantHistory = [];

async function askAssistant() {
    requireActiveLogin();

    const questionInput = document.getElementById("question");
    const answer = document.getElementById("answer");

    const question = questionInput.value.trim();

    if (!question) {
        answer.textContent = "Please enter a question.";
        return;
    }

    answer.textContent = "CYBERNEX AI is analyzing your question...";

    try {
        const data = await apiRequest("/api/assistant", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                message: question,
                history: assistantHistory.slice(-12)
            })
        });

        if (!data.response) {
            throw new Error("No AI response received.");
        }

        assistantHistory.push(
            { role: "user", content: question },
            { role: "assistant", content: data.response }
        );

        assistantHistory = assistantHistory.slice(-12);

        answer.textContent = data.response;

        saveHistory("AI Assistant", question, "Response received");

        questionInput.value = "";

    } catch (error) {
        answer.textContent = "AI Error: " + error.message;
    }
}

// ==========================================
// QUICK SCAN
// ==========================================

function quickScan() {
    requireActiveLogin();

    const input = document.getElementById("quick").value.trim();

    if (!input) {
        alert("Enter a domain, URL or IP address.");
        return;
    }

    if (/^https?:\/\//i.test(input)) {
        showPage("phishing", null);
        document.getElementById("url").value = input;
        checkPhishing();
        return;
    }

    if (/^[\d.]+$/.test(input)) {
        showPage("ip", null);
        document.getElementById("ipAddress").value = input;
        checkIP();
        return;
    }

    const domain = input.replace(/^www\./i, "");

    if (validDomain(domain)) {
        showPage("website", null);
        document.getElementById("domain").value = domain;
        checkWebsite();
        return;
    }

    alert("Enter a valid domain, URL or IP address.");
}

// ==========================================
// APPLICATION STARTUP
// ==========================================

document.addEventListener("DOMContentLoaded", function() {

    checkLoginSession();

    renderHistory();

    console.log("CYBERNEX 2.0 JavaScript initialized.");

});
