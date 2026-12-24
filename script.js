// ==========================================
// CYBERNEX 2.0 - COMPLETE JAVASCRIPT
// LOGIN + SECURITY DASHBOARD
// ==========================================

// BACKEND CONFIGURATION
const API_URL = "http://127.0.0.1:8000";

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

    sessionStorage.setItem(
        "cybernex_token",
        authToken
    );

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
    type: type,
    target: target,
    result: result,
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

            <p><strong>Domain:</strong>
            ${escapeHTML(data.domain)}</p>

            <p><strong>TLS Version:</strong>
            ${escapeHTML(data.tls_version)}</p>

            <p><strong>Certificate Status:</strong>
            ${escapeHTML(data.certificate_status)}</p>

            <p><strong>Certificate Valid:</strong>
            ${data.certificate_valid ? "Yes" : "No"}</p>

            <p><strong>Hostname Valid:</strong>
            ${data.hostname_valid ? "Yes" : "No"}</p>

            <p><strong>Issuer:</strong>
            ${escapeHTML(data.issuer)}</p>

            <p><strong>Subject:</strong>
            ${escapeHTML(data.subject)}</p>

            <p><strong>Issued At:</strong>
            ${escapeHTML(data.issued_at)}</p>

            <p><strong>Expires At:</strong>
            ${escapeHTML(data.expires_at)}</p>

            <p><strong>Days Remaining:</strong>
            ${escapeHTML(data.days_remaining)}</p>

            <p><strong>Checked IP:</strong>
            ${escapeHTML(data.checked_ip)}</p>

        </div>
    `;

    saveHistory(
        "TLS Check",
        domain,
        data.certificate_status
    );

} catch (error) {

    result.innerHTML =
        `<p>${escapeHTML(error.message)}</p>`;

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

    if (!["http:", "https:"].includes(url.protocol)) {
        throw new Error("Only HTTP and HTTPS URLs are supported.");
    }

    const hostname = url.hostname;

    const warnings = [];

    if (url.protocol !== "https:") {
        warnings.push("Website does not use HTTPS.");
    }

    if (url.username || url.password) {
        warnings.push("URL contains embedded login credentials.");
    }

    if (hostname.includes("-")) {
        warnings.push("Hostname contains hyphens.");
    }

    if (hostname.split(".").length > 4) {
        warnings.push("Hostname contains many subdomains.");
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
        warnings.push("URL uses an IP address instead of a domain.");
    }

    if (input.length > 100) {
        warnings.push("URL is unusually long.");
    }

    const status = warnings.length
        ? "Suspicious patterns detected"
        : "No basic suspicious patterns detected";

    result.innerHTML = `
        <div class="result">

            <h2>${escapeHTML(status)}</h2>

            <p><strong>Hostname:</strong>
            ${escapeHTML(hostname)}</p>

            ${
                warnings.length
                ? warnings.map(warning =>
                    `<p>⚠ ${escapeHTML(warning)}</p>`
                ).join("")
                : "<p>No basic warning patterns found.</p>"
            }

            <p class="muted">
                This is a basic heuristic check, not a guarantee
                that the URL is safe or malicious.
            </p>

        </div>
    `;

    saveHistory(
        "Phishing Check",
        input,
        status
    );

} catch (error) {

    result.innerHTML =
        `<p>${escapeHTML(error.message || "Invalid URL")}</p>`;

}

}

// ==========================================
// IP INTELLIGENCE
// ==========================================

async function checkIP() {

requireActiveLogin();

const ip = document.getElementById("ipAddress")
    .value.trim();

const result = document.getElementById("ipResult");

if (!ip) {
    result.innerHTML = "<p>Enter a public IP address.</p>";
    return;
}

result.innerHTML = "<p>Looking up IP information...</p>";

try {

    const response = await fetch(
        `https://ipwho.is/${encodeURIComponent(ip)}`
    );

    const data = await response.json();

    if (!response.ok || data.success === false) {
        throw new Error(data.message || "IP lookup failed");
    }

    result.innerHTML = `
        <div class="result">

            <h2>IP Intelligence Results</h2>

            <p><strong>IP:</strong>
            ${escapeHTML(data.ip)}</p>

            <p><strong>Type:</strong>
            ${escapeHTML(data.type)}</p>

            <p><strong>Country:</strong>
            ${escapeHTML(data.country)}</p>

            <p><strong>Region:</strong>
            ${escapeHTML(data.region)}</p>

            <p><strong>City:</strong>
            ${escapeHTML(data.city)}</p>

            <p><strong>ISP:</strong>
            ${escapeHTML(data.connection?.isp)}</p>

            <p><strong>Organization:</strong>
            ${escapeHTML(data.connection?.org)}</p>

        </div>
    `;

    saveHistory(
        "IP Intelligence",
        ip,
        data.country || "Lookup completed"
    );

} catch (error) {

    result.innerHTML =
        `<p>${escapeHTML(error.message)}</p>`;

}

}

// ==========================================
// PASSWORD STRENGTH CHECKER
// ==========================================

function checkPassword() {

requireActiveLogin();

const password = document.getElementById("password").value;

const bar = document.getElementById("strengthBar");

const text = document.getElementById("strengthText");

const advice = document.getElementById("passwordAdvice");

let score = 0;

if (password.length >= 8) score++;
if (password.length >= 12) score++;
if (/[A-Z]/.test(password)) score++;
if (/[a-z]/.test(password)) score++;
if (/[0-9]/.test(password)) score++;
if (/[^A-Za-z0-9]/.test(password)) score++;

let strength;

if (!password) {
    strength = "Waiting for input";
    score = 0;
} else if (score <= 2) {
    strength = "Weak";
} else if (score <= 4) {
    strength = "Medium";
} else {
    strength = "Strong";
}

const percentage = Math.round((score / 6) * 100);

bar.style.width = percentage + "%";

text.textContent = strength;

advice.textContent = password
    ? "Use a longer unique password and avoid reused passwords."
    : "Enter a sample password to test.";

if (password) {
    saveHistory(
        "Password Check",
        "Sample password",
        strength
    );
}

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
    result.innerHTML = "<p>Enter a valid domain.</p>";
    return;
}

result.innerHTML = "<p>Searching public certificate records...</p>";

try {

    const response = await fetch(
        `https://crt.sh/?q=${encodeURIComponent("%." + domain)}&output=json`
    );

    if (!response.ok) {
        throw new Error("Certificate search failed");
    }

    const records = await response.json();

    const names = [...new Set(
        records.flatMap(record =>
            record.name_value.split("\n")
        ).map(name => name.trim().toLowerCase())
        .filter(name =>
            name === domain || name.endsWith("." + domain)
        )
    )];

    result.innerHTML = `
        <div class="result">

            <h2>Discovered Subdomains</h2>

            <p>Total found: ${names.length}</p>

            ${
                names.length
                ? names.map(name =>
                    `<p>${escapeHTML(name)}</p>`
                ).join("")
                : "<p>No subdomains found.</p>"
            }

            <p class="muted">
                Public certificate records only.
                Verify authorization before testing discovered hosts.
            </p>

        </div>
    `;

    saveHistory(
        "Subdomain Discovery",
        domain,
        names.length + " names found"
    );

} catch (error) {

    result.innerHTML =
        `<p>${escapeHTML(error.message)}</p>`;

}

}

// ==========================================
// SECURITY ASSISTANT
// ==========================================

function askAssistant() {

requireActiveLogin();

const question = document.getElementById("question")
    .value.trim().toLowerCase();

const answer = document.getElementById("answer");

let response;

if (!question) {
    response = "Please enter a question.";
}

else if (question.includes("password")) {
    response =
        "Use long, unique passwords and enable multi-factor authentication.";
}

else if (
    question.includes("website") ||
    question.includes("tls") ||
    question.includes("ssl")
) {
    response =
        "Use HTTPS, maintain valid TLS certificates, update software and configure secure HTTP headers.";
}

else if (question.includes("phishing")) {
    response =
        "Check the sender, inspect the domain carefully and avoid suspicious links or attachments.";
}

else if (question.includes("network")) {
    response =
        "Use strong Wi-Fi encryption, update router firmware and disable unnecessary services.";
}

else if (question.includes("ip")) {
    response =
        "Public IP information can help identify network providers and approximate geographic location.";
}

else {
    response =
        "Keep your software updated, use strong authentication, back up important data and monitor security alerts.";
}

answer.textContent = response;

}

// ==========================================
// QUICK SCAN
// ==========================================

function quickScan() {

requireActiveLogin();

const target = document.getElementById("quick")
    .value.trim();

if (!target) {
    alert("Enter a domain, URL or IP address.");
    return;
}

if (/^https?:\/\//i.test(target)) {

    document.getElementById("url").value = target;

    document.querySelector(
        'nav button[onclick*="phishing"]'
    ).click();

    checkPhishing();

}

else if (
    /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$/.test(target)
) {

    document.getElementById("domain").value = target;

    document.querySelector(
        'nav button[onclick*="website"]'
    ).click();

    checkWebsite();

}

else {

    document.getElementById("ipAddress").value = target;

    document.querySelector(
        'nav button[onclick*="ip"]'
    ).click();

    checkIP();

}

}

// ==========================================
// APPLICATION STARTUP
// ==========================================

document.addEventListener("DOMContentLoaded", () => {

checkLoginSession();

renderHistory();

});
