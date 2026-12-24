// ======================================
// CYBERNEX 2.0 CONFIGURATION
// ======================================

const API_URL = "http://127.0.0.1:8000";

let historyData = JSON.parse(
localStorage.getItem("cybernex_history") || "[]"
);

// ======================================
// NAVIGATION
// ======================================

function showPage(id, button) {

document.querySelectorAll(".page").forEach(page => {
    page.classList.remove("active");
});

document.getElementById(id).classList.add("active");

document.querySelectorAll("nav button").forEach(btn => {
    btn.classList.remove("active");
});

button.classList.add("active");

}

// ======================================
// HISTORY MANAGEMENT
// ======================================

function saveHistory(type, target) {

historyData.unshift({
    type: type,
    target: target,
    time: new Date().toLocaleString()
});

historyData = historyData.slice(0, 50);

localStorage.setItem(
    "cybernex_history",
    JSON.stringify(historyData)
);

renderHistory();

}

function renderHistory() {

document.getElementById("total").textContent =
    historyData.length;

let html = historyData.map(item => `
    <div class="row">
        <span>${escapeHTML(item.target)}</span>
        <span class="muted">${escapeHTML(item.type)}</span>
    </div>
`).join("");

document.getElementById("historyResult").innerHTML =
    html || "No activity yet.";

document.getElementById("recent").innerHTML =
    html.slice(0, 1500) || "No activity yet.";

}

// ======================================
// HTML SECURITY
// ======================================

function escapeHTML(value) {

return String(value ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
}[c]));

}

// ======================================
// DOMAIN VALIDATION
// ======================================

function validDomain(domain) {

return /^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(domain);

}

// ======================================
// WEBSITE CHECKER + TLS SCANNER
// ======================================

async function checkWebsite() {

const domain = document.getElementById("domain").value.trim();

const output = document.getElementById("websiteResult");

if (!validDomain(domain)) {

    output.innerHTML =
        "<p class='bad'>Enter a valid domain name.</p>";

    return;
}

output.innerHTML = `
    <div class="result">
        Connecting to CYBERNEX Security API...
    </div>
`;

try {

    const response = await fetch(
        `${API_URL}/api/tls?host=${encodeURIComponent(domain)}`
    );

    const data = await response.json();

    if (!response.ok) {

        throw new Error(
            data.detail || "TLS inspection failed"
        );
    }

    output.innerHTML = `

        <div class="result">

            <h2 class="good">
                TLS Inspection Completed
            </h2>

            <div class="row">
                <span>Domain</span>
                <span>${escapeHTML(data.domain)}</span>
            </div>

            <div class="row">
                <span>TLS Version</span>
                <span>${escapeHTML(data.tls_version)}</span>
            </div>

            <div class="row">
                <span>Certificate Status</span>
                <span class="${data.certificate_valid ? 'good' : 'bad'}">
                    ${escapeHTML(data.certificate_status)}
                </span>
            </div>

            <div class="row">
                <span>Certificate Valid</span>
                <span>${data.certificate_valid ? 'Yes' : 'No'}</span>
            </div>

            <div class="row">
                <span>Hostname Valid</span>
                <span>${data.hostname_valid ? 'Yes' : 'No'}</span>
            </div>

            <div class="row">
                <span>Certificate Issuer</span>
                <span>${escapeHTML(data.issuer)}</span>
            </div>

            <div class="row">
                <span>Subject</span>
                <span>${escapeHTML(data.subject)}</span>
            </div>

            <div class="row">
                <span>Issued At</span>
                <span>${escapeHTML(data.issued_at)}</span>
            </div>

            <div class="row">
                <span>Expires At</span>
                <span>${escapeHTML(data.expires_at)}</span>
            </div>

            <div class="row">
                <span>Days Remaining</span>
                <span>${data.days_remaining}</span>
            </div>

            <div class="row">
                <span>Checked IP</span>
                <span>${escapeHTML(data.checked_ip)}</span>
            </div>

            <h3 class="good">
                CYBERNEX TLS Report
            </h3>

        </div>
    `;

    saveHistory("TLS Security Check", domain);

} catch (error) {

    output.innerHTML = `
        <div class="result">
            <h3 class="bad">Scan Failed</h3>
            <p>${escapeHTML(error.message)}</p>
            <p class="muted">
                Check that your FastAPI backend is running.
            </p>
        </div>
    `;
}

}

// ======================================
// PHISHING DETECTOR
// ======================================

function checkPhishing() {

const input = document.getElementById("url").value.trim();

const output = document.getElementById("phishingResult");

let url;

try {

    url = new URL(
        input.includes("://") ? input : "https://" + input
    );

} catch {

    output.innerHTML =
        "<p class='bad'>Invalid URL.</p>";

    return;
}

if (!["http:", "https:"].includes(url.protocol)) {

    output.innerHTML =
        "<p class='bad'>Only HTTP and HTTPS URLs are supported.</p>";

    return;
}

const checks = [

    {
        name: "HTTPS Connection",
        safe: url.protocol === "https:"
    },

    {
        name: "IP Hostname",
        safe: !/^(\d{1,3}\.){3}\d{1,3}$/.test(url.hostname)
    },

    {
        name: "URL Length",
        safe: input.length < 120
    },

    {
        name: "Suspicious Characters",
        safe: !url.hostname.includes("@") &&
            !url.hostname.toLowerCase().includes("xn--")
    }

];

const warnings = checks.filter(c => !c.safe).length;

output.innerHTML = `

    <div class="result">

        <h2 class="${warnings ? 'warn' : 'good'}">
            ${warnings} Warning Sign(s)
        </h2>

        ${checks.map(c => `

            <div class="row">

                <span>${c.name}</span>

                <span class="${c.safe ? 'good' : 'warn'}">
                    ${c.safe ? 'Passed' : 'Warning'}
                </span>

            </div>

        `).join("")}

        <p class="muted">
            This is a basic heuristic check.
            It cannot guarantee that a website is safe.
        </p>

    </div>
`;

saveHistory("URL Review", url.href);

}

// ======================================
// IP INTELLIGENCE
// ======================================

async function checkIP() {

const ip = document.getElementById("ipAddress").value.trim();

const output = document.getElementById("ipResult");

if (!ip) {

    output.innerHTML =
        "<p class='bad'>Enter an IP address.</p>";

    return;
}

output.innerHTML = "Retrieving IP information...";

try {

    const response = await fetch(
        "https://ipwho.is/" + encodeURIComponent(ip)
    );

    const data = await response.json();

    if (!response.ok || !data.success) {

        throw new Error("IP lookup failed");
    }

    const details = {

        IP: data.ip,

        Country: data.country,

        Region: data.region,

        City: data.city,

        ISP: data.connection?.isp,

        Organisation: data.connection?.org,

        Timezone: data.timezone?.id

    };

    output.innerHTML = `

        <div class="result">

            <h2>IP Intelligence Report</h2>

            ${Object.entries(details).map(([key, value]) => `

                <div class="row">

                    <span>${escapeHTML(key)}</span>

                    <span>${escapeHTML(value || "Unknown")}</span>

                </div>

            `).join("")}

        </div>
    `;

    saveHistory("IP Lookup", ip);

} catch (error) {

    output.innerHTML =
        "<p class='bad'>IP lookup failed.</p>";

}

}

// ======================================
// PASSWORD STRENGTH CHECKER
// ======================================

function checkPassword() {

const password = document.getElementById("password").value;

if (!password) {

    document.getElementById("strengthText").textContent =
        "Enter a sample password";

    return;
}

let score = 0;

if (password.length >= 12) score++;

if (password.length >= 16) score++;

if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score++;

if (/[0-9]/.test(password)) score++;

if (/[^A-Za-z0-9]/.test(password)) score++;

const levels = [
    "Very Weak",
    "Weak",
    "Fair",
    "Good",
    "Strong",
    "Very Strong"
];

document.getElementById("strengthText").textContent =
    levels[score];

document.getElementById("strengthBar").style.width =
    (score / 5 * 100) + "%";

document.getElementById("passwordAdvice").textContent =

    password.length < 12
        ? "Use at least 12 characters."
        : "Use unique passwords for every account.";

}

// ======================================
// SUBDOMAIN DISCOVERY
// ======================================

async function findSubdomains() {

const domain = document.getElementById("subdomainInput").value.trim();

const output = document.getElementById("subdomainResult");

if (!validDomain(domain)) {

    output.innerHTML =
        "<p class='bad'>Enter a valid domain.</p>";

    return;
}

output.innerHTML =
    "Searching public certificate records...";

try {

    const response = await fetch(
        "https://crt.sh/?q=%25." +
        encodeURIComponent(domain) +
        "&output=json"
    );

    if (!response.ok) {

        throw new Error("Certificate lookup unavailable");
    }

    const data = await response.json();

    const names = [...new Set(

        data.flatMap(item =>

            (item.name_value || "").split("\n")

        ).map(name => name.trim().replace(/^\*\./, ""))

        .filter(name =>

            name === domain ||
            name.endsWith("." + domain)

        )

    )].sort();

    output.innerHTML = `

        <div class="result">

            <h2>${names.length} Hostnames Found</h2>

            ${names.length

                ? names.map(name => `

                    <div class="row">
                        ${escapeHTML(name)}
                    </div>

                `).join("")

                : "No records found."

            }

        </div>
    `;

    saveHistory("Subdomain Discovery", domain);

} catch (error) {

    output.innerHTML =
        "<p class='bad'>Public certificate lookup unavailable.</p>";

}

}

// ======================================
// CYBERNEX SECURITY ASSISTANT
// ======================================

function askAssistant() {

const question = document.getElementById("question")
    .value.toLowerCase();

const answerBox = document.getElementById("answer");

if (!question.trim()) {

    answerBox.textContent =
        "Please enter a cybersecurity question.";

    return;
}

let answer =

    "Keep your software updated, use unique passwords, enable MFA and avoid unexpected links.";

if (question.includes("phishing")) {

    answer =
        "Avoid unexpected links. Check the exact domain name. Never enter passwords through suspicious messages.";

}

else if (question.includes("password")) {

    answer =
        "Use unique passwords of at least 12-16 characters. Use a password manager and enable multi-factor authentication.";

}

else if (question.includes("website")) {

    answer =
        "Use HTTPS, update website software, enable MFA for administrators, create backups and monitor access logs.";

}

else if (
    question.includes("https") ||
    question.includes("ssl")
) {

    answer =
        "HTTPS encrypts communication between your browser and website. However, HTTPS alone does not prove a website is trustworthy.";

}

else if (
    question.includes("mfa") ||
    question.includes("2fa")
) {

    answer =
        "Enable multi-factor authentication. Authenticator apps and passkeys are good options where supported.";

}

answerBox.textContent = answer;

}

// ======================================
// QUICK ANALYSIS
// ======================================

function quickScan() {

const value = document.getElementById("quick").value.trim();

if (!value) {

    alert("Enter a domain, URL or IP address.");

    return;
}

if (value.includes("://")) {

    document.getElementById("url").value = value;

    document.querySelectorAll("nav button")[2].click();

    checkPhishing();

}

else if (validDomain(value)) {

    document.getElementById("domain").value = value;

    document.querySelectorAll("nav button")[1].click();

    checkWebsite();

}

else {

    document.getElementById("ipAddress").value = value;

    document.querySelectorAll("nav button")[3].click();

    checkIP();

}

}

// ======================================
// CLEAR HISTORY
// ======================================

function clearHistory() {

if (confirm("Clear all saved history?")) {

    historyData = [];

    localStorage.removeItem("cybernex_history");

    renderHistory();

}

}

// ======================================
// INITIALIZE DASHBOARD
// ======================================

renderHistory();