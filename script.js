
"use strict";

/* =========================================
   CYBERNEX 2.0
   AUTHENTICATION + SECURITY DASHBOARD
========================================= */

// =========================================
// BACKEND CONFIGURATION
// =========================================

const API_BASE_URL = "http://127.0.0.1:8000";

const API_ENDPOINTS = {
    login: "/api/login",
    website: "/api/tls"
};

let authToken = sessionStorage.getItem("cybernex_token");


// =========================================
// DOM HELPERS
// =========================================

function getElement(id) {
    return document.getElementById(id);
}

function showResult(id, message) {
    const element = getElement(id);

    if (!element) return;

    element.textContent = String(message);
}

function setButtonLoading(button, loading, originalText) {
    if (!button) return;

    button.disabled = loading;
    button.textContent = loading ? "PLEASE WAIT..." : originalText;
}


// =========================================
// BACKEND REQUEST
// =========================================

async function callBackend(endpoint, options = {}) {

    const headers = {
        ...(options.headers || {})
    };

    if (options.body) {
        headers["Content-Type"] = "application/json";
    }

    if (authToken && options.auth !== false) {
        headers.Authorization = `Bearer ${authToken}`;
    }

    let response;

    try {
        response = await fetch(API_BASE_URL + endpoint, {
            method: options.method || "GET",
            headers,
            body: options.body
        });
    } catch (error) {
        throw new Error(
            "Cannot connect to CYBERNEX backend. Check that the FastAPI server is running."
        );
    }

    let data = {};

    try {
        data = await response.json();
    } catch {
        data = {};
    }

    if (!response.ok) {

        if (response.status === 401 && options.auth !== false) {
            logout("Your session expired. Please log in again.");
        }

        throw new Error(
            data.detail || `Server error (${response.status})`
        );
    }

    return data;
}


// =========================================
// LOGIN
// =========================================

async function login(event) {

    event.preventDefault();

    const accessCode = getElement("accessCode").value.trim();
    const button = getElement("loginButton");

    if (!accessCode) {
        showResult("loginMessage", "Enter your access code.");
        return;
    }

    setButtonLoading(button, true, "ACCESS DASHBOARD →");
    showResult("loginMessage", "");

    try {

        const result = await callBackend(
            API_ENDPOINTS.login,
            {
                method: "POST",
                auth: false,
                body: JSON.stringify({
                    access_code: accessCode
                })
            }
        );

        if (!result.access_token || !result.expires_in) {
            throw new Error("Invalid authentication response from server.");
        }

        authToken = result.access_token;

        sessionStorage.setItem("cybernex_token", authToken);

        sessionStorage.setItem(
            "cybernex_expiry",
            String(Date.now() + result.expires_in * 1000)
        );

        getElement("accessCode").value = "";

        openDashboard();

    } catch (error) {

        showResult("loginMessage", error.message);

    } finally {

        setButtonLoading(button, false, "ACCESS DASHBOARD →");
    }
}


// =========================================
// SESSION
// =========================================

function isSessionValid() {

    const expiry = Number(
        sessionStorage.getItem("cybernex_expiry")
    );

    return Boolean(
        authToken &&
        expiry &&
        Date.now() < expiry
    );
}

function openDashboard() {

    const loginScreen = getElement("loginScreen");
    const appShell = getElement("appShell");

    loginScreen.style.display = "none";
    appShell.hidden = false;

    showPage("overview");
    updateDashboard();
}

function logout(message = "You have been logged out.") {

    authToken = null;

    sessionStorage.removeItem("cybernex_token");
    sessionStorage.removeItem("cybernex_expiry");

    getElement("appShell").hidden = true;

    getElement("loginScreen").style.display = "flex";

    showResult("loginMessage", message);
}


// =========================================
// PAGE NAVIGATION
// =========================================

function showPage(pageId) {

    document.querySelectorAll(".page").forEach(page => {
        page.classList.remove("active");
    });

    const selected = getElement(pageId);

    if (!selected) return;

    selected.classList.add("active");

    document.querySelectorAll(".sidebar-nav button").forEach(button => {
        button.classList.toggle(
            "active",
            button.dataset.page === pageId
        );
    });

    if (pageId === "history") {
        updateDashboard();
    }
}


// =========================================
// VALIDATION
// =========================================

function isValidDomain(domain) {

    if (!domain || domain.length > 253) return false;

    const labels = domain.split(".");

    if (labels.length < 2) return false;

    return labels.every(label =>
        label.length > 0 &&
        label.length <= 63 &&
        /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label)
    ) &&
    /^[a-zA-Z]{2,63}$/.test(labels[labels.length - 1]);
}

function isValidIPv4(ip) {

    const parts = ip.split(".");

    return parts.length === 4 &&
        parts.every(part =>
            /^\d{1,3}$/.test(part) &&
            Number(part) >= 0 &&
            Number(part) <= 255
        );
}

function parseWebsite(value) {

    let url;

    try {
        url = new URL(
            value.includes("://") ? value : "https://" + value
        );
    } catch {
        return null;
    }

    if (!["http:", "https:"].includes(url.protocol)) {
        return null;
    }

    if (url.username || url.password) {
        return null;
    }

    if (!isValidDomain(url.hostname)) {
        return null;
    }

    return url;
}


// =========================================
// WEBSITE TLS INSPECTION
// =========================================

async function checkWebsite() {

    const input = getElement("domain");
    const button = getElement("websiteButton");

    const url = parseWebsite(input.value.trim());

    if (!url) {
        showResult(
            "websiteResult",
            "Enter a valid public domain, such as example.com."
        );
        return;
    }

    const domain = url.hostname;

    setButtonLoading(button, true, "START SECURITY SCAN →");

    showResult(
        "websiteResult",
        "Connecting to the CYBERNEX TLS inspection service..."
    );

    try {

        const result = await callBackend(
            API_ENDPOINTS.website +
            "?host=" + encodeURIComponent(domain)
        );

        const report = [
            "CYBERNEX 2.0 - TLS CERTIFICATE REPORT",
            "======================================",
            "",
            `Domain: ${result.domain}`,
            `TLS Version: ${result.tls_version}`,
            `Certificate Status: ${result.certificate_status}`,
            `Certificate Valid: ${result.certificate_valid}`,
            `Hostname Valid: ${result.hostname_valid}`,
            `Issuer: ${result.issuer}`,
            `Subject: ${result.subject}`,
            `Issued At: ${result.issued_at}`,
            `Expires At: ${result.expires_at}`,
            `Days Remaining: ${result.days_remaining}`,
            `Checked IP: ${result.checked_ip}`,
            "",
            "SUBJECT ALTERNATIVE NAMES:",
            ...(result.subject_alt_names || []),
            "",
            "Inspection completed."
        ].join("\n");

        showResult("websiteResult", report);

        saveHistory(
            "TLS Certificate Inspection",
            domain,
            result.certificate_status
        );

    } catch (error) {

        showResult(
            "websiteResult",
            "TLS INSPECTION FAILED\n\n" + error.message
        );

    } finally {

        setButtonLoading(button, false, "START SECURITY SCAN →");
    }
}


// =========================================
// PHISHING DETECTOR
// LOCAL HEURISTIC ANALYSIS
// =========================================

function checkPhishing() {

    const value = getElement("url").value.trim();
    const url = parseWebsite(value);

    if (!url) {
        showResult(
            "phishingResult",
            "Enter a valid public website URL or domain."
        );
        return;
    }

    const hostname = url.hostname.toLowerCase();
    const warnings = [];

    const suspiciousWords = [
        "login",
        "verify",
        "update",
        "account",
        "free",
        "gift",
        "password",
        "wallet",
        "confirm",
        "secure"
    ];

    const matchedWords = suspiciousWords.filter(word =>
        url.href.toLowerCase().includes(word)
    );

    if (url.protocol !== "https:") {
        warnings.push("The URL does not use HTTPS.");
    }

    if (hostname.includes("xn--")) {
        warnings.push("The hostname contains internationalized encoded characters.");
    }

    if (hostname.split(".").length > 4) {
        warnings.push("The hostname has an unusually deep subdomain structure.");
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
        warnings.push("The URL uses an IP address instead of a domain name.");
    }

    if (url.hostname.length > 60) {
        warnings.push("The hostname is unusually long.");
    }

    if (url.href.length > 200) {
        warnings.push("The complete URL is unusually long.");
    }

    if (matchedWords.length) {
        warnings.push(
            "Sensitive keywords detected: " + matchedWords.join(", ")
        );
    }

    const report = [
        "CYBERNEX URL HEURISTIC REPORT",
        "=============================",
        "",
        `URL: ${url.href}`,
        `Domain: ${hostname}`,
        `Protocol: ${url.protocol}`,
        `Warnings: ${warnings.length}`,
        "",
        warnings.length
            ? warnings.map((warning, index) =>
                `${index + 1}. ${warning}`
            ).join("\n")
            : "No basic suspicious patterns detected.",
        "",
        "Assessment: " +
        (warnings.length ? "Review recommended" : "No basic warning signs"),
        "",
        "LIMITATION:",
        "This local heuristic does not check threat intelligence feeds,",
        "malware databases or website content. It cannot certify a URL as safe."
    ].join("\n");

    showResult("phishingResult", report);

    saveHistory(
        "Phishing Heuristic Analysis",
        hostname,
        warnings.length ? "Warnings found" : "No basic warnings"
    );
}


// =========================================
// IP ANALYZER
// FORMAT VALIDATION ONLY
// =========================================

function checkIP() {

    const ip = getElement("ipAddress").value.trim();

    if (!isValidIPv4(ip)) {
        showResult(
            "ipResult",
            "Invalid IPv4 address. Example: 8.8.8.8"
        );
        return;
    }

    const octets = ip.split(".").map(Number);

    let classification = "Public or reserved address; further checks required.";

    if (octets[0] === 10) {
        classification = "Private IPv4 range (10.0.0.0/8).";
    } else if (octets[0] === 127) {
        classification = "Loopback range.";
    } else if (octets[0] === 192 && octets[1] === 168) {
        classification = "Private IPv4 range (192.168.0.0/16).";
    } else if (
        octets[0] === 172 &&
        octets[1] >= 16 &&
        octets[1] <= 31
    ) {
        classification = "Private IPv4 range (172.16.0.0/12).";
    } else if (octets[0] === 169 && octets[1] === 254) {
        classification = "Link-local IPv4 range.";
    }

    showResult(
        "ipResult",
        [
            "CYBERNEX IPv4 FORMAT REPORT",
            "===========================",
            `Address: ${ip}`,
            "Format: Valid IPv4",
            `Basic classification: ${classification}`,
            "",
            "IP geolocation and reputation lookup are not connected."
        ].join("\n")
    );

    saveHistory("IPv4 Validation", ip, "Format valid");
}


// =========================================
// PASSWORD STRENGTH CHECKER
// LOCAL ONLY
// =========================================

function checkPassword() {

    const password = getElement("password").value;

    const bar = getElement("strengthBar");
    const strengthText = getElement("strengthText");
    const advice = getElement("passwordAdvice");

    if (!password) {
        bar.style.width = "0%";
        bar.style.background = "var(--red)";
        strengthText.textContent = "Waiting for input";
        advice.textContent = "Enter a sample password.";
        return;
    }

    let score = 0;
    const suggestions = [];

    if (password.length >= 8) score++;
    else suggestions.push("Use at least 8 characters.");

    if (password.length >= 12) score++;
    else suggestions.push("Consider 12 or more characters.");

    if (/[a-z]/.test(password)) score++;
    else suggestions.push("Add lowercase letters.");

    if (/[A-Z]/.test(password)) score++;
    else suggestions.push("Add uppercase letters.");

    if (/[0-9]/.test(password)) score++;
    else suggestions.push("Add numbers.");

    if (/[^A-Za-z0-9]/.test(password)) score++;
    else suggestions.push("Consider special characters.");

    let strength;
    let color;

    if (score <= 2) {
        strength = "Weak";
        color = "var(--red)";
    } else if (score <= 4) {
        strength = "Moderate";
        color = "var(--yellow)";
    } else {
        strength = "Strong characteristics";
        color = "var(--green)";
    }

    bar.style.width = `${(score / 6) * 100}%`;
    bar.style.background = color;

    strengthText.textContent = `Password: ${strength}`;

    advice.textContent = suggestions.length
        ? suggestions.join(" ")
        : "Good complexity characteristics. Use a unique password or passphrase.";

    // Never send passwords to the server.
    // Never save passwords in history.
}


// =========================================
// SUBDOMAIN DOMAIN VALIDATION
// =========================================

function findSubdomains() {

    const domain = getElement("subdomainInput").value.trim();

    if (!isValidDomain(domain)) {
        showResult(
            "subdomainResult",
            "Enter a valid parent domain, such as example.com."
        );
        return;
    }

    showResult(
        "subdomainResult",
        [
            "DOMAIN FORMAT VALIDATION",
            "=========================",
            `Domain: ${domain}`,
            "Format: Valid",
            "",
            "Automated subdomain enumeration is not implemented",
            "in the current backend. No subdomains have been discovered."
        ].join("\n")
    );
}


// =========================================
// OFFLINE CYBER ASSISTANT
// =========================================

function askAssistant() {

    const question = getElement("question").value.trim();

    if (!question) {
        showResult("answer", "Enter a cybersecurity question.");
        return;
    }

    const q = question.toLowerCase();

    let response =
        "CYBERNEX offline assistant provides basic cybersecurity explanations. Try asking about phishing, passwords, TLS, IP addresses or subdomains.";

    if (q.includes("phishing")) {
        response =
            "Phishing is a social engineering attack that attempts to trick people into revealing sensitive information. Verify domains, avoid unexpected links and use multi-factor authentication.";
    } else if (q.includes("password")) {
        response =
            "Use long, unique passwords or passphrases. Store them in a trusted password manager and enable multi-factor authentication.";
    } else if (q.includes("tls") || q.includes("ssl")) {
        response =
            "TLS protects data exchanged between a client and server. Certificate validation helps verify the server's identity. Use modern TLS configurations.";
    } else if (q.includes("ip")) {
        response =
            "An IP address identifies a network interface. Public IP geolocation is approximate and does not reveal a person's exact location.";
    } else if (q.includes("subdomain")) {
        response =
            "A subdomain is a hostname under a parent domain. Authorized discovery can use DNS records and certificate transparency information.";
    } else if (q.includes("website")) {
        response =
            "Protect websites using HTTPS, secure authentication, input validation, security headers, software updates and reliable backups.";
    }

    showResult("answer", response);

    saveHistory(
        "Offline Assistant",
        question.substring(0, 80),
        "Answered"
    );
}


// =========================================
// HISTORY
// =========================================

function getHistory() {

    try {
        const history = JSON.parse(
            localStorage.getItem("cybernex_history") || "[]"
        );

        return Array.isArray(history) ? history : [];

    } catch {
        return [];
    }
}

function saveHistory(type, target, status) {

    const history = getHistory();

    history.unshift({
        type,
        target,
        status,
        date: new Date().toLocaleString()
    });

    try {
        localStorage.setItem(
            "cybernex_history",
            JSON.stringify(history.slice(0, 50))
        );
    } catch (error) {
        console.error("Could not save history:", error);
    }

    updateDashboard();
}

function clearHistory() {

    const confirmed = window.confirm(
        "Are you sure you want to clear all CYBERNEX activity history?"
    );

    if (!confirmed) return;

    localStorage.removeItem("cybernex_history");

    updateDashboard();
}

function updateDashboard() {

    const history = getHistory();

    const total = getElement("total");
    const recent = getElement("recent");
    const historyResult = getElement("historyResult");

    if (total) {
        total.textContent = history.length;
    }

    if (recent) {

        recent.textContent = history.length
            ? `${history[0].date} | ${history[0].type} | ${history[0].target}`
            : "No activity recorded yet.";
    }

    if (historyResult) {

        historyResult.textContent = history.length
            ? history.map((item, index) =>
                `${index + 1}. ${item.date}\n` +
                `Type: ${item.type}\n` +
                `Target: ${item.target}\n` +
                `Status: ${item.status}`
            ).join("\n\n")
            : "No scan history available.";
    }
}


// =========================================
// QUICK SCAN
// =========================================

function quickScan() {

    const value = getElement("quick").value.trim();
    const url = parseWebsite(value);

    if (!url) {
        alert("Enter a valid domain or website URL.");
        return;
    }

    getElement("domain").value = url.hostname;

    showPage("website");

    checkWebsite();
}


// =========================================
// EVENT LISTENERS
// =========================================

document.addEventListener("DOMContentLoaded", () => {

    getElement("loginForm").addEventListener("submit", login);

    getElement("logoutButton").addEventListener("click", () => {
        logout("You have been logged out.");
    });

    document.querySelectorAll(".sidebar-nav button").forEach(button => {
        button.addEventListener("click", () => {
            showPage(button.dataset.page);
        });
    });

    document.querySelectorAll("[data-goto]").forEach(button => {
        button.addEventListener("click", () => {
            showPage(button.dataset.goto);
        });
    });

    getElement("websiteButton").addEventListener("click", checkWebsite);
    getElement("quickButton").addEventListener("click", quickScan);
    getElement("phishingButton").addEventListener("click", checkPhishing);
    getElement("ipButton").addEventListener("click", checkIP);
    getElement("password").addEventListener("input", checkPassword);
    getElement("subdomainButton").addEventListener("click", findSubdomains);
    getElement("assistantButton").addEventListener("click", askAssistant);
    getElement("clearHistoryButton").addEventListener("click", clearHistory);

    updateDashboard();

    if (isSessionValid()) {
        openDashboard();
    } else {
        authToken = null;
        sessionStorage.removeItem("cybernex_token");
        sessionStorage.removeItem("cybernex_expiry");

        getElement("appShell").hidden = true;
        getElement("loginScreen").style.display = "flex";
    }
});
