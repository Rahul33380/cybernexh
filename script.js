/* =========================================
   CYBERNEX 2.0 - MAIN JAVASCRIPT
========================================= */

// Backend URL
const API_BASE_URL = "http://127.0.0.1:8000";

// Configure these paths to match your FastAPI routes.
// Leave as null until you confirm the routes.
const API_ENDPOINTS = {
    website: null,
    phishing: null,
    ip: null,
    subdomains: null
};

// =========================================
// LOGIN
// =========================================

function login(event) {
    if (event) event.preventDefault();

    const loginScreen = document.getElementById("loginScreen");
    const app = document.getElementById("app");

    if (loginScreen) loginScreen.style.display = "none";
    if (app) app.style.display = "flex";

    localStorage.setItem("cybernex_logged_in", "true");

    showPage("overview");

    return false;
}

function logout() {
    localStorage.removeItem("cybernex_logged_in");

    const loginScreen = document.getElementById("loginScreen");
    const app = document.getElementById("app");

    if (app) app.style.display = "none";
    if (loginScreen) loginScreen.style.display = "flex";
}

// Restore demo session
document.addEventListener("DOMContentLoaded", () => {
    const loggedIn =
        localStorage.getItem("cybernex_logged_in") === "true";

    const loginScreen = document.getElementById("loginScreen");
    const app = document.getElementById("app");

    if (loggedIn) {
        if (loginScreen) loginScreen.style.display = "none";
        if (app) app.style.display = "flex";
    } else {
        if (loginScreen) loginScreen.style.display = "flex";
        if (app) app.style.display = "none";
    }

    updateDashboard();
});

// =========================================
// PAGE NAVIGATION
// =========================================

function showPage(page, button) {
    document.querySelectorAll(".page").forEach(section => {
        section.style.display = "none";
    });

    const selectedPage = document.getElementById(page);

    if (selectedPage) {
        selectedPage.style.display = "block";
    }

    document.querySelectorAll(".nav-item").forEach(item => {
        item.classList.remove("active");
    });

    if (button) {
        button.classList.add("active");
    }

    const title = document.getElementById("pageTitle");

    if (title) {
        title.textContent =
            page.charAt(0).toUpperCase() + page.slice(1);
    }
}

// =========================================
// SAFE RESULT DISPLAY
// =========================================

function displayResult(elementId, message) {
    const element = document.getElementById(elementId);

    if (!element) return;

    element.textContent = message;
    element.style.display = "block";
}

function isValidDomain(domain) {
    return /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(domain);
}

function isValidIP(ip) {
    const parts = ip.split(".");

    return parts.length === 4 &&
        parts.every(part =>
            /^\d{1,3}$/.test(part) &&
            Number(part) >= 0 &&
            Number(part) <= 255
        );
}

function getValidURL(value) {
    try {
        const url = new URL(value);

        if (!["http:", "https:"].includes(url.protocol)) {
            return null;
        }

        return url;
    } catch {
        return null;
    }
}

// =========================================
// BACKEND REQUEST
// =========================================

async function callBackend(endpoint, data) {
    if (!endpoint) {
        throw new Error(
            "Backend endpoint is not configured. " +
            "Please connect the correct FastAPI route."
        );
    }

    const response = await fetch(
        API_BASE_URL + endpoint,
        {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(data)
        }
    );

    if (!response.ok) {
        throw new Error("Backend error: " + response.status);
    }

    return await response.json();
}

// =========================================
// WEBSITE SECURITY CHECKER
// =========================================

async function checkWebsite() {
    const input = document.getElementById("domain");

    if (!input) return;

    const domain = input.value.trim();

    if (!isValidDomain(domain)) {
        displayResult(
            "websiteResult",
            "Please enter a valid domain name."
        );
        return;
    }

    displayResult("websiteResult", "Checking website security...");

    try {
        const result = await callBackend(
            API_ENDPOINTS.website,
            { domain: domain }
        );

        displayResult(
            "websiteResult",
            JSON.stringify(result, null, 2)
        );

        saveHistory("Website Check", domain, "Completed");

    } catch (error) {
        displayResult(
            "websiteResult",
            "Website check could not complete.\n" + error.message
        );
    }
}

// =========================================
// PHISHING URL DETECTOR
// =========================================

async function checkPhishing() {
    const input = document.getElementById("url");

    if (!input) return;

    const value = input.value.trim();
    const url = getValidURL(value);

    if (!url) {
        displayResult(
            "phishingResult",
            "Please enter a valid HTTP or HTTPS URL."
        );
        return;
    }

    displayResult("phishingResult", "Analyzing URL...");

    const suspiciousWords = [
        "login",
        "verify",
        "update",
        "secure",
        "account",
        "free",
        "gift",
        "password"
    ];

    const hostname = url.hostname.toLowerCase();

    const suspicious = suspiciousWords.filter(word =>
        url.href.toLowerCase().includes(word)
    );

    const warnings = [];

    if (url.protocol !== "https:") {
        warnings.push("The URL does not use HTTPS.");
    }

    if (hostname.includes("xn--")) {
        warnings.push("The domain uses encoded characters.");
    }

    if (url.hostname.split(".").length > 4) {
        warnings.push("The URL has an unusually deep subdomain.");
    }

    if (suspicious.length > 0) {
        warnings.push(
            "Suspicious keywords found: " + suspicious.join(", ")
        );
    }

    try {
        if (API_ENDPOINTS.phishing) {
            const result = await callBackend(
                API_ENDPOINTS.phishing,
                { url: value }
            );

            displayResult(
                "phishingResult",
                JSON.stringify(result, null, 2)
            );
        } else {
            const message = warnings.length
                ? "Potential warning signs:\n" + warnings.join("\n")
                : "No basic warning signs detected. This does not prove the URL is safe.";

            displayResult("phishingResult", message);
        }

        saveHistory("Phishing Check", hostname, "Analyzed");

    } catch (error) {
        displayResult("phishingResult", error.message);
    }
}

// =========================================
// IP INTELLIGENCE
// =========================================

async function checkIP() {
    const input = document.getElementById("ipAddress");

    if (!input) return;

    const ip = input.value.trim();

    if (!isValidIP(ip)) {
        displayResult(
            "ipResult",
            "Please enter a valid IPv4 address."
        );
        return;
    }

    displayResult("ipResult", "Checking IP information...");

    try {
        const result = await callBackend(
            API_ENDPOINTS.ip,
            { ip: ip }
        );

        displayResult(
            "ipResult",
            JSON.stringify(result, null, 2)
        );

        saveHistory("IP Intelligence", ip, "Completed");

    } catch (error) {
        displayResult(
            "ipResult",
            "IP lookup could not complete.\n" + error.message
        );
    }
}

// =========================================
// PASSWORD STRENGTH CHECKER
// =========================================

function checkPassword() {
    const input = document.getElementById("password");

    if (!input) return;

    const password = input.value;

    let score = 0;
    const advice = [];

    if (password.length >= 8) score++;
    else advice.push("Use at least 8 characters.");

    if (password.length >= 12) score++;

    if (/[A-Z]/.test(password)) score++;
    else advice.push("Add an uppercase letter.");

    if (/[a-z]/.test(password)) score++;
    else advice.push("Add a lowercase letter.");

    if (/[0-9]/.test(password)) score++;
    else advice.push("Add a number.");

    if (/[^A-Za-z0-9]/.test(password)) score++;
    else advice.push("Add a special character.");

    let strength = "Weak";

    if (score >= 6) {
        strength = "Strong";
    } else if (score >= 4) {
        strength = "Medium";
    }

    const bar = document.getElementById("strengthBar");
    const text = document.getElementById("strengthText");
    const adviceElement = document.getElementById("passwordAdvice");

    if (bar) {
        bar.style.width = (score / 6 * 100) + "%";
    }

    if (text) {
        text.textContent = "Password Strength: " + strength;
    }

    if (adviceElement) {
        adviceElement.textContent = advice.length
            ? advice.join(" ")
            : "Good password characteristics. Consider using a unique passphrase.";
    }

    // Passwords are never sent to the backend or saved in history.
}

// =========================================
// SUBDOMAIN DISCOVERY
// =========================================

async function findSubdomains() {
    const input = document.getElementById("subdomainInput");

    if (!input) return;

    const domain = input.value.trim();

    if (!isValidDomain(domain)) {
        displayResult(
            "subdomainResult",
            "Please enter a valid domain."
        );
        return;
    }

    displayResult(
        "subdomainResult",
        "Starting authorized subdomain discovery..."
    );

    try {
        const result = await callBackend(
            API_ENDPOINTS.subdomains,
            { domain: domain }
        );

        displayResult(
            "subdomainResult",
            JSON.stringify(result, null, 2)
        );

        saveHistory("Subdomain Discovery", domain, "Completed");

    } catch (error) {
        displayResult(
            "subdomainResult",
            "Discovery could not complete.\n" + error.message
        );
    }
}

// =========================================
// AI ASSISTANT
// =========================================

function askAssistant() {
    const input = document.getElementById("question");

    if (!input) return;

    const question = input.value.trim();

    if (!question) {
        displayResult(
            "answer",
            "Please enter a cybersecurity question."
        );
        return;
    }

    const q = question.toLowerCase();

    let response =
        "I can help explain cybersecurity concepts, safe testing, " +
        "website security, phishing awareness and defensive practices.";

    if (q.includes("phishing")) {
        response =
            "Phishing is a social engineering attack that tricks people " +
            "into revealing sensitive information. Check the sender, " +
            "inspect links carefully and avoid entering passwords on " +
            "untrusted websites.";
    } else if (q.includes("password")) {
        response =
            "Use long, unique passwords for every account. " +
            "A password manager and multi-factor authentication " +
            "can improve account security.";
    } else if (q.includes("tls") || q.includes("ssl")) {
        response =
            "TLS protects data transferred between a client and server. " +
            "Use a valid certificate, modern TLS versions and secure " +
            "server configuration.";
    } else if (q.includes("ip")) {
        response =
            "An IP address identifies a device or network interface. " +
            "IP intelligence can provide information such as network " +
            "ownership and approximate geographic location.";
    } else if (q.includes("subdomain")) {
        response =
            "Subdomains are additional hostnames under a domain. " +
            "Discover and assess only domains you own or are authorized " +
            "to test.";
    }

    displayResult("answer", response);
}

// =========================================
// SCAN HISTORY
// =========================================

function getHistory() {
    try {
        return JSON.parse(
            localStorage.getItem("cybernex_history") || "[]"
        );
    } catch {
        return [];
    }
}

function saveHistory(type, target, status) {
    const history = getHistory();

    history.unshift({
        type: type,
        target: target,
        status: status,
        date: new Date().toLocaleString()
    });

    localStorage.setItem(
        "cybernex_history",
        JSON.stringify(history.slice(0, 50))
    );

    updateDashboard();
}

function clearHistory() {
    localStorage.removeItem("cybernex_history");

    displayResult("historyResult", "Scan history cleared.");

    updateDashboard();
}

function updateDashboard() {
    const history = getHistory();

    const total = document.getElementById("total");
    const recent = document.getElementById("recent");

    if (total) {
        total.textContent = history.length;
    }

    if (recent) {
        recent.textContent = history.length
            ? history[0].type + " - " + history[0].target
            : "No recent activity";
    }

    const historyElement = document.getElementById("historyResult");

    if (historyElement && history.length) {
        historyElement.textContent = history.map(item =>
            `${item.date} | ${item.type} | ${item.target} | ${item.status}`
        ).join("\n");
    }
}

// =========================================
// QUICK SCAN
// =========================================

function quickScan() {
    showPage("website");

    const input = document.getElementById("domain");

    if (input) {
        input.focus();
    }
}
