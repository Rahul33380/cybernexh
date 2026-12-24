import os
import re
import ssl
import socket
import ipaddress
import hmac
import json
import base64
import hashlib
import time
import urllib.request
import urllib.error
import urllib.parse

from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

from fastapi import (
    FastAPI,
    HTTPException,
    Query,
    Depends,
    Header
)

from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID


# ==========================================
# CYBERNEX SECURITY API 3.0
# ==========================================

app = FastAPI(
    title="CYBERNEX Security API",
    description="Advanced Cybersecurity and Threat Intelligence Platform",
    version="3.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


# ==========================================
# SECURITY CONFIGURATION
# ==========================================

ACCESS_CODE = os.getenv("CYBERNEX_ACCESS_CODE")
TOKEN_SECRET = os.getenv("CYBERNEX_TOKEN_SECRET")

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
GOOGLE_SAFE_BROWSING_KEY = os.getenv(
    "GOOGLE_SAFE_BROWSING_KEY"
)

TOKEN_LIFETIME = 12 * 60 * 60


# ==========================================
# AUTHENTICATION
# ==========================================

def encode_token(payload):

    if not TOKEN_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Authentication is not configured"
        )

    data = json.dumps(
        payload,
        separators=(",", ":")
    ).encode()

    encoded = base64.urlsafe_b64encode(
        data
    ).decode().rstrip("=")

    signature = hmac.new(
        TOKEN_SECRET.encode(),
        encoded.encode(),
        hashlib.sha256
    ).hexdigest()

    return encoded + "." + signature


def verify_token(token):

    if not TOKEN_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Authentication is not configured"
        )

    try:

        encoded, signature = token.split(".", 1)

        expected = hmac.new(
            TOKEN_SECRET.encode(),
            encoded.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(
            signature,
            expected
        ):
            raise ValueError("Invalid signature")

        padded = encoded + "=" * (
            -len(encoded) % 4
        )

        payload = json.loads(
            base64.urlsafe_b64decode(padded)
        )

        if payload.get("exp", 0) < time.time():
            raise ValueError("Expired token")

        return payload

    except Exception:

        raise HTTPException(
            status_code=401,
            detail="Invalid or expired login. Please log in again."
        )


def require_login(
    authorization: str = Header(default="")
):

    if not TOKEN_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Authentication is not configured"
        )

    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Please log in first"
        )

    return verify_token(
        authorization[7:]
    )


# ==========================================
# REQUEST MODELS
# ==========================================

class LoginRequest(BaseModel):
    access_code: str = Field(
        min_length=1,
        max_length=256
    )


class PhishingRequest(BaseModel):
    url: str = Field(
        min_length=4,
        max_length=2048
    )


# ==========================================
# LOGIN API
# ==========================================

@app.post("/api/login")
def login(data: LoginRequest):

    if not ACCESS_CODE or not TOKEN_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Server authentication is not configured"
        )

    if not hmac.compare_digest(
        data.access_code,
        ACCESS_CODE
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect access code"
        )

    token = encode_token({
        "sub": "cybernex-user",
        "exp": int(time.time()) + TOKEN_LIFETIME
    })

    return {
        "success": True,
        "message": "Login successful",
        "access_token": token,
        "token_type": "bearer",
        "expires_in": TOKEN_LIFETIME
    }


# ==========================================
# DOMAIN VALIDATION
# ==========================================

def validate_domain(host):

    host = host.strip().lower().rstrip(".")

    if not host or len(host) > 253:
        raise HTTPException(
            400,
            "Invalid domain"
        )

    if any(
        char in host
        for char in "/:@?#\\"
    ):
        raise HTTPException(
            400,
            "Enter a domain name only"
        )

    try:

        ipaddress.ip_address(host)

        raise HTTPException(
            400,
            "Enter a domain name, not an IP"
        )

    except ValueError:
        pass

    try:

        records = socket.getaddrinfo(
            host,
            443,
            type=socket.SOCK_STREAM
        )

    except socket.gaierror:

        raise HTTPException(
            400,
            "Domain could not be resolved"
        )

    addresses = list({
        record[4][0]
        for record in records
    })

    if not addresses:
        raise HTTPException(
            400,
            "No IP addresses found"
        )

    for address in addresses:

        if not ipaddress.ip_address(
            address
        ).is_global:

            raise HTTPException(
                400,
                "Domain must resolve to public IP addresses"
            )

    return host, addresses


# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/")
def home():

    return {
        "project": "CYBERNEX",
        "version": "3.0.0",
        "status": "Running",
        "message": "Advanced Security API is online"
    }


@app.get("/api/health")
def health():

    return {
        "status": "online",
        "phishing_detector": True,
        "tls_inspection": True,
        "virustotal_configured": bool(
            VIRUSTOTAL_API_KEY
        ),
        "google_safe_browsing_configured": bool(
            GOOGLE_SAFE_BROWSING_KEY
        )
    }


# ==========================================
# TLS CERTIFICATE INSPECTION
# ==========================================

@app.get("/api/tls")
def inspect_tls(
    host: str = Query(
        ...,
        min_length=3,
        max_length=253
    ),
    user=Depends(require_login)
):

    host, addresses = validate_domain(host)

    context = ssl.create_default_context()

    last_error = None

    for address in addresses:

        try:

            with socket.create_connection(
                (address, 443),
                timeout=10
            ) as raw_socket:

                with context.wrap_socket(
                    raw_socket,
                    server_hostname=host
                ) as secure_socket:

                    cert_der = secure_socket.getpeercert(
                        binary_form=True
                    )

                    cert = x509.load_der_x509_certificate(
                        cert_der
                    )

                    now = datetime.now(timezone.utc)

                    not_before = cert.not_valid_before_utc
                    not_after = cert.not_valid_after_utc

                    if now < not_before:
                        status = "Not Yet Valid"

                    elif now > not_after:
                        status = "Expired"

                    else:
                        status = "Valid"

                    try:

                        san = cert.extensions.get_extension_for_oid(
                            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                        ).value

                        names = san.get_values_for_type(
                            x509.DNSName
                        )

                    except x509.ExtensionNotFound:
                        names = []

                    subject = cert.subject.get_attributes_for_oid(
                        NameOID.COMMON_NAME
                    )

                    issuer = cert.issuer.get_attributes_for_oid(
                        NameOID.ORGANIZATION_NAME
                    )

                    return {
                        "domain": host,
                        "tls_version": secure_socket.version(),
                        "certificate_valid": status == "Valid",
                        "certificate_status": status,
                        "hostname_valid": True,
                        "issuer": (
                            issuer[0].value
                            if issuer else "Unknown"
                        ),
                        "subject": (
                            subject[0].value
                            if subject else "Unknown"
                        ),
                        "subject_alt_names": names,
                        "issued_at": not_before.isoformat(),
                        "expires_at": not_after.isoformat(),
                        "days_remaining": (
                            not_after - now
                        ).days,
                        "checked_ip": address
                    }

        except Exception as error:

            last_error = str(error)

    raise HTTPException(
        status_code=502,
        detail=f"TLS inspection failed: {last_error}"
    )


# ==========================================
# PHISHING URL VALIDATION
# ==========================================

def normalize_url(raw_url):

    raw_url = raw_url.strip()

    if not raw_url or len(raw_url) > 2048:
        raise HTTPException(
            400,
            "Invalid URL length"
        )

    if any(
        ord(char) < 32 or char.isspace()
        for char in raw_url
    ):
        raise HTTPException(
            400,
            "URL contains invalid characters"
        )

    if not re.match(
        r"^https?://",
        raw_url,
        re.IGNORECASE
    ):
        raw_url = "https://" + raw_url

    try:

        parsed = urlparse(raw_url)

        if parsed.scheme.lower() not in (
            "http",
            "https"
        ):
            raise ValueError()

        if not parsed.hostname:
            raise ValueError()

        if parsed.username or parsed.password:
            raise ValueError()

        port = parsed.port

        hostname = parsed.hostname.encode(
            "idna"
        ).decode().lower().rstrip(".")

        if not hostname:
            raise ValueError()

    except Exception:

        raise HTTPException(
            400,
            "Please enter a valid HTTP or HTTPS URL"
        )

    netloc = hostname

    if port:
        netloc += ":" + str(port)

    normalized = urlunparse((
        parsed.scheme.lower(),
        netloc,
        parsed.path,
        parsed.params,
        parsed.query,
        parsed.fragment
    ))

    return normalized, parsed, hostname


# ==========================================
# VIRUSTOTAL INTELLIGENCE
# ==========================================

def check_virustotal(url):

    if not VIRUSTOTAL_API_KEY:

        return {
            "available": False,
            "status": "Not configured",
            "message": "VirusTotal API key not configured"
        }

    try:

        data = urllib.parse.urlencode({
            "url": url
        }).encode()

        request = urllib.request.Request(
            "https://www.virustotal.com/api/v3/urls",
            data=data,
            headers={
                "x-apikey": VIRUSTOTAL_API_KEY
            },
            method="POST"
        )

        with urllib.request.urlopen(
            request,
            timeout=15
        ) as response:

            submitted = json.loads(
                response.read()
            )

        analysis_id = submitted["data"]["id"]

        analysis_url = (
            "https://www.virustotal.com/api/v3/analyses/"
            + urllib.parse.quote(
                analysis_id,
                safe=""
            )
        )

        # Poll for analysis completion.
        # The service may still be processing after this period.

        for attempt in range(4):

            if attempt:
                time.sleep(2)

            analysis_request = urllib.request.Request(
                analysis_url,
                headers={
                    "x-apikey": VIRUSTOTAL_API_KEY
                }
            )

            with urllib.request.urlopen(
                analysis_request,
                timeout=15
            ) as response:

                analysis = json.loads(
                    response.read()
                )

            attributes = analysis.get(
                "data", {}
            ).get(
                "attributes", {}
            )

            status = attributes.get(
                "status",
                "queued"
            )

            if status == "completed":

                stats = attributes.get(
                    "stats",
                    {}
                )

                return {
                    "available": True,
                    "status": "completed",
                    "malicious": stats.get(
                        "malicious", 0
                    ),
                    "suspicious": stats.get(
                        "suspicious", 0
                    ),
                    "harmless": stats.get(
                        "harmless", 0
                    ),
                    "undetected": stats.get(
                        "undetected", 0
                    )
                }

        return {
            "available": True,
            "status": "pending",
            "message": "VirusTotal analysis is still processing"
        }

    except urllib.error.HTTPError as error:

        if error.code == 429:
            message = "VirusTotal rate limit reached"
        elif error.code in (401, 403):
            message = "VirusTotal API authentication failed"
        else:
            message = "VirusTotal request failed"

        return {
            "available": False,
            "status": "error",
            "message": message
        }

    except Exception:

        return {
            "available": False,
            "status": "error",
            "message": "VirusTotal scan unavailable"
        }


# ==========================================
# GOOGLE SAFE BROWSING
# ==========================================

def check_google_safe_browsing(url):

    if not GOOGLE_SAFE_BROWSING_KEY:

        return {
            "available": False,
            "message": "Google Safe Browsing API key not configured"
        }

    try:

        payload = {
            "client": {
                "clientId": "cybernex",
                "clientVersion": "3.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": [
                    "ANY_PLATFORM"
                ],
                "threatEntryTypes": [
                    "URL"
                ],
                "threatEntries": [
                    {
                        "url": url
                    }
                ]
            }
        }

        data = json.dumps(
            payload
        ).encode()

        endpoint = (
            "https://safebrowsing.googleapis.com/v4/"
            "threatMatches:find?key="
            + urllib.parse.quote(
                GOOGLE_SAFE_BROWSING_KEY,
                safe=""
            )
        )

        request = urllib.request.Request(
            endpoint,
            data=data,
            headers={
                "Content-Type": "application/json"
            }
        )

        with urllib.request.urlopen(
            request,
            timeout=15
        ) as response:

            result = json.loads(
                response.read()
            )

        matches = result.get(
            "matches",
            []
        )

        return {
            "available": True,
            "threat_detected": bool(matches),
            "threats": [
                item.get("threatType", "Unknown")
                for item in matches
            ]
        }

    except urllib.error.HTTPError as error:

        if error.code in (401, 403):
            message = "Google API authentication failed"
        elif error.code == 429:
            message = "Google API rate limit reached"
        else:
            message = "Google Safe Browsing request failed"

        return {
            "available": False,
            "message": message
        }

    except Exception:

        return {
            "available": False,
            "message": "Google Safe Browsing unavailable"
        }


# ==========================================
# ADVANCED PHISHING ANALYSIS
# ==========================================

def analyze_url_patterns(
    url,
    parsed,
    hostname
):

    warnings = []
    score = 0

    lower_url = url.lower()

    # HTTPS CHECK

    if parsed.scheme.lower() == "http":

        warnings.append(
            "Website does not use HTTPS"
        )

        score += 15

    # IP ADDRESS CHECK

    try:

        ipaddress.ip_address(hostname)

        warnings.append(
            "Website uses an IP address instead of a domain"
        )

        score += 25

    except ValueError:
        pass

    # PUNYCODE CHECK

    if "xn--" in hostname:

        warnings.append(
            "Punycode domain detected"
        )

        score += 25

    # SUBDOMAIN CHECK

    if len(hostname.split(".")) > 4:

        warnings.append(
            "Unusually many subdomains"
        )

        score += 10

    # URL LENGTH

    if len(url) > 100:

        warnings.append(
            "Unusually long URL"
        )

        score += 10

    # HYPHEN CHECK

    if hostname.count("-") >= 3:

        warnings.append(
            "Multiple hyphens in domain"
        )

        score += 10

    # SUSPICIOUS KEYWORDS

    keywords = [
        "login",
        "verify",
        "account",
        "update",
        "secure",
        "banking",
        "password",
        "wallet",
        "payment",
        "signin",
        "confirm"
    ]

    found_keywords = [
        keyword
        for keyword in keywords
        if keyword in lower_url
    ]

    if found_keywords:

        warnings.append(
            "Suspicious keywords detected: "
            + ", ".join(found_keywords)
        )

        score += 10

    # URL SHORTENER CHECK

    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "shorturl.at"
    ]

    if hostname in shorteners:

        warnings.append(
            "URL shortener detected"
        )

        score += 20

    # UNUSUAL PORT

    try:

        port = parsed.port

        if port and port not in (
            80,
            443
        ):

            warnings.append(
                "Unusual website port detected"
            )

            score += 15

    except ValueError:
        pass

    # SPECIAL CHARACTER CHECK

    if "@" in parsed.netloc:

        warnings.append(
            "Potential URL deception detected"
        )

        score += 20

    return min(score, 100), warnings


# ==========================================
# PHISHING DETECTOR API
# ==========================================

@app.post("/api/phishing")
def phishing_detector(
    data: PhishingRequest,
    user=Depends(require_login)
):

    normalized_url, parsed, hostname = normalize_url(
        data.url
    )

    # LOCAL URL ANALYSIS

    score, warnings = analyze_url_patterns(
        normalized_url,
        parsed,
        hostname
    )

    # VIRUSTOTAL

    vt = check_virustotal(
        normalized_url
    )

    if vt.get("available"):

        malicious = vt.get(
            "malicious", 0
        )

        suspicious = vt.get(
            "suspicious", 0
        )

        if malicious > 0:

            warnings.append(
                "VirusTotal detected malicious activity"
            )

            score += 60

        elif suspicious > 0:

            warnings.append(
                "VirusTotal detected suspicious activity"
            )

            score += 25

    # GOOGLE SAFE BROWSING

    google = check_google_safe_browsing(
        normalized_url
    )

    if (
        google.get("available")
        and google.get("threat_detected")
    ):

        warnings.append(
            "Google Safe Browsing detected a threat"
        )

        score += 70

        warnings.extend(
            "Google threat: " + threat
            for threat in google.get(
                "threats", []
            )
        )

    # FINAL RISK SCORE

    score = min(
        score,
        100
    )

    if score >= 75:

        risk = "CRITICAL"

    elif score >= 50:

        risk = "HIGH"

    elif score >= 25:

        risk = "MEDIUM"

    else:

        risk = "LOW"

    return {

        "success": True,

        "project": "CYBERNEX",

        "version": "3.0",

        "url": normalized_url,

        "domain": hostname,

        "risk_score": score,

        "risk_level": risk,

        "warnings": warnings,

        "threat_intelligence": {

            "virustotal": vt,

            "google_safe_browsing": google

        },

        "scan_time": datetime.now(
            timezone.utc
        ).isoformat(),

        "message": (
            "Threat indicators detected"
            if warnings
            else "No threat indicators detected"
        ),

        "disclaimer": (
            "A low-risk result does not guarantee "
            "that a website is safe. Threat intelligence "
            "providers may not have complete or current data."
        )
    }


# ==========================================
# SERVER STARTUP INFORMATION
# ==========================================

@app.get("/api/status")
def api_status():

    return {

        "application": "CYBERNEX Security API",

        "version": "3.0.0",

        "status": "Online",

        "modules": {

            "authentication": bool(
                ACCESS_CODE and TOKEN_SECRET
            ),

            "tls_inspection": True,

            "phishing_detection": True,

            "virustotal": bool(
                VIRUSTOTAL_API_KEY
            ),

            "google_safe_browsing": bool(
                GOOGLE_SAFE_BROWSING_KEY
            )

        }

    }

Step 2: Update "requirements.txt"

Make sure it contains:

fastapi
uvicorn[standard]
cryptography
pydantic

Step 3: Configure environment variables

In your backend hosting service, configure these environment variables:

Variable| Value
"CYBERNEX_ACCESS_CODE"| Your existing login password
"CYBERNEX_TOKEN_SECRET"| A long random secret
"VIRUSTOTAL_API_KEY"| Your VirusTotal API key
"GOOGLE_SAFE_BROWSING_KEY"| Your Google API key

Never put these API keys in "script.js" or your public GitHub repository.

You can obtain the keys here:

- "VirusTotal API" (https://reference-url-citation.invalid/0)
- "Google Safe Browsing API" (https://reference-url-citation.invalid/1)

Step 4: Important

Your frontend must send a POST request to:

/api/phishing

With this JSON body:

{
  "url": "https://example.com"
}

And this authorization header:

Authorization: Bearer YOUR_LOGIN_TOKEN

The response contains the risk score, risk level, warnings and threat-intelligence results.

Note: This is the backend only. Your existing "script.js" must also be connected to the new endpoint before the detector works on the website. A LOW result is not proof that a site is safe.

---

Next step

First, save this complete "main.py".

Then tell me DONE.

I'll guide you through connecting the frontend Phishing Detector to this new backend without changing your other CYBERNEX tools.
