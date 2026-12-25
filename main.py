
# ==========================================
# CYBERNEX 2.0
# COMPLETE FASTAPI BACKEND
# ==========================================

import os
import ssl
import socket
import ipaddress
import hmac
import json
import base64
import hashlib
import time

from datetime import datetime, timezone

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
from cryptography.x509.oid import (
    ExtensionOID,
    NameOID
)


# ==========================================
# APPLICATION
# ==========================================

app = FastAPI(
    title="CYBERNEX Security API",
    description="CYBERNEX 2.0 Security Inspection Platform",
    version="2.0.0"
)


# ==========================================
# CORS
# ==========================================

# Add your actual frontend origin here if it differs.
ALLOWED_ORIGINS = [
    "http://127.0.0.1:5500",
    "http://localhost:5500",
    "http://127.0.0.1:5501",
    "http://localhost:5501"
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"]
)


# ==========================================
# CONFIGURATION
# ==========================================

ACCESS_CODE = os.getenv("CYBERNEX_ACCESS_CODE")
TOKEN_SECRET = os.getenv("CYBERNEX_TOKEN_SECRET")

TOKEN_LIFETIME = 12 * 60 * 60


# ==========================================
# TOKEN ENCODING
# ==========================================

def encode_token(payload):

    if not TOKEN_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Server authentication is not configured"
        )

    raw = json.dumps(
        payload,
        separators=(",", ":")
    ).encode("utf-8")

    encoded = base64.urlsafe_b64encode(
        raw
    ).decode("ascii").rstrip("=")

    signature = hmac.new(
        TOKEN_SECRET.encode("utf-8"),
        encoded.encode("ascii"),
        hashlib.sha256
    ).hexdigest()

    return encoded + "." + signature


# ==========================================
# TOKEN VERIFICATION
# ==========================================

def verify_token(token):

    if not TOKEN_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Server authentication is not configured"
        )

    try:

        encoded, signature = token.split(".", 1)

        expected = hmac.new(
            TOKEN_SECRET.encode("utf-8"),
            encoded.encode("ascii"),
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

        if not isinstance(payload, dict):
            raise ValueError("Invalid payload")

        if payload.get("sub") != "cybernex-user":
            raise ValueError("Invalid subject")

        expiry = payload.get("exp")

        if not isinstance(expiry, int):
            raise ValueError("Invalid expiry")

        if expiry <= int(time.time()):
            raise ValueError("Token expired")

        return payload

    except Exception:

        raise HTTPException(
            status_code=401,
            detail="Invalid or expired authentication token"
        )


# ==========================================
# AUTHENTICATION DEPENDENCY
# ==========================================

def require_login(
    authorization: str = Header(default="")
):

    if not TOKEN_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Server authentication is not configured"
        )

    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication token required"
        )

    token = authorization[7:].strip()

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Authentication token required"
        )

    return verify_token(token)


# ==========================================
# LOGIN REQUEST MODEL
# ==========================================

class LoginRequest(BaseModel):

    access_code: str = Field(
        min_length=1,
        max_length=256
    )


# ==========================================
# LOGIN ENDPOINT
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

    expiry = int(time.time()) + TOKEN_LIFETIME

    token = encode_token({
        "sub": "cybernex-user",
        "exp": expiry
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
            status_code=400,
            detail="Invalid domain name"
        )

    if any(char in host for char in "/:@?#"):
        raise HTTPException(
            status_code=400,
            detail="Enter a domain name, not a URL"
        )

    try:

        ipaddress.ip_address(host)

        raise HTTPException(
            status_code=400,
            detail="Enter a domain name, not an IP address"
        )

    except ValueError:
        pass

    labels = host.split(".")

    if len(labels) < 2:
        raise HTTPException(
            status_code=400,
            detail="Enter a fully qualified domain name"
        )

    for label in labels:

        if (
            not label
            or len(label) > 63
            or not label[0].isalnum()
            or not label[-1].isalnum()
            or not all(
                char.isalnum() or char == "-"
                for char in label
            )
        ):
            raise HTTPException(
                status_code=400,
                detail="Invalid domain format"
            )

    try:

        answers = socket.getaddrinfo(
            host,
            443,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM
        )

    except socket.gaierror:

        raise HTTPException(
            status_code=400,
            detail="Domain could not be resolved"
        )

    addresses = list(dict.fromkeys(
        answer[4][0] for answer in answers
    ))

    if not addresses:
        raise HTTPException(
            status_code=400,
            detail="No IP addresses found"
        )

    # Reject the entire DNS result if any address is non-public.
    for address in addresses:

        try:
            ip = ipaddress.ip_address(address)

        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="Invalid DNS response"
            )

        if not ip.is_global:
            raise HTTPException(
                status_code=403,
                detail="Domain resolves to a non-public IP address"
            )

    return host, addresses


# ==========================================
# CERTIFICATE HELPERS
# ==========================================

def get_certificate_name(name, oid):

    values = name.get_attributes_for_oid(oid)

    if not values:
        return "Unknown"

    return values[0].value


def get_certificate_dates(certificate):

    # Compatible with newer cryptography versions.
    if hasattr(certificate, "not_valid_before_utc"):

        not_before = certificate.not_valid_before_utc
        not_after = certificate.not_valid_after_utc

    else:

        # Compatibility with older cryptography versions.
        not_before = certificate.not_valid_before.replace(
            tzinfo=timezone.utc
        )

        not_after = certificate.not_valid_after.replace(
            tzinfo=timezone.utc
        )

    return not_before, not_after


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

            # Connect to the previously validated public IP.
            with socket.create_connection(
                (address, 443),
                timeout=10
            ) as raw_socket:

                # Keep hostname verification and SNI enabled.
                with context.wrap_socket(
                    raw_socket,
                    server_hostname=host
                ) as secure_socket:

                    certificate_data = (
                        secure_socket.getpeercert(
                            binary_form=True
                        )
                    )

                    certificate = (
                        x509.load_der_x509_certificate(
                            certificate_data
                        )
                    )

                    now = datetime.now(timezone.utc)

                    not_before, not_after = (
                        get_certificate_dates(certificate)
                    )

                    if now < not_before:
                        certificate_status = "Not Yet Valid"

                    elif now > not_after:
                        certificate_status = "Expired"

                    else:
                        certificate_status = "Valid"

                    # Extract DNS subject alternative names.
                    try:

                        extension = (
                            certificate.extensions.get_extension_for_oid(
                                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                            )
                        )

                        names = extension.value.get_values_for_type(
                            x509.DNSName
                        )

                    except x509.ExtensionNotFound:
                        names = []

                    # Extract certificate subject and issuer.
                    subject = get_certificate_name(
                        certificate.subject,
                        NameOID.COMMON_NAME
                    )

                    issuer = get_certificate_name(
                        certificate.issuer,
                        NameOID.COMMON_NAME
                    )

                    return {
                        "success": True,
                        "domain": host,
                        "tls_version": secure_socket.version(),
                        "certificate_valid": (
                            certificate_status == "Valid"
                        ),
                        "certificate_status": certificate_status,
                        "hostname_valid": True,
                        "issuer": issuer,
                        "subject": subject,
                        "subject_alt_names": names,
                        "issued_at": not_before.isoformat(),
                        "expires_at": not_after.isoformat(),
                        "days_remaining": (
                            not_after - now
                        ).days,
                        "checked_ip": address
                    }

        except Exception as error:

            # Do not expose internal connection details.
            last_error = type(error).__name__

    raise HTTPException(
        status_code=502,
        detail=(
            "TLS inspection could not be completed. "
            "Check the domain and try again. "
            f"Error type: {last_error or 'ConnectionError'}"
        )
    )


# ==========================================
# ROOT ENDPOINT
# ==========================================

@app.get("/")
def home():

    return {
        "success": True,
        "application": "CYBERNEX 2.0",
        "status": "Online",
        "message": "CYBERNEX Security API is running",
        "version": "2.0.0",
        "endpoints": [
            "POST /api/login",
            "GET /api/tls",
            "GET /health",
            "GET /docs"
        ]
    }


# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/health")
def health():

    return {
        "success": True,
        "status": "healthy",
        "application": "CYBERNEX 2.0"
    }
