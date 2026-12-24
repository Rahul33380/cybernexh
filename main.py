import ssl
import socket
import ipaddress
import os
import hmac
import json
import base64
import hashlib
import time

from datetime import datetime, timezone

from fastapi import (
    FastAPI, HTTPException, Query, Depends, Header
)
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel,Field

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID
from openai import AsyncOpenAI

app = FastAPI(
    title="CYBERNEX Security API",
    description="Website Security Inspection Platform",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

# SECURITY CONFIGURATION

ACCESS_CODE = os.getenv("CYBERNEX_ACCESS_CODE")
TOKEN_SECRET = os.getenv("CYBERNEX_TOKEN_SECRET")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-5.5")

ai_client = (
    AsyncOpenAI(api_key=OPENAI_API_KEY)
    if OPENAI_API_KEY else None
)

TOKEN_LIFETIME = 12 * 60 * 60


def encode_token(payload):
    data = json.dumps(payload, separators=(",", ":")).encode()
    encoded = base64.urlsafe_b64encode(data).decode().rstrip("=")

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

        if not hmac.compare_digest(signature, expected):
            raise ValueError("Invalid signature")

        padded = encoded + "=" * (-len(encoded) % 4)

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

    token = authorization[7:]
    return verify_token(token)


# LOGIN MODEL

class LoginRequest(BaseModel):
    access_code: str


# LOGIN API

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


# DOMAIN VALIDATION

def validate_domain(host):
    host = host.strip().lower().rstrip(".")

    if not host or len(host) > 253:
        raise HTTPException(400, "Invalid domain")

    if any(char in host for char in "/:@?#\\"):
        raise HTTPException(400, "Enter a domain name only")

    try:
        ipaddress.ip_address(host)
        raise HTTPException(400, "Enter a domain name, not an IP")
    except ValueError:
        pass

    try:
        records = socket.getaddrinfo(
            host, 443, type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise HTTPException(400, "Domain could not be resolved")

    addresses = list({
        record[4][0] for record in records
    })

    if not addresses:
        raise HTTPException(400, "No IP addresses found")

    for address in addresses:
        if not ipaddress.ip_address(address).is_global:
            raise HTTPException(
                400,
                "Domain must resolve to public IP addresses"
            )

    return host, addresses


# PUBLIC HEALTH CHECK

@app.get("/")
def home():
    return {
        "project": "CYBERNEX",
        "status": "Running",
        "message": "Security API is online"
    }


# PROTECTED TLS INSPECTION API

@app.get("/api/tls")
def inspect_tls(
    host: str = Query(..., min_length=3, max_length=253),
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

                    cert = x509.load_der_x509_certificate(cert_der)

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
                        "issuer": issuer[0].value if issuer else "Unknown",
                        "subject": subject[0].value if subject else "Unknown",
                        "subject_alt_names": names,
                        "issued_at": not_before.isoformat(),
                        "expires_at": not_after.isoformat(),
                        "days_remaining": (not_after - now).days,
                        "checked_ip": address
                    }

        except Exception as error:
            last_error = str(error)

    raise HTTPException(
        status_code=502,
        detail=f"TLS inspection failed: {last_error}"
    )
# ==========================================
# CYBERNEX AI SECURITY COPILOT
# ==========================================

class AIChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=6000)
    history: list[dict] = Field(default_factory=list, max_length=12)


@app.post("/api/assistant")
async def ai_assistant(
    data: AIChatRequest,
    user=Depends(require_login)
):
    if not ai_client:
        raise HTTPException(
            status_code=503,
            detail="AI service is not configured."
        )

    instructions = """
    You are CYBERNEX AI SECURITY COPILOT.

    You are an expert cybersecurity assistant.

    Help users with:
    - Cybersecurity education
    - Phishing detection and prevention
    - Network security
    - Website security
    - TLS and SSL certificates
    - Vulnerability explanations
    - Malware awareness
    - Incident response
    - Secure coding
    - Security report writing

    Give clear, accurate, step-by-step explanations.

    Only provide cybersecurity guidance for authorized
    and defensive purposes.

    Never claim that you performed a scan unless actual
    scan results were provided.
    """

    conversation = []

    for item in data.history:
        if (
            item.get("role") in ("user", "assistant")
            and isinstance(item.get("content"), str)
        ):
            conversation.append({
                "role": item["role"],
                "content": item["content"][:6000]
            })

    conversation.append({
        "role": "user",
        "content": data.message
    })

    try:
        response = await ai_client.responses.create(
            model=OPENAI_MODEL,
            instructions=instructions,
            input=conversation,
            max_output_tokens=1500
        )

        return {
            "success": True,
            "assistant": "CYBERNEX AI",
            "response": response.output_text,
            "model": OPENAI_MODEL
        }

    except Exception:
        raise HTTPException(
            status_code=502,
            detail="AI service is temporarily unavailable."
        )
