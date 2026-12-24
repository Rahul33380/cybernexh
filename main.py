

import ssl
import socket
import ipaddress

from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID


# Initialize FastAPI
app = FastAPI(
    title="CYBERNEX Security API",
    description="Website Security Inspection Platform",
    version="1.0.0"
)


# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET"],
    allow_headers=["*"],
)


# Validate domain name
def validate_domain(host):

    host = host.strip().lower().rstrip(".")

    if not host or len(host) > 253:
        raise HTTPException(
            status_code=400,
            detail="Invalid domain"
        )

    if any(char in host for char in "/:@?#\\"):
        raise HTTPException(
            status_code=400,
            detail="Enter a domain name only"
        )

    try:
        ipaddress.ip_address(host)

        raise HTTPException(
            status_code=400,
            detail="Enter a domain name, not an IP"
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
            status_code=400,
            detail="Domain could not be resolved"
        )

    addresses = list({
        record[4][0] for record in records
    })

    if not addresses:
        raise HTTPException(
            status_code=400,
            detail="No IP addresses found"
        )

    for address in addresses:

        if not ipaddress.ip_address(address).is_global:
            raise HTTPException(
                status_code=400,
                detail="Domain must resolve to public IP addresses"
            )

    return host, addresses


# Home API
@app.get("/")
def home():

    return {
        "project": "CYBERNEX",
        "status": "Running",
        "message": "Security API is online"
    }


# TLS / SSL Certificate Inspection API
@app.get("/api/tls")
def inspect_tls(
    host: str = Query(
        ...,
        min_length=3,
        max_length=253
    )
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

                    # Get SSL certificate
                    cert_der = secure_socket.getpeercert(
                        binary_form=True
                    )

                    cert = x509.load_der_x509_certificate(
                        cert_der
                    )

                    now = datetime.now(timezone.utc)

                    not_before = cert.not_valid_before_utc
                    not_after = cert.not_valid_after_utc

                    # Certificate validity
                    if now < not_before:
                        status = "Not Yet Valid"

                    elif now > not_after:
                        status = "Expired"

                    else:
                        status = "Valid"

                    # Get Subject Alternative Names
                    try:

                        san = cert.extensions.get_extension_for_oid(
                            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                        ).value

                        names = san.get_values_for_type(
                            x509.DNSName
                        )

                    except x509.ExtensionNotFound:

                        names = []

                    # Get certificate subject
                    subject = cert.subject.get_attributes_for_oid(
                        NameOID.COMMON_NAME
                    )

                    # Get certificate issuer
                    issuer = cert.issuer.get_attributes_for_oid(
                        NameOID.ORGANIZATION_NAME
                    )

                    # Return TLS details
                    return {
                        "domain": host,

                        "tls_version": secure_socket.version(),

                        "certificate_valid": (
                            status == "Valid"
                        ),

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

    # If all addresses fail
    raise HTTPException(
        status_code=502,
        detail=f"TLS inspection failed: {last_error}"
    )
