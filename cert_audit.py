"""Read-only TLS, certificate chain, expiry, and cipher auditor.

Checks one or more host[:port] endpoints for:
- Certificate subject, issuer, SANs, and days until expiry
- Full certificate chain validation against the system trust store
- Negotiated TLS version and cipher suite
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import socket
import ssl
import sys
from dataclasses import asdict, dataclass
from typing import Iterable

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

# Enable ANSI escape codes in Windows PowerShell / Terminal
if os.name == "nt":
    os.system("")

GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
DIM = "\033[90m"
BOLD = "\033[1m"
RESET = "\033[0m"


def _color_status(status: str) -> str:
    if status == "OK":
        return f"{GREEN}{status}{RESET}"
    if status == "WARNING":
        return f"{YELLOW}{status}{RESET}"
    return f"{RED}{status}{RESET}"


@dataclass
class AuditResult:
    target: str
    reachable: bool
    chain_valid: bool | None = None
    chain_error: str | None = None
    tls_version: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    san_list: list[str] | None = None
    key_type: str | None = None
    not_after_utc: str | None = None
    days_remaining: int | None = None
    status: str = "ERROR"


def parse_target(raw: str) -> tuple[str, int]:
    """Parse 'host' or 'host:port' into (host, port)."""
    cleaned = raw.strip()
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0]
    if ":" in cleaned:
        host, port_str = cleaned.rsplit(":", 1)
        return host, int(port_str)
    return cleaned, 443


def describe_key(cert: x509.Certificate) -> str:
    """Return human-readable public key algorithm and size."""
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA-{pub.curve.name}"
    return type(pub).__name__


def inspect_cert_der(der_bytes: bytes) -> dict:
    """Extract certificate metadata from DER bytes."""
    cert = x509.load_der_x509_certificate(der_bytes)
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []

    now = dt.datetime.now(dt.timezone.utc)
    not_after = cert.not_valid_after_utc
    days_left = (not_after - now).days

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "san_list": sans,
        "key_type": describe_key(cert),
        "not_after_utc": not_after.strftime("%Y-%m-%d %H:%M UTC"),
        "days_remaining": days_left,
    }


def fetch_tls_info(
    host: str,
    port: int,
    verify: bool,
    timeout: float,
    ca_file: str | None = None,
    connect_ip: str | None = None,
) -> tuple[bytes | None, str | None, str | None, str | None]:
    """Connect over TLS and return (der_cert, tls_version, cipher_name, error)."""
    if verify:
        ctx = ssl.create_default_context(cafile=ca_file)
    else:
        ctx = ssl._create_unverified_context()
    try:
        with socket.create_connection((connect_ip or host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
                cipher_info = tls_sock.cipher()
                cipher_name = cipher_info[0] if cipher_info else None
                return der, tls_sock.version(), cipher_name, None
    except Exception as exc:
        return None, None, None, str(exc)


def audit_target(
    raw_target: str, timeout: float = 8.0, ca_file: str | None = None, connect_ip: str | None = None
) -> AuditResult:
    """Audit a single host[:port] endpoint (read-only)."""
    host, port = parse_target(raw_target)
    label = f"{host}:{port}"

    # 1. Strict verified connection (catches missing intermediate CA chains)
    der, tls_ver, cipher, verify_err = fetch_tls_info(
        host, port, verify=True, timeout=timeout, ca_file=ca_file, connect_ip=connect_ip
    )
    if verify_err is None and der is not None:
        meta = inspect_cert_der(der)
        days = meta["days_remaining"]
        status = "CRITICAL" if days < 7 else ("WARNING" if days < 30 else "OK")
        return AuditResult(
            target=label,
            reachable=True,
            chain_valid=True,
            tls_version=tls_ver,
            cipher=cipher,
            status=status,
            **meta,
        )

    # 2. Fallback unverified connection so we still inspect the cert when chain fails
    der_unv, tls_ver_unv, cipher_unv, conn_err = fetch_tls_info(
        host, port, verify=False, timeout=timeout, connect_ip=connect_ip
    )
    if der_unv is None:
        return AuditResult(target=label, reachable=False, chain_error=conn_err, status="UNREACHABLE")

    meta = inspect_cert_der(der_unv)
    return AuditResult(
        target=label,
        reachable=True,
        chain_valid=False,
        chain_error=verify_err,
        tls_version=tls_ver_unv,
        cipher=cipher_unv,
        status="CHAIN_ERROR",
        **meta,
    )


def print_table(results: Iterable[AuditResult]) -> None:
    """Print a compact, colorized summary to stdout without ugly line wrapping."""
    rows = list(results)
    print()
    for r in rows:
        days_str = f"{r.days_remaining}d" if r.days_remaining is not None else "-"
        chain_str = f"{GREEN}OK{RESET}" if r.chain_valid else (f"{RED}FAIL{RESET}" if r.chain_valid is False else "-")
        tls_str = r.tls_version or "-"
        cipher_str = r.cipher or "-"
        key_str = r.key_type or "-"
        print(f"{BOLD}{CYAN}{r.target}{RESET}  [{_color_status(r.status)}]")
        print(f"  Expires : {days_str} ({r.not_after_utc or '-'})  |  Chain: {chain_str}")
        print(f"  TLS     : {tls_str}  |  Cipher: {cipher_str}  |  Key: {key_str}")
        if r.issuer:
            print(f"  Issuer  : {DIM}{r.issuer}{RESET}")
        if r.chain_valid is False and r.chain_error:
            print(f"  {RED}Error   : {r.chain_error}{RESET}")
        print()


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only TLS, cert chain, and expiry auditor.")
    parser.add_argument("targets", nargs="*", help="Endpoints as host or host:port")
    parser.add_argument("--file", help="Path to a text file with one target per line")
    parser.add_argument("--ca-file", help="Optional custom Root CA PEM (for AD CS or Lab Root CA)")
    parser.add_argument("--connect-ip", help="Override target IP while keeping hostname/SNI (like hosts file)")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of table")
    parser.add_argument("--timeout", type=float, default=8.0, help="Connection timeout in seconds")
    args = parser.parse_args()

    targets = list(args.targets)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)

    if not targets:
        parser.error("Provide at least one target or --file")

    results = [
        audit_target(t, timeout=args.timeout, ca_file=args.ca_file, connect_ip=args.connect_ip)
        for t in targets
    ]
    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        print_table(results)

    has_issues = any(r.status in {"CRITICAL", "CHAIN_ERROR", "UNREACHABLE"} for r in results)
    return 1 if has_issues else 0


if __name__ == "__main__":
    sys.exit(main())
