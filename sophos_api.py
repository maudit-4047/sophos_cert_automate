"""Sophos Firewall (SFOS) XML API client for certificate inspection & automation.

Designed for testing against a local Sophos Firewall lab (e.g. 172.16.16.16:4444).
Always verify in your lab before ever running against production.
"""

from __future__ import annotations

import argparse
import datetime as dt
import io
import ipaddress
import json
import os
import sys
import tarfile
import warnings
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

if os.name == "nt":
    os.system("")

GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
RESET = "\033[0m"


def xml_to_dict(elem: ET.Element) -> dict | str | None:
    """Convert an ElementTree element into a clean Python dict for JSON display."""
    children = list(elem)
    if not children:
        text = elem.text.strip() if elem.text else ""
        return text if text else None
    result: dict[str, object] = {}
    for child in children:
        val = xml_to_dict(child)
        if child.tag in result:
            existing = result[child.tag]
            if isinstance(existing, list):
                existing.append(val)
            else:
                result[child.tag] = [existing, val]
        else:
            result[child.tag] = val
    return result


def colorize_json(obj: object) -> str:
    """Pretty-print JSON with light ANSI coloring for keys and strings."""
    raw = json.dumps(obj, indent=2)
    lines = []
    for line in raw.splitlines():
        if '": ' in line:
            k, v = line.split('": ', 1)
            lines.append(f"{CYAN}{k}\"{RESET}: {GREEN}{v}{RESET}")
        else:
            lines.append(line)
    return "\n".join(lines)

# Lab firewalls use a self-signed :4444 cert by default.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class SophosAPIError(RuntimeError):
    """Raised when the Sophos XML API returns an error status."""


def validate_cert_bundle(cert_pem: Path, key_pem: Path, allow_single_self_signed: bool = True) -> dict[str, object]:
    """Validate PEM cert+key match, expiry, and intermediate chain before uploading to SFOS."""
    cert_bytes = cert_pem.read_bytes()
    certs = x509.load_pem_x509_certificates(cert_bytes)
    if not certs:
        raise SophosAPIError(f"No X.509 certificates found in {cert_pem}")

    leaf = certs[0]
    key = serialization.load_pem_private_key(key_pem.read_bytes(), password=None)

    # 1. Verify private key matches leaf public key
    leaf_pub = leaf.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    key_pub = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if leaf_pub != key_pub:
        raise SophosAPIError(f"Private key {key_pem.name} does NOT match certificate {cert_pem.name}!")

    # 2. Check expiry
    now = dt.datetime.now(dt.timezone.utc)
    days_left = (leaf.not_valid_after_utc - now).days
    if days_left < 0:
        raise SophosAPIError(f"Certificate {cert_pem.name} is already EXPIRED ({days_left} days)!")

    # 3. Check chain completeness (leaf + intermediate CA)
    is_self_signed = leaf.issuer == leaf.subject
    has_chain = len(certs) >= 2
    if not is_self_signed and not has_chain and not allow_single_self_signed:
        raise SophosAPIError(
            f"Certificate {cert_pem.name} is CA-signed but missing intermediate CA chain (only 1 cert in PEM)."
        )

    return {
        "subject": leaf.subject.rfc4514_string(),
        "issuer": leaf.issuer.rfc4514_string(),
        "days_remaining": days_left,
        "cert_count": len(certs),
        "is_self_signed": is_self_signed,
        "has_intermediate_chain": has_chain,
    }


def extract_pfx_to_pem(pfx_path: Path, password: str | None, out_dir: Path, base_name: str) -> tuple[Path, Path]:
    """Extract a .pfx/.p12 (win-acme or AD CS export) into full-chain .pem + .key files."""
    pwd_bytes = password.encode("utf-8") if password else None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        private_key, leaf_cert, additional_certs = pkcs12.load_key_and_certificates(
            pfx_path.read_bytes(), pwd_bytes
        )
    if private_key is None or leaf_cert is None:
        raise SophosAPIError(f"PFX {pfx_path} is missing a private key or leaf certificate.")

    out_dir.mkdir(parents=True, exist_ok=True)
    cert_out = out_dir / f"{base_name}.pem"
    key_out = out_dir / f"{base_name}.key"

    # Include leaf + intermediate CAs only (exclude self-signed Root CAs so TLS handshakes stay clean).
    chain_bytes = leaf_cert.public_bytes(serialization.Encoding.PEM)
    for ca_cert in additional_certs or []:
        if ca_cert.issuer != ca_cert.subject:
            chain_bytes += ca_cert.public_bytes(serialization.Encoding.PEM)

    cert_out.write_bytes(chain_bytes)
    key_out.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_out, key_out


class SophosClient:
    """Minimal wrapper around the SFOS XML APIController endpoint."""

    def __init__(self, host: str, username: str, password: str, port: int = 4444, verify_tls: bool = False) -> None:
        self.base_url = f"https://{host}:{port}/webconsole/APIController"
        self.username = username
        self.password = password
        self.verify_tls = verify_tls

    def _login_xml(self) -> str:
        return (
            f"<Login><Username>{xml_escape(self.username)}</Username>"
            f"<Password>{xml_escape(self.password)}</Password></Login>"
        )

    def send_xml(self, body_xml: str, files: dict | None = None) -> ET.Element:
        """Send an XML request to APIController and return the parsed XML root."""
        payload = f'<?xml version="1.0" encoding="UTF-8"?><Request>{self._login_xml()}{body_xml}</Request>'
        if files is not None:
            multipart = {"reqxml": (None, payload, "text/xml"), **files}
            resp = requests.post(
                self.base_url,
                files=multipart,
                verify=self.verify_tls,
                timeout=30,
            )
        else:
            resp = requests.post(
                self.base_url,
                data={"reqxml": payload},
                verify=self.verify_tls,
                timeout=30,
            )
        resp.raise_for_status()
        xml_bytes = resp.content
        if tarfile.is_tarfile(io.BytesIO(xml_bytes)):
            with tarfile.open(fileobj=io.BytesIO(xml_bytes), mode="r:*") as tf:
                xml_member = next(
                    (m for m in tf.getmembers() if m.isfile() and m.name.lower().endswith(".xml")),
                    None,
                )
                if xml_member is None:
                    names = [m.name for m in tf.getmembers()]
                    raise SophosAPIError(f"SFOS returned a tar archive with no XML file: {names}")
                extracted = tf.extractfile(xml_member)
                assert extracted is not None
                xml_bytes = extracted.read()

        try:
            root = ET.fromstring(xml_bytes.decode("utf-8", errors="replace"))
        except ET.ParseError as exc:
            preview = xml_bytes[:300].decode("utf-8", errors="replace").strip().replace("\n", " ")
            raise SophosAPIError(
                f"SFOS returned non-XML response (HTTP {resp.status_code}): {preview}"
            ) from exc

        login_status = root.find("./Login/status")
        if login_status is not None and login_status.text != "Authentication Successful":
            raise SophosAPIError(f"Login failed: {login_status.text}")
        return root

    def get_entity_raw(self, entity: str) -> str:
        """Fetch raw XML for any SFOS API entity (e.g. AdminSettings, WebServer)."""
        root = self.send_xml(f"<Get><{entity}/></Get>")
        return ET.tostring(root, encoding="unicode")

    def backup_config(self, out_dir: Path, entities: list[str] | None = None) -> Path:
        """Save timestamped XML + JSON config snapshots for pre-change failover."""
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        target_dir = out_dir / stamp
        target_dir.mkdir(parents=True, exist_ok=True)
        targets = entities or ["FirewallRule", "Certificate", "AdminSettings", "IPHost", "IPsecConnection"]

        for entity in targets:
            try:
                raw_xml = self.get_entity_raw(entity)
                (target_dir / f"{entity}.xml").write_text(raw_xml, encoding="utf-8")
                root = ET.fromstring(raw_xml)
                (target_dir / f"{entity}.json").write_text(
                    json.dumps({root.tag: xml_to_dict(root)}, indent=2), encoding="utf-8"
                )
            except Exception as exc:
                (target_dir / f"{entity}.error.txt").write_text(str(exc), encoding="utf-8")
        return target_dir

    def trigger_bak_backup(
        self,
        encryption_password: str,
        prefix: str = "API_PreChange",
        mode: str = "Local",
        ftp_server: str = "",
        ftp_user: str = "",
        ftp_pass: str = "",
        ftp_path: str = "/",
        email: str = "",
        dry_run: bool = False,
    ) -> str:
        """Trigger an immediate .bak backup on SFOS via <BackupRestore_Now> (Local, FTP, or Mail)."""
        if len(encryption_password) < 8:
            raise SophosAPIError("Backup encryption password must be at least 8 characters.")
        if mode not in {"Local", "FTP", "Mail"}:
            raise SophosAPIError("Backup mode must be 'Local', 'FTP', or 'Mail'.")
        if mode == "FTP" and not ftp_server:
            raise SophosAPIError("--ftp-server is required when --mode FTP.")
        if mode == "Mail" and not email:
            raise SophosAPIError("--email is required when --mode Mail.")

        if dry_run:
            return f"[DRY-RUN] Would trigger {mode} .bak backup with prefix '{prefix}'"

        extra_tags = ""
        if mode == "FTP":
            extra_tags = (
                f"<FTPServer>{xml_escape(ftp_server)}</FTPServer>"
                f"<Username>{xml_escape(ftp_user)}</Username>"
                f"<Password>{xml_escape(ftp_pass)}</Password>"
                f"<FtpPath>{xml_escape(ftp_path)}</FtpPath>"
            )
        elif mode == "Mail":
            extra_tags = f"<EmailAddress>{xml_escape(email)}</EmailAddress>"

        body = (
            "<Set>"
            "<BackupRestore_Now>"
            "<ScheduleBackup>"
            f"<BackupMode>{mode}</BackupMode>"
            f"<BackupPrefix>{xml_escape(prefix[:32])}</BackupPrefix>"
            f"{extra_tags}"
            "<BackupFrequency>Never</BackupFrequency>"
            f"<EncryptionPassword>{xml_escape(encryption_password)}</EncryptionPassword>"
            "</ScheduleBackup>"
            "</BackupRestore_Now>"
            "</Set>"
        )
        root = self.send_xml(body)
        status = root.find(".//Status")
        code = status.attrib.get("code", "") if status is not None else ""
        msg = status.text if status is not None else ET.tostring(root, encoding="unicode")
        if code != "200":
            raise SophosAPIError(f"Backup trigger failed (code={code}): {msg}")
        return f"Triggered {mode} .bak backup ('{prefix}'): {msg}"

    def get_certificates(self, raw: bool = False) -> list[dict[str, str]] | str:
        """List all certificates currently stored on the Sophos firewall."""
        root = self.send_xml("<Get><Certificate/></Get>")
        if raw:
            return ET.tostring(root, encoding="unicode")
        certs: list[dict[str, str]] = []
        for elem in root.findall(".//Certificate"):
            certs.append(
                {
                    "name": elem.findtext("Name", ""),
                    "issuer": elem.findtext("Issuer", ""),
                    "valid_from": elem.findtext("ValidFrom", ""),
                    "valid_upto": elem.findtext("ValidUpto", ""),
                }
            )
        return certs

    def upload_certificate(self, name: str, cert_pem: Path, key_pem: Path, dry_run: bool = False) -> str:
        """Validate bundle locally, then upload PEM certificate + private key to SFOS."""
        info = validate_cert_bundle(cert_pem, key_pem)
        if not info["is_self_signed"] and not info["has_intermediate_chain"]:
            print(
                f"{YELLOW}Warning: CA-signed cert '{cert_pem.name}' has only 1 cert (no intermediate chain).{RESET}"
            )
        remote_cert_name = f"{name}.pem"
        remote_key_name = f"{name}.key"
        body = (
            "<Set operation='add'>"
            "<Certificate>"
            f"<Name>{name}</Name>"
            "<Action>UploadCertificate</Action>"
            "<CertificateFormat>pem</CertificateFormat>"
            "<Password></Password>"
            f"<CertificateFile>{remote_cert_name}</CertificateFile>"
            f"<PrivateKeyFile>{remote_key_name}</PrivateKeyFile>"
            "</Certificate>"
            "</Set>"
        )
        if dry_run:
            return f"[DRY-RUN] Would upload cert '{name}' ({remote_cert_name}, {remote_key_name})"

        with cert_pem.open("rb") as cf, key_pem.open("rb") as kf:
            files = {
                remote_cert_name: (remote_cert_name, cf, "application/x-pem-file"),
                remote_key_name: (remote_key_name, kf, "application/octet-stream"),
            }
            root = self.send_xml(body, files=files)

        status = root.find(".//Status")
        code = status.attrib.get("code", "") if status is not None else ""
        msg = status.text if status is not None else ET.tostring(root, encoding="unicode")
        if code != "200":
            raise SophosAPIError(f"Upload failed (code={code}): {msg}")
        return f"Uploaded '{name}': {msg}"

    def delete_certificate(self, name: str, dry_run: bool = False) -> str:
        """Delete an unbound certificate from SFOS."""
        body = f"<Remove><Certificate><Name>{name}</Name></Certificate></Remove>"
        if dry_run:
            return f"[DRY-RUN] Would delete cert '{name}'"

        root = self.send_xml(body)
        status = root.find(".//Status")
        code = status.attrib.get("code", "") if status is not None else ""
        msg = status.text if status is not None else ET.tostring(root, encoding="unicode")
        if code != "200":
            raise SophosAPIError(f"Delete failed (code={code}): {msg}")
        return f"Deleted '{name}': {msg}"

    def get_admin_cert_name(self) -> str:
        """Return the certificate name currently bound to WebAdmin/UserPortal/VPNPortal."""
        root = self.send_xml("<Get><AdminSettings/></Get>")
        elem = root.find(".//WebAdminSettings/Certificate")
        return elem.text.strip() if elem is not None and elem.text else ""

    def get_waf_rules(self) -> list[dict[str, str]]:
        """List HTTPBased (WAF) FirewallRule entries and their bound certificates."""
        root = self.send_xml("<Get><FirewallRule/></Get>")
        rules: list[dict[str, str]] = []
        for rule in root.findall(".//FirewallRule"):
            if rule.findtext("PolicyType") != "HTTPBased":
                continue
            http_pol = rule.find("./HTTPBasedPolicy")
            cert_name = ""
            listen_port = ""
            if http_pol is not None:
                cert_name = (
                    http_pol.findtext("HTTPSCertificate")
                    or http_pol.findtext("Certificate")
                    or ""
                )
                listen_port = http_pol.findtext("ListenPort", "")
            rules.append(
                {
                    "name": rule.findtext("Name", ""),
                    "status": rule.findtext("Status", ""),
                    "listen_port": listen_port,
                    "certificate": cert_name,
                }
            )
        return rules

    def rebind_waf_cert(self, rule_name: str, cert_name: str, dry_run: bool = False) -> tuple[str, str]:
        """Rebind an existing WAF FirewallRule to an already-uploaded cert. Returns (old_cert, log_msg)."""
        root = self.send_xml("<Get><FirewallRule/></Get>")
        target_rule = next(
            (r for r in root.findall(".//FirewallRule") if r.findtext("Name") == rule_name),
            None,
        )
        if target_rule is None:
            raise SophosAPIError(f"WAF FirewallRule '{rule_name}' not found.")
        if target_rule.findtext("PolicyType") != "HTTPBased":
            raise SophosAPIError(f"FirewallRule '{rule_name}' is not an HTTPBased (WAF) rule.")

        http_pol = target_rule.find("./HTTPBasedPolicy")
        if http_pol is None:
            raise SophosAPIError(f"HTTPBasedPolicy block missing in '{rule_name}'.")

        cert_elem = http_pol.find("./HTTPSCertificate")
        if cert_elem is None:
            cert_elem = http_pol.find("./Certificate")
        if cert_elem is None:
            raise SophosAPIError(f"No HTTPSCertificate/Certificate tag found in '{rule_name}'.")

        old_cert = cert_elem.text.strip() if cert_elem.text else ""
        if dry_run:
            return old_cert, f"[DRY-RUN] Would update WAF rule '{rule_name}' from '{old_cert}' to '{cert_name}'"

        cert_elem.text = cert_name
        target_rule.attrib.pop("transactionid", None)
        body = f"<Set operation='update'>{ET.tostring(target_rule, encoding='unicode')}</Set>"
        res_root = self.send_xml(body)
        status = res_root.find(".//Status")
        code = status.attrib.get("code", "") if status is not None else ""
        msg = status.text if status is not None else ET.tostring(res_root, encoding="unicode")
        if code != "200":
            raise SophosAPIError(f"WAF update failed (code={code}): {msg}")
        return old_cert, f"Updated WAF rule '{rule_name}' to '{cert_name}': {msg}"

    def rotate_waf_cert(
        self,
        rule_name: str,
        new_cert_name: str,
        cert_pem: Path,
        key_pem: Path,
        delete_old: bool = False,
        dry_run: bool = False,
    ) -> list[str]:
        """Upload a new cert, rebind a specific WAF FirewallRule, and optionally delete the old cert."""
        logs: list[str] = []
        logs.append(self.upload_certificate(new_cert_name, cert_pem, key_pem, dry_run=dry_run))
        old_cert, bind_msg = self.rebind_waf_cert(rule_name, new_cert_name, dry_run=dry_run)
        logs.insert(0, f"WAF rule '{rule_name}' current cert: {old_cert or '(none)'}")
        logs.append(bind_msg)

        if delete_old and old_cert and old_cert not in {new_cert_name, "ApplianceCertificate"}:
            logs.append(self.delete_certificate(old_cert, dry_run=dry_run))
        return logs

    def bind_admin_cert(self, name: str, dry_run: bool = False) -> str:
        """DISABLED: Updating AdminSettings via API on SFOS 22.0.3 MR-3 resets config (code 532)."""
        raise SophosAPIError(
            "DISABLED FOR SAFETY: <Set operation='update'><AdminSettings> reproducibly resets/disables "
            "API config on SFOS 22.0.3 MR-3. See CHANGELOG.md #5. Use WebServer/WAF rules instead."
        )

    def rotate_admin_cert(
        self, new_name: str, cert_pem: Path, key_pem: Path, delete_old: bool = False, dry_run: bool = False
    ) -> list[str]:
        """Full rotation: upload new cert -> rebind AdminSettings -> optionally delete old cert."""
        logs: list[str] = []
        old_name = self.get_admin_cert_name()
        logs.append(f"Current bound cert: {old_name or '(unknown)'}")
        logs.append(self.upload_certificate(new_name, cert_pem, key_pem, dry_run=dry_run))
        logs.append(self.bind_admin_cert(new_name, dry_run=dry_run))
        if delete_old and old_name and old_name not in {new_name, "ApplianceCertificate"}:
            logs.append(self.delete_certificate(old_name, dry_run=dry_run))
        return logs


def generate_test_cert(
    out_dir: Path, common_name: str = "lab-test.local", pfx_pass: str | None = None
) -> tuple[Path, Path, Path | None]:
    """Generate a self-signed RSA-2048 cert + key (and optional .pfx) for lab testing."""
    out_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(common_name), x509.IPAddress(ipaddress.ip_address("172.16.16.16"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_path = out_dir / f"{common_name}.crt"
    key_path = out_dir / f"{common_name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    pfx_path: Path | None = None
    if pfx_pass is not None:
        pfx_path = out_dir / f"{common_name}.pfx"
        enc = (
            serialization.BestAvailableEncryption(pfx_pass.encode("utf-8"))
            if pfx_pass
            else serialization.NoEncryption()
        )
        pfx_path.write_bytes(pkcs12.serialize_key_and_certificates(common_name.encode("utf-8"), key, cert, None, enc))
    return cert_path, key_path, pfx_path


def generate_test_ca_chain(
    out_dir: Path, common_name: str = "172.16.16.16", pfx_pass: str = "LabPass123"
) -> tuple[Path, Path, Path, Path]:
    """Generate a 2-tier Root CA -> Intermediate CA -> Leaf cert+chain .pfx for full-chain testing."""
    out_dir.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)

    # 1. Root CA
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lab Root CA")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(root_key, hashes.SHA256())
    )

    # 2. Intermediate CA
    int_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    int_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lab Intermediate CA")])
    int_cert = (
        x509.CertificateBuilder()
        .subject_name(int_name)
        .issuer_name(root_name)
        .public_key(int_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_key, hashes.SHA256())
    )

    # 3. Leaf cert signed by Intermediate CA (includes IP SAN 172.16.16.16 + DNS SAN)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    san_items: list[x509.GeneralName] = [x509.IPAddress(ipaddress.ip_address("172.16.16.16"))]
    try:
        ipaddress.ip_address(common_name)
    except ValueError:
        san_items.append(x509.DNSName(common_name))

    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(int_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_items), critical=False)
        .sign(int_key, hashes.SHA256())
    )

    root_pem = out_dir / "lab_root_ca.crt"
    chain_pem = out_dir / "lab_chain_full.pem"
    leaf_key_pem = out_dir / "lab_chain.key"
    pfx_path = out_dir / "lab_chain.pfx"

    root_pem.write_bytes(root_cert.public_bytes(serialization.Encoding.PEM))
    chain_pem.write_bytes(
        leaf_cert.public_bytes(serialization.Encoding.PEM) + int_cert.public_bytes(serialization.Encoding.PEM)
    )
    leaf_key_pem.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    enc = serialization.BestAvailableEncryption(pfx_pass.encode("utf-8")) if pfx_pass else serialization.NoEncryption()
    pfx_path.write_bytes(
        pkcs12.serialize_key_and_certificates(b"lab-chain", leaf_key, leaf_cert, [int_cert], enc)
    )
    return root_pem, chain_pem, leaf_key_pem, pfx_path


def load_env_file(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from .env if present."""
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def build_client() -> SophosClient:
    load_env_file(Path(__file__).parent / ".env")
    host = os.environ.get("SOPHOS_HOST", "172.16.16.16")
    port = int(os.environ.get("SOPHOS_PORT", "4444"))
    user = os.environ.get("SOPHOS_USER", "admin")
    password = os.environ.get("SOPHOS_PASS", "")
    if not password:
        raise SystemExit("Set SOPHOS_PASS in .env or environment variables first.")
    return SophosClient(host=host, username=user, password=password, port=port)


def _resolve_cert_paths(args: argparse.Namespace, base_name: str) -> tuple[Path, Path]:
    """Resolve --cert/--key or extract --pfx into PEM files."""
    if getattr(args, "pfx", None):
        return extract_pfx_to_pem(args.pfx, args.pfx_pass or None, Path("test_certs") / "extracted", base_name)
    if not args.cert or not args.key:
        raise SystemExit("Provide either --pfx OR both --cert and --key.")
    return args.cert, args.key


def main() -> int:
    parser = argparse.ArgumentParser(description="Sophos SFOS XML API certificate helper.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    list_p = sub.add_parser("list-certs", help="List certificates on the Sophos firewall")
    list_p.add_argument("--raw", action="store_true", help="Print raw XML returned by SFOS")

    get_p = sub.add_parser("get-xml", help="Inspect any SFOS entity (e.g. WebServer, FirewallRule)")
    get_p.add_argument("entity", help="SFOS XML entity name")
    get_p.add_argument("--raw", action="store_true", help="Print raw XML instead of colorized JSON")

    gen_p = sub.add_parser("generate-test-cert", help="Create a dummy self-signed cert+key for lab testing")
    gen_p.add_argument("--cn", default="lab-test.local", help="Common Name / DNS SAN")
    gen_p.add_argument("--out", default="test_certs", help="Output directory")
    gen_p.add_argument("--pfx-pass", default=None, help="Also export a .pfx bundle with this password")

    chain_p = sub.add_parser("generate-test-ca-chain", help="Create a 2-tier Root -> Intermediate -> Leaf .pfx")
    chain_p.add_argument("--cn", default="172.16.16.16", help="Leaf CN / SAN")
    chain_p.add_argument("--out", default="test_certs", help="Output directory")
    chain_p.add_argument("--pfx-pass", default="LabPass123", help="PFX password")

    val_p = sub.add_parser("validate-cert", help="Verify cert+key match, expiry, and intermediate chain locally")
    val_p.add_argument("--cert", type=Path, help="Path to PEM certificate")
    val_p.add_argument("--key", type=Path, help="Path to PEM private key")
    val_p.add_argument("--pfx", type=Path, help="Path to .pfx/.p12 bundle (win-acme / AD CS)")
    val_p.add_argument("--pfx-pass", default="", help="Password for .pfx (if encrypted)")

    up_p = sub.add_parser("upload-cert", help="Upload a PEM cert+key (or .pfx) to SFOS")
    up_p.add_argument("--name", required=True, help="Certificate name in SFOS")
    up_p.add_argument("--cert", type=Path, help="Path to PEM certificate")
    up_p.add_argument("--key", type=Path, help="Path to PEM private key")
    up_p.add_argument("--pfx", type=Path, help="Path to .pfx/.p12 bundle instead of --cert/--key")
    up_p.add_argument("--pfx-pass", default="", help="Password for .pfx (if encrypted)")
    up_p.add_argument("--dry-run", action="store_true", help="Print action without calling SFOS")

    del_p = sub.add_parser("delete-cert", help="Delete an unbound certificate from SFOS")
    del_p.add_argument("--name", required=True, help="Certificate name in SFOS")
    del_p.add_argument("--dry-run", action="store_true", help="Print action without calling SFOS")

    sub.add_parser("list-waf-rules", help="List HTTPBased (WAF) rules and their bound certificates")

    bak_p = sub.add_parser("backup-config", help="Save timestamped XML + JSON config backup before changes")
    bak_p.add_argument("--out", default="backups", help="Base directory for backups")

    tbak_p = sub.add_parser("trigger-bak", help="Trigger an immediate .bak backup on SFOS (Local, FTP, or Mail)")
    tbak_p.add_argument("--bak-pass", required=True, help="Encryption password for the .bak file (min 8 chars)")
    tbak_p.add_argument("--prefix", default="API_PreChange", help="Backup filename prefix (max 32 chars)")
    tbak_p.add_argument("--mode", choices=["Local", "FTP", "Mail"], default="Local", help="Backup destination mode")
    tbak_p.add_argument("--ftp-server", default="", help="FTP server IP/hostname (for --mode FTP)")
    tbak_p.add_argument("--ftp-user", default="", help="FTP username")
    tbak_p.add_argument("--ftp-pass", default="", help="FTP password")
    tbak_p.add_argument("--ftp-path", default="/", help="Remote FTP directory path")
    tbak_p.add_argument("--email", default="", help="Destination email address (for --mode Mail)")
    tbak_p.add_argument("--dry-run", action="store_true", help="Print action without calling SFOS")

    rebind_p = sub.add_parser("rebind-waf-cert", help="Switch a WAF rule to an already-uploaded cert (instant rollback)")
    rebind_p.add_argument("--rule", required=True, help="Exact WAF FirewallRule name")
    rebind_p.add_argument("--name", required=True, help="Existing certificate name on SFOS")
    rebind_p.add_argument("--dry-run", action="store_true", help="Print action without modifying SFOS")

    waf_rot_p = sub.add_parser("rotate-waf-cert", help="Upload -> rebind WAF rule -> optionally delete old cert")
    waf_rot_p.add_argument("--rule", required=True, help="Exact WAF FirewallRule name")
    waf_rot_p.add_argument("--name", required=True, help="New certificate name in SFOS")
    waf_rot_p.add_argument("--cert", type=Path, help="Path to PEM certificate")
    waf_rot_p.add_argument("--key", type=Path, help="Path to PEM private key")
    waf_rot_p.add_argument("--pfx", type=Path, help="Path to .pfx/.p12 bundle instead of --cert/--key")
    waf_rot_p.add_argument("--pfx-pass", default="", help="Password for .pfx (if encrypted)")
    waf_rot_p.add_argument("--delete-old", action="store_true", help="Delete previous cert after rebinding")
    waf_rot_p.add_argument("--dry-run", action="store_true", help="Print actions without modifying SFOS")

    bind_p = sub.add_parser("bind-admin-cert", help="Bind an existing SFOS cert to WebAdmin/UserPortal/VPNPortal")
    bind_p.add_argument("--name", required=True, help="Certificate name in SFOS")
    bind_p.add_argument("--dry-run", action="store_true", help="Print action without calling SFOS")

    rot_p = sub.add_parser("rotate-admin-cert", help="Upload -> bind -> optionally delete old Admin/Portal cert")
    rot_p.add_argument("--name", required=True, help="New certificate name in SFOS")
    rot_p.add_argument("--cert", required=True, type=Path, help="Path to PEM certificate")
    rot_p.add_argument("--key", required=True, type=Path, help="Path to PEM private key")
    rot_p.add_argument("--delete-old", action="store_true", help="Delete previous cert (skips ApplianceCertificate)")
    rot_p.add_argument("--dry-run", action="store_true", help="Print actions without calling SFOS")

    args = parser.parse_args()

    if args.cmd == "generate-test-cert":
        cert_p, key_p, pfx_p = generate_test_cert(Path(args.out), common_name=args.cn, pfx_pass=args.pfx_pass)
        print(f"Generated:\n  Cert: {cert_p}\n  Key:  {key_p}")
        if pfx_p:
            print(f"  PFX:  {pfx_p}")
        return 0

    if args.cmd == "generate-test-ca-chain":
        root_p, chain_p, key_p, pfx_p = generate_test_ca_chain(
            Path(args.out), common_name=args.cn, pfx_pass=args.pfx_pass
        )
        print(f"Generated 2-tier CA chain:\n  Root CA: {root_p}\n  FullPEM: {chain_p}\n  Key:     {key_p}\n  PFX:     {pfx_p}")
        return 0

    if args.cmd == "validate-cert":
        cert_p, key_p = _resolve_cert_paths(args, "validated")
        info = validate_cert_bundle(cert_p, key_p)
        chain_label = f"{GREEN}YES ({info['cert_count']} certs){RESET}" if info["has_intermediate_chain"] else (
            f"{YELLOW}Self-signed (1 cert){RESET}" if info["is_self_signed"] else f"{RED}MISSING INTERMEDIATE CA{RESET}"
        )
        print(f"{GREEN}Key Match : OK{RESET}")
        print(f"Subject   : {info['subject']}")
        print(f"Issuer    : {info['issuer']}")
        print(f"Expires   : {info['days_remaining']} days remaining")
        print(f"Full Chain: {chain_label}")
        return 0

    client = build_client()

    if args.cmd == "get-xml":
        raw_xml = client.get_entity_raw(args.entity)
        if args.raw:
            print(raw_xml)
        else:
            root = ET.fromstring(raw_xml)
            print(colorize_json({root.tag: xml_to_dict(root)}))
        return 0

    if args.cmd == "list-certs":
        if args.raw:
            print(client.get_certificates(raw=True))
            return 0
        for c in client.get_certificates():
            print(f"{GREEN}•{RESET} {CYAN}{c['name']}{RESET}")
        return 0

    if args.cmd == "upload-cert":
        cert_p, key_p = _resolve_cert_paths(args, args.name)
        print(f"{GREEN}{client.upload_certificate(args.name, cert_p, key_p, dry_run=args.dry_run)}{RESET}")
        return 0

    if args.cmd == "delete-cert":
        print(f"{YELLOW}{client.delete_certificate(args.name, dry_run=args.dry_run)}{RESET}")
        return 0

    if args.cmd == "list-waf-rules":
        rules = client.get_waf_rules()
        if not rules:
            print(f"{YELLOW}No HTTPBased (WAF) rules found.{RESET}")
        for r in rules:
            print(f"{GREEN}•{RESET} {CYAN}{r['name']}{RESET} (port {r['listen_port']}, {r['status']}) -> cert: {YELLOW}{r['certificate']}{RESET}")
        return 0

    if args.cmd == "backup-config":
        bak_dir = client.backup_config(Path(args.out))
        print(f"{GREEN}Saved config snapshot to: {bak_dir}{RESET}")
        return 0

    if args.cmd == "trigger-bak":
        msg = client.trigger_bak_backup(
            args.bak_pass,
            prefix=args.prefix,
            mode=args.mode,
            ftp_server=args.ftp_server,
            ftp_user=args.ftp_user,
            ftp_pass=args.ftp_pass,
            ftp_path=args.ftp_path,
            email=args.email,
            dry_run=args.dry_run,
        )
        print(f"{GREEN}{msg}{RESET}")
        return 0

    if args.cmd == "rebind-waf-cert":
        old_cert, msg = client.rebind_waf_cert(args.rule, args.name, dry_run=args.dry_run)
        print(f"{CYAN}Previous cert: {old_cert}{RESET}")
        print(f"{GREEN}{msg}{RESET}")
        return 0

    if args.cmd == "rotate-waf-cert":
        cert_p, key_p = _resolve_cert_paths(args, args.name)
        for line in client.rotate_waf_cert(
            args.rule,
            args.name,
            cert_p,
            key_p,
            delete_old=args.delete_old,
            dry_run=args.dry_run,
        ):
            print(f"{GREEN}{line}{RESET}")
        return 0

    if args.cmd == "bind-admin-cert":
        print(client.bind_admin_cert(args.name, dry_run=args.dry_run))
        return 0

    if args.cmd == "rotate-admin-cert":
        for line in client.rotate_admin_cert(
            args.name, args.cert, args.key, delete_old=args.delete_old, dry_run=args.dry_run
        ):
            print(line)
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
