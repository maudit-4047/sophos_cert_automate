"""Unattended after-hours WAF certificate sync with pre-change backup, live verification, and auto-rollback.

Designed to be triggered nightly by Windows Task Scheduler after win-acme renews the .pfx.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
import time
from pathlib import Path

from cert_audit import audit_target
from sophos_api import (
    CYAN,
    GREEN,
    RED,
    RESET,
    YELLOW,
    SophosAPIError,
    build_client,
    extract_pfx_to_pem,
    validate_cert_bundle,
)


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_state(state_file: Path) -> dict:
    if state_file.exists():
        return json.loads(state_file.read_text(encoding="utf-8"))
    return {}


def save_state(state_file: Path, state: dict) -> None:
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Unattended .pfx -> Sophos WAF sync with auto-rollback.")
    parser.add_argument("--rule", required=True, help="Sophos WAF FirewallRule name")
    parser.add_argument("--pfx", required=True, type=Path, help="Path to .pfx exported by win-acme / AD CS")
    parser.add_argument("--pfx-pass", default="", help="Password for .pfx (if encrypted)")
    parser.add_argument("--verify-host", required=True, help="Hostname (or host:port) to verify live after rotation")
    parser.add_argument("--connect-ip", help="Optional IP override for --verify-host (for lab testing)")
    parser.add_argument("--prefix", default="waf_cert", help="Prefix for uploaded SFOS cert name")
    parser.add_argument("--state-file", type=Path, default=Path("sync_state.json"), help="Tracks last synced .pfx hash")
    parser.add_argument("--force", action="store_true", help="Run even if .pfx hash has not changed")
    parser.add_argument("--dry-run", action="store_true", help="Simulate without modifying SFOS")
    args = parser.parse_args()

    if not args.pfx.exists():
        print(f"{RED}PFX not found: {args.pfx}{RESET}")
        return 1

    pfx_hash = file_sha256(args.pfx)
    state = load_state(args.state_file)
    if not args.force and state.get(args.rule, {}).get("pfx_sha256") == pfx_hash:
        print(f"{CYAN}No change in {args.pfx.name} for '{args.rule}' — skipping rotation.{RESET}")
        return 0

    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    new_cert_name = f"{args.prefix}_{stamp}"

    # 1. Extract & validate .pfx locally before touching SFOS
    cert_p, key_p = extract_pfx_to_pem(args.pfx, args.pfx_pass or None, Path("test_certs") / "extracted", new_cert_name)
    info = validate_cert_bundle(cert_p, key_p, allow_single_self_signed=True)
    print(f"{GREEN}Pre-flight OK:{RESET} {info['subject']} ({info['days_remaining']}d remaining, chain={info['cert_count']} certs)")

    if args.dry_run:
        print(f"{CYAN}[DRY-RUN] Would backup SFOS, upload '{new_cert_name}', update '{args.rule}', and verify '{args.verify_host}'.{RESET}")
        return 0

    client = build_client()

    # 2. Pre-change failover config backup
    bak_dir = client.backup_config(Path("backups"))
    print(f"{GREEN}Backup saved:{RESET} {bak_dir}")

    # 3. Upload & rebind (keeping old cert on SFOS for instant rollback)
    client.upload_certificate(new_cert_name, cert_p, key_p)
    old_cert, bind_msg = client.rebind_waf_cert(args.rule, new_cert_name)
    print(f"{GREEN}{bind_msg}{RESET} (previous cert kept for rollback: {old_cert})")

    # 4. Wait briefly for WAF reload, then verify live TLS + chain
    time.sleep(5)
    audit = audit_target(args.verify_host, connect_ip=args.connect_ip)
    if audit.status in {"OK", "WARNING"} and audit.chain_valid:
        print(f"{GREEN}Live verification PASSED:{RESET} {audit.target} [{audit.status}, Chain: OK, {audit.days_remaining}d]")
        state[args.rule] = {
            "cert_name": new_cert_name,
            "pfx_sha256": pfx_hash,
            "updated_at": stamp,
        }
        save_state(args.state_file, state)
        return 0

    # 5. Auto-rollback if live verification failed
    print(f"{RED}Live verification FAILED ({audit.status}: {audit.chain_error}). Rolling back to '{old_cert}'...{RESET}")
    if old_cert:
        try:
            _, rb_msg = client.rebind_waf_cert(args.rule, old_cert)
            print(f"{YELLOW}Rollback complete:{RESET} {rb_msg}")
        except SophosAPIError as exc:
            print(f"{RED}CRITICAL: Rollback also failed: {exc}{RESET}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
