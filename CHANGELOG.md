# Troubleshooting & Engineering Changelog

## 2026-12-06 — SFOS 22.0.3 MR-3 Lab Setup & XML API

### 1. `xml.etree.ElementTree.ParseError` on `list-certs` (`<Get><Certificate/></Get>`)
- **Symptom:** `SFOS returned non-XML response (HTTP 200): ./0000755... 5ustar root`
- **Root Cause:** SFOS XML API wraps `<Get><Certificate/></Get>` responses inside a `.tar` archive (`Entities.xml` + cert files) rather than plain XML text.
- **Fix:** Updated `SophosClient.send_xml()` in `sophos_api.py` to detect `tarfile.is_tarfile()` on `resp.content` and extract the `.xml` member in memory before parsing. Also added `xml_escape()` on login credentials.

### 2. `SophosAPIError: Upload failed (code=501): Configuration parameters validation failed` (Attempt 1)
- **Symptom:** Uploading a cert with `requests.post(..., data={"reqxml": payload}, files=files)` failed with SFOS error `501`.
- **Root Cause:** For multipart file uploads (`UploadCertificate`), SFOS expects `reqxml` as an explicit multipart part (`("reqxml", (None, payload, "text/xml"))`) inside `files`, not mixed with `data=`.
- **Fix:** Updated `send_xml()` to bundle `reqxml` into the `files` multipart dictionary when uploading files.

### 3. `SophosAPIError: Upload failed (code=501)` (Attempt 2)
- **Symptom:** Even with multipart `reqxml`, `UploadCertificate` still returned `501`.
- **Root Cause:** Inspecting `list-certs --raw` (`APIVersion="2200.1"`) revealed SFOS uses `<CertificateFile>{name}.pem</CertificateFile>`, `<PrivateKeyFile>{name}.key</PrivateKeyFile>`, and includes `<Password></Password>` inside `<Certificate>`.
- **Fix:** Updated `upload_certificate()` to send `{name}.pem`, `{name}.key`, and `<Password></Password>`. **Verified:** `Uploaded 'lab_test_20261206': Configuration applied successfully.`

### 4. `SophosAPIError: Bind failed (code=501)` on `<Set operation="update"><AdminSettings>`
- **Symptom:** Sending a partial `<AdminSettings><WebAdminSettings><Certificate>` block failed validation (`501`).
- **Root Cause:** SFOS XML API requires the full entity XML on `<Set operation="update">` rather than partial fields.
- **Fix:** Updated `bind_admin_cert()` to use the **Get → Mutate → Set** pattern (fetch `<Get><AdminSettings/></Get>`, update `<Certificate>`, and send the full `<AdminSettings>` element back). **Verified:** `Bound WebAdmin/Portal to 'lab_test_v1': Configuration applied successfully.`

### 5. CRITICAL: `<Set operation="update"><AdminSettings>` triggers `Status code="532"` / Appliance Reset on SFOS 22.0.3 MR-3
- **Symptom:** Immediately after `bind-admin-cert` returned `Configuration applied successfully.`, subsequent API calls failed with `Status code="532": You need to enable the API Configuration.` and the WebAdmin reverted to initial setup. Reproduced twice in the lab.
- **Root Cause:** Mutating and re-applying the full `<AdminSettings>` entity via `<Set operation="update">` on SFOS `22.0.3 MR-3` resets/disables configuration state.
- **Fix / Safety Rule:** **Disabled `bind-admin-cert` and `rotate-admin-cert` on `AdminSettings` in `sophos_api.py`.** Never use `<Set operation="update"><AdminSettings>` on any firewall. For production WAF automation, target `<FirewallRule>` (`HTTPBasedPolicy`) instead (which is isolated from global `AdminSettings`).

### 6. End-to-End WAF Certificate Rotation Verified on SFOS 22.0.3 MR-3
- **Verified:** `rotate-waf-cert --rule Lab-WAF-Test --name lab_test_v2 ... --delete-old` cleanly uploaded `lab_test_v2`, updated the `HTTPBased` `FirewallRule`, and deleted `lab_test_v1` (`Configuration applied successfully.`) with zero disruption to firewall state or API access.

### 7. Instant WAF Certificate Rollback Verified (`rebind-waf-cert`)
- **Verified:** Rotated `Lab-WAF-Test` from `lab_test_v2` -> `lab_test_v3` (keeping `lab_test_v2` in SFOS), then rolled back in 1 command via `rebind-waf-cert --rule Lab-WAF-Test --name lab_test_v2` (`Configuration applied successfully.`).

### 8. Full 2-Tier CA Chain & `.pfx` End-to-End Verification Passed (`[OK]` / `Chain: OK`)
- **Verified:** Generated a 2-tier CA (`Lab Root CA -> Lab Intermediate CA -> 172.16.16.16`) `.pfx`, validated `Full Chain: YES (2 certs)` locally, rotated `Lab-WAF-Test` directly from `.pfx`, and verified the live SFOS WAF handshake with `cert_audit.py --ca-file test_certs/lab_root_ca.crt` -> **`[OK]` / `Chain: OK`**.

### 9. Real Production Let's Encrypt (`acme-v02`) + Cloudflare DNS-01 → SFOS WAF Verified
- **Verified:** Issued a live Let's Encrypt certificate (`waf-test.netnuke.com.au`) via `win-acme` + Cloudflare DNS-01 (zero inbound Port 80), ran `backup-config`, extracted `Leaf + Intermediate` (excluding self-signed root) from `.pfx`, and rotated `Lab-WAF-Test` to `le_prod_20261206` (`Configuration applied successfully.`).

### 10. Automated `.bak` Appliance Backup Trigger Verified (`trigger-bak`)
- **Verified:** `trigger-bak --bak-pass ...` triggered an immediate encrypted local `.bak` backup on SFOS `22.0.3 MR-3` via `<BackupRestore_Now>` (`Configuration applied successfully.`).
