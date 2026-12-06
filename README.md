# Sophos Certificate & TLS Automation Lab

## Setup
1. Install Python dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
2. Copy `.env.example` to `.env` and set your lab firewall `SOPHOS_PASS`.
3. In your lab Sophos UI (`https://172.16.16.16:4444`):
   - Go to **Administration → API access**
   - Enable **API access** and add `172.16.16.10` to **Allowed IP hosts**.

## Usage
### 1. Read-only TLS & Cert Chain Audit
```powershell
python cert_audit.py 172.16.16.16:4444
```

### 2. List Certificates on Your Lab Firewall
```powershell
python sophos_api.py list-certs
```

### 3. Generate & Upload a Test Certificate
```powershell
python sophos_api.py generate-test-cert --cn lab-test.local
python sophos_api.py upload-cert --name lab_test_20261206 --cert test_certs/lab-test.local.crt --key test_certs/lab-test.local.key --dry-run
python sophos_api.py upload-cert --name lab_test_20261206 --cert test_certs/lab-test.local.crt --key test_certs/lab-test.local.key
```

### 4. Delete an Unbound Certificate
```powershell
python sophos_api.py delete-cert --name lab_test_20261206
```

### 5. Validate a Cert + Key + Full Chain Before Uploading
```powershell
python sophos_api.py validate-cert --cert test_certs/lab-test.local.crt --key test_certs/lab-test.local.key
# Or validate a .pfx exported from win-acme / Windows AD CS:
python sophos_api.py validate-cert --pfx C:\Certs\portal.pfx --pfx-pass "YourPfxPassword"
```

### 6. Rotate WAF Rule (with Rollback) from `.pfx` (win-acme / AD CS)
```powershell
# Rotate without deleting the old cert (keeps instant rollback)
python sophos_api.py rotate-waf-cert --rule Lab-WAF-Test --name portal_20261206 --pfx C:\Certs\portal.pfx --pfx-pass "YourPfxPassword"

# Instant 1-command rollback if needed
python sophos_api.py rebind-waf-cert --rule Lab-WAF-Test --name lab_test_v2
```

## Production Security Notes
- **Cloudflare API Token:** Managed inside `win-acme`'s encrypted vault (Windows DPAPI) — never stored in `.env`. Scope the token to `Zone:Read` + `DNS:Edit` for the specific zone and restrict it by **Client IP Address Filtering**.
- **Sophos API Credentials (`SOPHOS_PASS`):** `.env` is fine for local lab testing (excluded from Git via `.gitignore`), **but on a production server**:
  1. Store `SOPHOS_PASS` using **Windows Credential Manager / DPAPI** (e.g., Python `keyring` or a DPAPI-encrypted secret readable only by the scheduled-task service account) instead of plaintext `.env`.
  2. Create a **dedicated API admin account** on SFOS (do not use `admin`), restrict **Administration → API access** to *only* the automation server's IP, and lock down NTFS permissions on the script directory.
