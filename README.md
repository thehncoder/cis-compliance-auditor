# Automated CIS Benchmark & Security Compliance Auditor

Cross-platform host baseline compliance auditor evaluating **Windows Server/Endpoint** and **Linux (RHEL/Ubuntu)** systems against **52 CIS Level 1 hardening controls**, with automated gap mapping to **NIST CSF**, **NIST SP 800-53**, and **ISO/IEC 27001:2022**.

---

## Architecture

```
Windows Collector (PowerShell)        Linux Collector (Bash)
auditors/windows_cis_audit.ps1        auditors/linux_cis_audit.sh
            │                                     │
            └──────────────┬──────────────────────┘
                           ▼
             [Standardized Host JSON Snapshot]
                           │
                           ▼
            [CIS Catalog & Compliance Mapper]
        52 Controls (Account Policies, Audit Logging,
         Unneeded Services, Access Permissions & ACLs)
                           │
        ┌──────────────────┼──────────────────┐
        ▼                  ▼                  ▼
  NIST CSF / SP 800-53   Executive          Dry-Run-Safe
  & ISO 27001 Gap Map    Scorecards         Remediation Scripts
                         (.json/.md/.html)  (.ps1 / .sh)
```

---

## Audited Security Domains (52 Controls)

1. **Account & Lockout Policies**: Password history, max age, minimum length, lockout threshold/duration, Guest account status, Linux `pam_pwquality` & `pam_faillock`.
2. **Audit Logging & Telemetry**: Credential validation, Logon events, Process Creation (`4688`), Audit Policy Change, Windows Defender real-time protection, PowerShell Script Block Logging, Linux `auditd`, `rsyslog`, and `/etc/passwd` + `/etc/sudoers` audit rules.
3. **Unneeded Services & Network Hardening**: Print Spooler (`Spooler`), Remote Registry, SSDP Discovery, SMBv1 (`EternalBlue`), Windows Firewall profiles (Domain/Private/Public), Linux `telnet`, `cups`, `avahi`, `sysctl` (`ip_forward`, `accept_redirects`, `tcp_syncookies`), and UFW/firewalld.
4. **Access Permissions & Hardening**: Anonymous SAM/share enumeration, NTLMv2 enforcement (`LmCompatibilityLevel=5`), UAC Admin Approval Mode, RDP NLA, SSH `PermitRootLogin no`, `/etc/shadow` & `/etc/passwd` permissions, ASLR, and world-writable file checks.

---

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Inspect the 52-Control Catalog
```bash
python -m src.cli catalog
```

### 3. Run Sample Enterprise Compliance Gap Analysis (Windows + Linux)
```bash
python -m src.cli demo
```
Generates scorecards and dry-run remediation scripts inside `reports/`.

### 4. Audit the Local Host Live (Read-Only)
```bash
python -m src.cli audit-local
```
*(Runs `auditors/windows_cis_audit.ps1` on Windows or `auditors/linux_cis_audit.sh` on Linux without modifying system state.)*

### 5. Run Automated Tests
```bash
pytest -v
```
