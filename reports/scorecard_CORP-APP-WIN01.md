# CIS Compliance Scorecard — `CORP-APP-WIN01` (WINDOWS)

- **Audited At**: `2026-12-01T16:30:00Z`
- **Overall Compliance Score**: **65.4%** (17 Passed / 9 Failed / 0 Elevation Needed)
- **Remediation Script**: `remediate_CORP-APP-WIN01.ps1`

## Category Breakdown
| Security Domain | Passed | Failed | Errors | Compliance % |
| :--- | :---: | :---: | :---: | :---: |
| Access Permissions & Hardening | 4 | 3 | 0 | **57.1%** |
| Account & Lockout Policies | 5 | 2 | 0 | **71.4%** |
| Audit Logging & Telemetry | 4 | 1 | 0 | **80.0%** |
| Unneeded Services & Network Hardening | 4 | 3 | 0 | **57.1%** |

## Governance Framework Gap Summary (Failed Controls)
- **NIST CSF**: `{"DE.CM-1": 2, "PR.AC-1": 1, "PR.AC-4": 1, "PR.AC-7": 1, "PR.DS-2": 1, "PR.IP-1": 3}`
- **NIST SP 800-53**: `{"AC-3": 1, "AC-7": 1, "AU-12": 1, "AU-3": 1, "CM-7": 3, "IA-5": 1, "IA-5(1)": 1}`
- **ISO/IEC 27001**: `{"A.5.15": 1, "A.5.17": 1, "A.8.15": 2, "A.8.24": 1, "A.8.5": 1, "A.8.9": 3}`

## Failed Controls & Remediation Mapping
| CIS ID | Severity | Control | Observed | NIST CSF | NIST 800-53 | ISO 27001 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `WIN-1.1.4` | High | Minimum password length >= 14 characters | `8` | `PR.AC-1` | `IA-5(1)` | `A.5.17` |
| `WIN-1.2.2` | High | Account lockout threshold <= 5 invalid logon attempts | `Never` | `PR.AC-7` | `AC-7` | `A.8.5` |
| `WIN-2.3.10.2` | High | Network access: Do not allow anonymous enumeration of SAM accounts and shares | `0` | `PR.AC-4` | `AC-3` | `A.5.15` |
| `WIN-2.3.11.7` | Critical | Network security: LAN Manager authentication level set to Send NTLMv2 response only | `3` | `PR.DS-2` | `IA-5` | `A.8.24` |
| `WIN-5.21` | Critical | Disable Print Spooler (Spooler) service on non-print servers | `Status=Running, StartType=Automatic` | `PR.IP-1` | `CM-7` | `A.8.9` |
| `WIN-5.34` | Medium | Disable SSDP Discovery (SSDPSRV) service | `Status=Running, StartType=Manual` | `PR.IP-1` | `CM-7` | `A.8.9` |
| `WIN-18.4.4` | Critical | Configure SMB v1 server/client driver to Disabled | `SMB1=1` | `PR.IP-1` | `CM-7` | `A.8.9` |
| `WIN-18.9.97.2` | High | Turn on PowerShell Script Block Logging | `Not Configured` | `DE.CM-1` | `AU-3` | `A.8.15` |
| `WIN-17.3.1` | High | Audit Process Creation set to Success | `No Auditing` | `DE.CM-1` | `AU-12` | `A.8.15` |