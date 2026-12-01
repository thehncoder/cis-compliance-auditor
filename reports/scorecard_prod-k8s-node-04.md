# CIS Compliance Scorecard — `prod-k8s-node-04` (LINUX)

- **Audited At**: `2026-12-01T16:32:00Z`
- **Overall Compliance Score**: **73.1%** (19 Passed / 7 Failed / 0 Elevation Needed)
- **Remediation Script**: `remediate_prod-k8s-node-04.sh`

## Category Breakdown
| Security Domain | Passed | Failed | Errors | Compliance % |
| :--- | :---: | :---: | :---: | :---: |
| Access Permissions & Hardening | 8 | 2 | 0 | **80.0%** |
| Account & Lockout Policies | 2 | 2 | 0 | **50.0%** |
| Audit Logging & Telemetry | 3 | 1 | 0 | **75.0%** |
| Unneeded Services & Network Hardening | 6 | 2 | 0 | **75.0%** |

## Governance Framework Gap Summary (Failed Controls)
- **NIST CSF**: `{"DE.CM-1": 1, "PR.AC-1": 1, "PR.AC-4": 1, "PR.AC-7": 2, "PR.IP-1": 1, "PR.PT-4": 1}`
- **NIST SP 800-53**: `{"AC-2(3)": 1, "AC-7": 2, "AU-2": 1, "CM-7": 1, "IA-2(1)": 1, "SC-7": 1}`
- **ISO/IEC 27001**: `{"A.5.18": 1, "A.8.15": 1, "A.8.2": 1, "A.8.20": 1, "A.8.5": 2, "A.8.9": 1}`

## Failed Controls & Remediation Mapping
| CIS ID | Severity | Control | Observed | NIST CSF | NIST 800-53 | ISO 27001 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `LIN-2.2.4` | Medium | Ensure CUPS printing service is disabled on servers | `active` | `PR.IP-1` | `CM-7` | `A.8.9` |
| `LIN-3.1.1` | High | Ensure IPv4 packet forwarding is disabled (net.ipv4.ip_forward=0) | `1` | `PR.PT-4` | `SC-7` | `A.8.20` |
| `LIN-4.1.3.1` | High | Ensure events that modify user/group information (/etc/passwd, /etc/shadow) are audited | `missing` | `DE.CM-1` | `AU-2` | `A.8.15` |
| `LIN-5.2.7` | Critical | Ensure SSH root login is disabled (PermitRootLogin no) | `prohibit-password` | `PR.AC-4` | `IA-2(1)` | `A.8.2` |
| `LIN-5.2.15` | High | Ensure SSH MaxAuthTries is set to 4 or less | `6` | `PR.AC-7` | `AC-7` | `A.8.5` |
| `LIN-5.3.2` | High | Ensure lockout for failed password attempts (pam_faillock deny <= 5) | `not set` | `PR.AC-7` | `AC-7` | `A.8.5` |
| `LIN-5.4.1.4` | Medium | Ensure inactive password lock is <= 30 days | `-1` | `PR.AC-1` | `AC-2(3)` | `A.5.18` |