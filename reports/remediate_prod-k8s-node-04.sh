#!/usr/bin/env bash
# Auto-Generated CIS Level 1 Hardening Script for prod-k8s-node-04
# Baseline Score Prior to Remediation: 73.1%
# IMPORTANT: Run with APPLY=1 to execute changes; defaults to safe dry-run.
APPLY="${APPLY:-0}"

# [LIN-2.2.4] (Medium) Ensure CUPS printing service is disabled on servers
# Frameworks: NIST CSF=PR.IP-1 | NIST 800-53=CM-7 | ISO 27001=A.8.9
# Observed: active | Expected: disabled
if [ "$APPLY" = "1" ]; then
  systemctl disable --now cups
else
  echo "[DRY-RUN] Would apply LIN-2.2.4: systemctl disable --now cups"
fi

# [LIN-3.1.1] (High) Ensure IPv4 packet forwarding is disabled (net.ipv4.ip_forward=0)
# Frameworks: NIST CSF=PR.PT-4 | NIST 800-53=SC-7 | ISO 27001=A.8.20
# Observed: 1 | Expected: 0
if [ "$APPLY" = "1" ]; then
  sysctl -w net.ipv4.ip_forward=0
else
  echo "[DRY-RUN] Would apply LIN-3.1.1: sysctl -w net.ipv4.ip_forward=0"
fi

# [LIN-4.1.3.1] (High) Ensure events that modify user/group information (/etc/passwd, /etc/shadow) are audited
# Frameworks: NIST CSF=DE.CM-1 | NIST 800-53=AU-2 | ISO 27001=A.8.15
# Observed: missing | Expected: configured
if [ "$APPLY" = "1" ]; then
  echo '-w /etc/passwd -p wa -k identity' >> /etc/audit/rules.d/50-identity.rules && augenrules --load
else
  echo "[DRY-RUN] Would apply LIN-4.1.3.1: echo '-w /etc/passwd -p wa -k identity' >> /etc/audit/rules.d/50-identity.rules && augenrules --load"
fi

# [LIN-5.2.7] (Critical) Ensure SSH root login is disabled (PermitRootLogin no)
# Frameworks: NIST CSF=PR.AC-4 | NIST 800-53=IA-2(1) | ISO 27001=A.8.2
# Observed: prohibit-password | Expected: no
if [ "$APPLY" = "1" ]; then
  sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload sshd
else
  echo "[DRY-RUN] Would apply LIN-5.2.7: sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload sshd"
fi

# [LIN-5.2.15] (High) Ensure SSH MaxAuthTries is set to 4 or less
# Frameworks: NIST CSF=PR.AC-7 | NIST 800-53=AC-7 | ISO 27001=A.8.5
# Observed: 6 | Expected: <= 4
if [ "$APPLY" = "1" ]; then
  sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 4/' /etc/ssh/sshd_config && systemctl reload sshd
else
  echo "[DRY-RUN] Would apply LIN-5.2.15: sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 4/' /etc/ssh/sshd_config && systemctl reload sshd"
fi

# [LIN-5.3.2] (High) Ensure lockout for failed password attempts (pam_faillock deny <= 5)
# Frameworks: NIST CSF=PR.AC-7 | NIST 800-53=AC-7 | ISO 27001=A.8.5
# Observed: not set | Expected: 1..5
if [ "$APPLY" = "1" ]; then
  echo 'deny = 5' >> /etc/security/faillock.conf && echo 'unlock_time = 900' >> /etc/security/faillock.conf
else
  echo "[DRY-RUN] Would apply LIN-5.3.2: echo 'deny = 5' >> /etc/security/faillock.conf && echo 'unlock_time = 900' >> /etc/security/faillock.conf"
fi

# [LIN-5.4.1.4] (Medium) Ensure inactive password lock is <= 30 days
# Frameworks: NIST CSF=PR.AC-1 | NIST 800-53=AC-2(3) | ISO 27001=A.5.18
# Observed: -1 | Expected: 1..30
if [ "$APPLY" = "1" ]; then
  useradd -D -f 30
else
  echo "[DRY-RUN] Would apply LIN-5.4.1.4: useradd -D -f 30"
fi
