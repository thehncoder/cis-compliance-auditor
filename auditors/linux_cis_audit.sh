#!/usr/bin/env bash
# Read-only Linux CIS Level 1 Benchmark Audit Collector
# Evaluates 26 CIS Level 1 controls across services, sysctl, auditd, SSH, PAM, and permissions.

set -u

OUTPUT_PATH="${1:-}"
HOSTNAME_VAL="$(hostname 2>/dev/null || echo 'linux-host')"
AUDITED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

RESULTS_JSON=""

add_result() {
  local cis_id="$1"
  local status="$2"
  local observed="$3"
  local evidence="$4"

  # Escape quotes for clean JSON serialization
  observed="${observed//\"/\\\"}"
  evidence="${evidence//\"/\\\"}"

  local entry="{\"cis_id\":\"${cis_id}\",\"status\":\"${status}\",\"observed\":\"${observed}\",\"evidence\":\"${evidence}\"}"
  if [ -z "$RESULTS_JSON" ]; then
    RESULTS_JSON="$entry"
  else
    RESULTS_JSON="${RESULTS_JSON},${entry}"
  fi
}

check_sysctl() {
  local cis_id="$1"
  local param="$2"
  local expected="$3"
  local val
  val="$(sysctl -n "$param" 2>/dev/null || echo "unavailable")"
  if [ "$val" = "$expected" ]; then
    add_result "$cis_id" "PASS" "$val" "sysctl $param"
  else
    add_result "$cis_id" "FAIL" "$val" "sysctl $param (expected $expected)"
  fi
}

check_service_disabled() {
  local cis_id="$1"
  local svc="$2"
  if command -v systemctl >/dev/null 2>&1; then
    local state
    state="$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")"
    if [ "$state" != "active" ]; then
      add_result "$cis_id" "PASS" "$state" "systemctl is-active $svc"
    else
      add_result "$cis_id" "FAIL" "$state" "systemctl is-active $svc"
    fi
  else
    add_result "$cis_id" "ERROR" "systemctl missing" "$svc"
  fi
}

check_service_active() {
  local cis_id="$1"
  local svc="$2"
  if command -v systemctl >/dev/null 2>&1; then
    local state
    state="$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")"
    if [ "$state" = "active" ]; then
      add_result "$cis_id" "PASS" "$state" "systemctl is-active $svc"
    else
      add_result "$cis_id" "FAIL" "$state" "systemctl is-active $svc"
    fi
  else
    add_result "$cis_id" "ERROR" "systemctl missing" "$svc"
  fi
}

# 1. Kernel & Filesystem Hardening
if modprobe -n -v cramfs 2>/dev/null | grep -q "install /bin/true"; then
  add_result "LIN-1.1.1.1" "PASS" "disabled" "modprobe cramfs"
else
  add_result "LIN-1.1.1.1" "FAIL" "enabled" "modprobe cramfs"
fi

if [ -f /boot/grub/grub.cfg ]; then
  perm="$(stat -c "%a" /boot/grub/grub.cfg 2>/dev/null || echo "999")"
  if [ "$perm" = "600" ] || [ "$perm" = "400" ]; then
    add_result "LIN-1.5.1" "PASS" "0$perm" "/boot/grub/grub.cfg"
  else
    add_result "LIN-1.5.1" "FAIL" "0$perm" "/boot/grub/grub.cfg"
  fi
else
  add_result "LIN-1.5.1" "PASS" "grub.cfg absent" "/boot/grub/grub.cfg"
fi

check_sysctl "LIN-1.5.3" "kernel.randomize_va_space" "2"

# 2. Unneeded Services & Network Hardening
check_service_disabled "LIN-2.1.1" "telnet.socket"
check_service_disabled "LIN-2.2.4" "cups"
check_service_disabled "LIN-2.2.15" "avahi-daemon"
check_sysctl "LIN-3.1.1" "net.ipv4.ip_forward" "0"
check_sysctl "LIN-3.2.2" "net.ipv4.conf.all.accept_redirects" "0"
check_sysctl "LIN-3.3.8" "net.ipv4.tcp_syncookies" "1"

if (command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active") || \
   (systemctl is-active firewalld >/dev/null 2>&1); then
  add_result "LIN-3.5.1.1" "PASS" "active" "host firewall active"
else
  add_result "LIN-3.5.1.1" "FAIL" "inactive" "ufw/firewalld inactive"
fi

# 3. Audit Logging & Telemetry
check_service_active "LIN-4.1.1.1" "auditd"

if grep -qs "/etc/passwd" /etc/audit/rules.d/*.rules /etc/audit/audit.rules 2>/dev/null; then
  add_result "LIN-4.1.3.1" "PASS" "configured" "/etc/audit/rules.d"
else
  add_result "LIN-4.1.3.1" "FAIL" "missing" "/etc/audit/rules.d"
fi

if grep -qs "/etc/sudoers" /etc/audit/rules.d/*.rules /etc/audit/audit.rules 2>/dev/null; then
  add_result "LIN-4.1.3.2" "PASS" "configured" "/etc/audit/rules.d"
else
  add_result "LIN-4.1.3.2" "FAIL" "missing" "/etc/audit/rules.d"
fi

check_service_active "LIN-4.2.1.1" "rsyslog"

# 4. SSH Hardening
SSHD_CFG="/etc/ssh/sshd_config"
if [ -f "$SSHD_CFG" ]; then
  if grep -Eiq "^[[:space:]]*LogLevel[[:space:]]+(INFO|VERBOSE)" "$SSHD_CFG"; then
    add_result "LIN-5.2.4" "PASS" "INFO/VERBOSE" "$SSHD_CFG"
  else
    add_result "LIN-5.2.4" "FAIL" "Not configured" "$SSHD_CFG"
  fi

  if grep -Eiq "^[[:space:]]*PermitRootLogin[[:space:]]+no" "$SSHD_CFG"; then
    add_result "LIN-5.2.7" "PASS" "no" "$SSHD_CFG"
  else
    add_result "LIN-5.2.7" "FAIL" "enabled or default" "$SSHD_CFG"
  fi

  if grep -Eiq "^[[:space:]]*PermitEmptyPasswords[[:space:]]+yes" "$SSHD_CFG"; then
    add_result "LIN-5.2.8" "FAIL" "yes" "$SSHD_CFG"
  else
    add_result "LIN-5.2.8" "PASS" "no" "$SSHD_CFG"
  fi

  max_auth="$(grep -Ei "^[[:space:]]*MaxAuthTries" "$SSHD_CFG" | awk '{print $2}' | tail -n1)"
  if [ -n "$max_auth" ] && [ "$max_auth" -le 4 ] 2>/dev/null; then
    add_result "LIN-5.2.15" "PASS" "$max_auth" "$SSHD_CFG"
  else
    add_result "LIN-5.2.15" "FAIL" "${max_auth:-default(6)}" "$SSHD_CFG"
  fi

  alive="$(grep -Ei "^[[:space:]]*ClientAliveInterval" "$SSHD_CFG" | awk '{print $2}' | tail -n1)"
  if [ -n "$alive" ] && [ "$alive" -gt 0 ] && [ "$alive" -le 300 ] 2>/dev/null; then
    add_result "LIN-5.2.16" "PASS" "$alive" "$SSHD_CFG"
  else
    add_result "LIN-5.2.16" "FAIL" "${alive:-0}" "$SSHD_CFG"
  fi
else
  for id in LIN-5.2.4 LIN-5.2.7 LIN-5.2.8 LIN-5.2.15 LIN-5.2.16; do
    add_result "$id" "PASS" "sshd_config absent" "SSH server not installed"
  done
fi

# 5. Account & Lockout Policies
minlen="$(grep -E "^[[:space:]]*minlen" /etc/security/pwquality.conf 2>/dev/null | awk -F= '{print $2}' | tr -d ' ' | tail -n1)"
if [ -n "$minlen" ] && [ "$minlen" -ge 14 ] 2>/dev/null; then
  add_result "LIN-5.3.1" "PASS" "$minlen" "/etc/security/pwquality.conf"
else
  add_result "LIN-5.3.1" "FAIL" "${minlen:-not set}" "/etc/security/pwquality.conf"
fi

deny_val="$(grep -E "^[[:space:]]*deny" /etc/security/faillock.conf 2>/dev/null | awk -F= '{print $2}' | tr -d ' ' | tail -n1)"
if [ -n "$deny_val" ] && [ "$deny_val" -le 5 ] && [ "$deny_val" -ge 1 ] 2>/dev/null; then
  add_result "LIN-5.3.2" "PASS" "$deny_val" "/etc/security/faillock.conf"
else
  add_result "LIN-5.3.2" "FAIL" "${deny_val:-not set}" "/etc/security/faillock.conf"
fi

max_days="$(grep -E "^PASS_MAX_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}' | tail -n1)"
if [ -n "$max_days" ] && [ "$max_days" -le 365 ] 2>/dev/null; then
  add_result "LIN-5.4.1.1" "PASS" "$max_days" "/etc/login.defs"
else
  add_result "LIN-5.4.1.1" "FAIL" "${max_days:-99999}" "/etc/login.defs"
fi

inact="$(useradd -D 2>/dev/null | grep INACTIVE | awk -F= '{print $2}')"
if [ -n "$inact" ] && [ "$inact" -gt 0 ] && [ "$inact" -le 30 ] 2>/dev/null; then
  add_result "LIN-5.4.1.4" "PASS" "$inact" "useradd -D"
else
  add_result "LIN-5.4.1.4" "FAIL" "${inact:--1}" "useradd -D"
fi

# 6. File Permissions
p_perm="$(stat -c "%a" /etc/passwd 2>/dev/null || echo "999")"
if [ "$p_perm" = "644" ]; then
  add_result "LIN-6.1.2" "PASS" "0$p_perm" "/etc/passwd"
else
  add_result "LIN-6.1.2" "FAIL" "0$p_perm" "/etc/passwd"
fi

s_perm="$(stat -c "%a" /etc/shadow 2>/dev/null || echo "999")"
if [ "$s_perm" = "640" ] || [ "$s_perm" = "0" ] || [ "$s_perm" = "600" ]; then
  add_result "LIN-6.1.3" "PASS" "0$s_perm" "/etc/shadow"
else
  add_result "LIN-6.1.3" "FAIL" "0$s_perm" "/etc/shadow"
fi

ww_count="$(find /etc /usr/bin /usr/sbin -xdev -type f -perm -0002 2>/dev/null | wc -l | tr -d ' ')"
if [ "${ww_count:-0}" = "0" ]; then
  add_result "LIN-6.1.10" "PASS" "0 files" "find world-writable"
else
  add_result "LIN-6.1.10" "FAIL" "$ww_count files" "find world-writable"
fi

FINAL_JSON="{\"hostname\":\"${HOSTNAME_VAL}\",\"platform\":\"linux\",\"audited_at\":\"${AUDITED_AT}\",\"results\":[${RESULTS_JSON}]}"

if [ -n "$OUTPUT_PATH" ]; then
  printf '%s\n' "$FINAL_JSON" > "$OUTPUT_PATH"
else
  printf '%s\n' "$FINAL_JSON"
fi
