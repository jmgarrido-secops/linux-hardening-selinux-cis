#!/usr/bin/env bash
# =============================================================================
# cis-linux-audit.sh — Non-Destructive CIS & SELinux Baseline Audit Script
# Author: Jose Manuel Garrido Mellado (CISSP, RHCE, CKA)
# License: MIT
# Usage:  sudo bash scripts/cis-linux-audit.sh [--json]
# =============================================================================

set -u
export LC_ALL=C

JSON_MODE=false
if [[ "${1:-}" == "--json" ]]; then
  JSON_MODE=true
fi

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
JSON_ITEMS=()

# ANSI colors (disabled in JSON mode or non-TTY)
if [[ -t 1 ]] && [[ "$JSON_MODE" == false ]]; then
  C_GREEN='\033[0;32m'
  C_YELLOW='\033[0;33m'
  C_RED='\033[0;31m'
  C_CYAN='\033[0;36m'
  C_RESET='\033[0m'
else
  C_GREEN='' C_YELLOW='' C_RED='' C_CYAN='' C_RESET=''
fi

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/ }"
  printf '%s' "$s"
}

record_result() {
  local status="$1"
  local control_id="$2"
  local title="$3"
  local detail="$4"

  case "$status" in
    PASS) ((PASS_COUNT++)) ;;
    WARN) ((WARN_COUNT++)) ;;
    FAIL) ((FAIL_COUNT++)) ;;
  esac

  if [[ "$JSON_MODE" == true ]]; then
    JSON_ITEMS+=("{\"id\":\"$(json_escape "$control_id")\",\"status\":\"$status\",\"title\":\"$(json_escape "$title")\",\"detail\":\"$(json_escape "$detail")\"}")
  else
    local color="$C_GREEN"
    [[ "$status" == "WARN" ]] && color="$C_YELLOW"
    [[ "$status" == "FAIL" ]] && color="$C_RED"
    printf "%b[%-4s]%b %-10s %-42s | %s\n" "$color" "$status" "$C_RESET" "$control_id" "$title" "$detail"
  fi
}

check_sysctl() {
  local control_id="$1"
  local title="$2"
  local key="$3"
  local expected="$4"
  local current

  current="$(sysctl -n "$key" 2>/dev/null || echo "UNAVAILABLE")"
  if [[ "$current" == "$expected" ]]; then
    record_result "PASS" "$control_id" "$title" "$key=$current"
  elif [[ "$current" == "UNAVAILABLE" ]]; then
    record_result "WARN" "$control_id" "$title" "$key not readable on this kernel"
  else
    record_result "FAIL" "$control_id" "$title" "$key=$current (expected $expected)"
  fi
}

check_perm() {
  local control_id="$1"
  local path="$2"
  local max_mode="$3"

  if [[ ! -e "$path" ]]; then
    record_result "WARN" "$control_id" "Permissions on $path" "File not found"
    return
  fi

  local mode owner
  mode="$(stat -c '%a' "$path" 2>/dev/null || echo "999")"
  owner="$(stat -c '%U:%G' "$path" 2>/dev/null || echo "unknown")"

  if (( 8#$mode <= 8#$max_mode )) && [[ "$owner" == root:* ]]; then
    record_result "PASS" "$control_id" "Permissions on $path" "mode=$mode owner=$owner"
  else
    record_result "FAIL" "$control_id" "Permissions on $path" "mode=$mode owner=$owner (expected <=$max_mode root:*)"
  fi
}

# --- Header ---
HOSTNAME_VAL="$(hostname -f 2>/dev/null || hostname)"
OS_VAL="Unknown Linux"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_VAL="${PRETTY_NAME:-$OS_VAL}"
fi

if [[ "$JSON_MODE" == false ]]; then
  printf "%b===============================================================================%b\n" "$C_CYAN" "$C_RESET"
  printf " CIS & SELinux Baseline Audit (Read-Only) | Host: %s\n" "$HOSTNAME_VAL"
  printf " OS: %s | Kernel: %s | Date: %s\n" "$OS_VAL" "$(uname -r)" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  if [[ "$EUID" -ne 0 ]]; then
    printf "%b Note: Running as non-root; some sshd/auditd checks may report WARN.%b\n" "$C_YELLOW" "$C_RESET"
  fi
  printf "%b===============================================================================%b\n" "$C_CYAN" "$C_RESET"
fi

# --- 1. Mandatory Access Control (SELinux / AppArmor) ---
if command -v getenforce >/dev/null 2>&1; then
  SE_MODE="$(getenforce 2>/dev/null || echo "Unknown")"
  if [[ "$SE_MODE" == "Enforcing" ]]; then
    record_result "PASS" "CIS-1.6.1" "SELinux mode is Enforcing" "Current mode: Enforcing"
  else
    record_result "FAIL" "CIS-1.6.1" "SELinux mode is Enforcing" "Current mode: $SE_MODE"
  fi
elif command -v aa-status >/dev/null 2>&1; then
  if aa-status --enabled 2>/dev/null; then
    record_result "PASS" "CIS-1.6.1" "AppArmor MAC enabled" "AppArmor is active (Debian/Ubuntu host)"
  else
    record_result "FAIL" "CIS-1.6.1" "AppArmor MAC enabled" "AppArmor is installed but not enabled"
  fi
else
  record_result "WARN" "CIS-1.6.1" "Mandatory Access Control (SELinux/AppArmor)" "Neither SELinux nor AppArmor CLI detected"
fi

# --- 2. Kernel & Network Stack Hardening (sysctl) ---
check_sysctl "CIS-1.5.1" "ASLR enabled" "kernel.randomize_va_space" "2"
check_sysctl "CIS-1.5.2" "ptrace scope restricted" "kernel.yama.ptrace_scope" "1"
check_sysctl "CIS-1.5.3" "SUID core dumps disabled" "fs.suid_dumpable" "0"
check_sysctl "CIS-3.3.1" "IPv4 source routing disabled" "net.ipv4.conf.all.accept_source_route" "0"
check_sysctl "CIS-3.3.2" "ICMP redirects disabled" "net.ipv4.conf.all.accept_redirects" "0"
check_sysctl "CIS-3.3.4" "Suspicious packets logged (martians)" "net.ipv4.conf.all.log_martians" "1"
check_sysctl "CIS-3.3.7" "Reverse Path Filtering enabled" "net.ipv4.conf.all.rp_filter" "1"
check_sysctl "CIS-3.3.8" "TCP SYN cookies enabled" "net.ipv4.tcp_syncookies" "1"

# --- 3. Host Firewall ---
FW_ACTIVE=false
FW_DETAIL="No active host firewall detected"
if command -v systemctl >/dev/null 2>&1; then
  for svc in firewalld nftables ufw netfilter-persistent; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
      FW_ACTIVE=true
      FW_DETAIL="Active service: $svc"
      break
    fi
  done
fi
if [[ "$FW_ACTIVE" == true ]]; then
  record_result "PASS" "CIS-4.1.1" "Host firewall service active" "$FW_DETAIL"
else
  record_result "WARN" "CIS-4.1.1" "Host firewall service active" "$FW_DETAIL (verify nftables/iptables rules)"
fi

# --- 4. OpenSSH Hardening ---
if command -v sshd >/dev/null 2>&1; then
  SSHD_DUMP=""
  if [[ "$EUID" -eq 0 ]]; then
    SSHD_DUMP="$(sshd -T 2>/dev/null || true)"
  fi

  if [[ -n "$SSHD_DUMP" ]]; then
    check_sshd_param() {
      local cid="$1" title="$2" param="$3" expected="$4"
      local val
      val="$(awk -v p="$param" '$1 == p {print $2; exit}' <<< "$SSHD_DUMP")"
      if [[ "$val" == "$expected" ]]; then
        record_result "PASS" "$cid" "$title" "$param=$val"
      else
        record_result "FAIL" "$cid" "$title" "$param=${val:-unset} (expected $expected)"
      fi
    }
    check_sshd_param "CIS-5.1.12" "SSH root login disabled" "permitrootlogin" "no"
    check_sshd_param "CIS-5.1.14" "SSH password auth disabled" "passwordauthentication" "no"
    check_sshd_param "CIS-5.1.13" "SSH empty passwords disabled" "permitemptypasswords" "no"
    check_sshd_param "CIS-5.1.20" "SSH X11 forwarding disabled" "x11forwarding" "no"
    check_sshd_param "CIS-5.1.19" "SSH AllowTcpForwarding disabled" "allowtcpforwarding" "no"
  else
    record_result "WARN" "CIS-5.1.x" "OpenSSH effective configuration" "Run with sudo to evaluate 'sshd -T'"
  fi
else
  record_result "PASS" "CIS-5.1.x" "OpenSSH server absent" "sshd binary not installed"
fi

# --- 5. Critical File Permissions ---
check_perm "CIS-7.1.1" "/etc/passwd" "644"
check_perm "CIS-7.1.3" "/etc/group" "644"
check_perm "CIS-7.1.5" "/etc/shadow" "640"
check_perm "CIS-7.1.7" "/etc/gshadow" "640"
[[ -e /etc/ssh/sshd_config ]] && check_perm "CIS-5.1.1" "/etc/ssh/sshd_config" "600"

# --- 6. Auditd Service & Rules ---
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet auditd 2>/dev/null; then
  record_result "PASS" "CIS-6.2.2" "auditd service active" "auditd is running"
  if command -v auditctl >/dev/null 2>&1 && [[ "$EUID" -eq 0 ]]; then
    RULE_COUNT="$(auditctl -l 2>/dev/null | grep -cv '^No rules' || true)"
    if [[ "$RULE_COUNT" -ge 10 ]]; then
      record_result "PASS" "CIS-6.2.3" "auditd rules loaded" "$RULE_COUNT active rules"
    else
      record_result "WARN" "CIS-6.2.3" "auditd rules loaded" "Only $RULE_COUNT active rules (review CIS ruleset)"
    fi
  else
    record_result "WARN" "CIS-6.2.3" "auditd rules loaded" "Run with sudo to inspect active auditctl rules"
  fi
else
  record_result "FAIL" "CIS-6.2.2" "auditd service active" "auditd is not running or not installed"
fi

# --- 7. Summary ---
TOTAL=$((PASS_COUNT + WARN_COUNT + FAIL_COUNT))
SCORE=0
if [[ "$TOTAL" -gt 0 ]]; then
  SCORE=$(( (PASS_COUNT * 100) / TOTAL ))
fi

if [[ "$JSON_MODE" == true ]]; then
  printf '{"host":"%s","os":"%s","kernel":"%s","summary":{"pass":%d,"warn":%d,"fail":%d,"score_pct":%d},"checks":[%s]}\n' \
    "$(json_escape "$HOSTNAME_VAL")" \
    "$(json_escape "$OS_VAL")" \
    "$(json_escape "$(uname -r)")" \
    "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$SCORE" \
    "$(IFS=,; echo "${JSON_ITEMS[*]}")"
else
  printf "%b===============================================================================%b\n" "$C_CYAN" "$C_RESET"
  printf " Summary: %bPASS=%d%b | %bWARN=%d%b | %bFAIL=%d%b | Baseline Score: %d%%\n" \
    "$C_GREEN" "$PASS_COUNT" "$C_RESET" \
    "$C_YELLOW" "$WARN_COUNT" "$C_RESET" \
    "$C_RED" "$FAIL_COUNT" "$C_RESET" \
    "$SCORE"
  printf "%b===============================================================================%b\n" "$C_CYAN" "$C_RESET"
fi
