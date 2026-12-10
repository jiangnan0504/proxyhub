#!/usr/bin/env bash
# ProxyHub 服务器基础信息采集（只读）。
# 用法：sysinfo.sh <params.env>
set -Eeuo pipefail

PARAM_FILE="${1:-}"
emit() { printf 'RESULT_%s=%s\n' "$1" "$(printf '%s' "${2:-}" | tr '\n' ' ' | tr -d '\r')"; }
die() { emit ok 0; emit error "$1"; exit 1; }

load_params() {
  [ -n "$PARAM_FILE" ] || die "缺少参数文件"
  [ -f "$PARAM_FILE" ] || die "参数文件不存在"
  while IFS=' ' read -r key value; do
    case "$key" in
      ''|*[!A-Z0-9_]*) continue ;;
    esac
    printf -v "$key" '%s' "$(printf '%s' "$value" | base64 -d 2>/dev/null || true)"
  done < "$PARAM_FILE"
}

load_params

HOSTNAME_VALUE="$(hostname 2>/dev/null || echo unknown)"
OS_VALUE="unknown"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_VALUE="${PRETTY_NAME:-${ID:-unknown}}"
fi
KERNEL="$(uname -r 2>/dev/null || echo unknown)"
ARCH="$(uname -m 2>/dev/null || echo unknown)"
CPU_CORES="$(nproc 2>/dev/null || echo 1)"
LOAD1="$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo 0)"
MEM_TOTAL_MB="$(awk '/^MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
MEM_AVAILABLE_MB="$(awk '/^MemAvailable:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
DISK_TOTAL_MB="$(df -Pm / 2>/dev/null | awk 'NR==2 {print $2}' || echo 0)"
DISK_USED_MB="$(df -Pm / 2>/dev/null | awk 'NR==2 {print $3}' || echo 0)"
UPTIME_SECONDS="$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)"

emit ok 1
emit hostname "$HOSTNAME_VALUE"
emit os "$OS_VALUE"
emit kernel "$KERNEL"
emit arch "$ARCH"
emit cpu_cores "$CPU_CORES"
emit load1 "$LOAD1"
emit mem_total_mb "$MEM_TOTAL_MB"
emit mem_available_mb "$MEM_AVAILABLE_MB"
emit mem_used_mb "$((MEM_TOTAL_MB - MEM_AVAILABLE_MB))"
emit disk_total_mb "$DISK_TOTAL_MB"
emit disk_used_mb "$DISK_USED_MB"
emit uptime_seconds "$UPTIME_SECONDS"
exit 0