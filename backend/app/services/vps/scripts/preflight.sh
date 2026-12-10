#!/usr/bin/env bash
# ProxyHub 预检脚本（只读）。
# 用法：preflight.sh <params.env>
# 输出：若干 RESULT_KEY=VALUE 行，由后端解析成 JSON。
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
DOMAIN="${DOMAIN:-}"
PANEL_PORT="${PANEL_PORT:-2053}"

[ "$(id -u)" -eq 0 ] || die "需要 root 权限执行预检"

if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-unknown}"
  OS_VERSION="${VERSION_ID:-unknown}"
  OS_PRETTY="${PRETTY_NAME:-$OS_ID $OS_VERSION}"
else
  OS_ID="unknown"; OS_VERSION="unknown"; OS_PRETTY="unknown"
fi

ARCH_RAW="$(uname -m 2>/dev/null || echo unknown)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  armv7l|armv7*) ARCH="armv7" ;;
  *) ARCH="unsupported" ;;
esac

MEM_TOTAL_MB="$(awk '/^MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
DISK_FREE_MB="$(df -Pm / 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
CPU_CORES="$(nproc 2>/dev/null || echo 1)"

if command -v systemctl >/dev/null 2>&1; then SYSTEMD=1; else SYSTEMD=0; fi
if command -v ss >/dev/null 2>&1; then SS=1; else SS=0; fi
TOOLS_MISSING=""
for tool in bash curl tar sha256sum openssl awk sed grep df; do
  command -v "$tool" >/dev/null 2>&1 || TOOLS_MISSING="$TOOLS_MISSING $tool"
done
TOOLS_MISSING="${TOOLS_MISSING# }"

port_in_use() {
  ss -lnt 2>/dev/null | awk -v p=":$1" '$4 ~ p"$" {found=1} END {exit found ? 0 : 1}'
}

if [ "$SS" -eq 1 ] && port_in_use "$PANEL_PORT"; then
  PORT_FREE=0
  PORT_HOLDER="$(ss -lntp 2>/dev/null | awk -v p=":$PANEL_PORT" '$4 ~ p"$" {print $6; exit}' | tr '\n' ' ')"
else
  PORT_FREE=1
  PORT_HOLDER=""
fi

EXISTING_XUI=0
EXISTING_VERSION=""
if [ -x /usr/local/x-ui/x-ui ]; then
  EXISTING_XUI=1
  EXISTING_VERSION="$(/usr/local/x-ui/x-ui -v 2>&1 | head -n1 | cut -c1-60 || true)"
elif systemctl list-unit-files 2>/dev/null | grep -q '^x-ui\.service'; then
  EXISTING_XUI=1
fi

EXISTING_SUI=0
EXISTING_SUI_VERSION=""
if [ -x /usr/local/s-ui/sui ]; then
  EXISTING_SUI=1
  EXISTING_SUI_VERSION="$(/usr/local/s-ui/sui -v 2>&1 | head -n1 | cut -c1-60 || true)"
elif systemctl list-unit-files 2>/dev/null | grep -q '^s-ui\.service'; then
  EXISTING_SUI=1
fi

RESOLVED_IP=""
if [ -n "$DOMAIN" ]; then
  RESOLVED_IP="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1 {print $1}' || true)"
fi
PUBLIC_IP="$(curl -4 -fsS --max-time 6 https://api.ipify.org 2>/dev/null || true)"
NTP_SYNCED="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"

emit platform "$OS_PRETTY"
emit os_id "$OS_ID"
emit os_version "$OS_VERSION"
emit arch "$ARCH"
emit arch_raw "$ARCH_RAW"
emit cpu_cores "$CPU_CORES"
emit mem_total_mb "$MEM_TOTAL_MB"
emit disk_free_mb "$DISK_FREE_MB"
emit systemd "$SYSTEMD"
emit ss "$SS"
emit tools_missing "$TOOLS_MISSING"
emit panel_port "$PANEL_PORT"
emit port_free "$PORT_FREE"
emit port_holder "$PORT_HOLDER"
emit existing_xui "$EXISTING_XUI"
emit existing_version "$EXISTING_VERSION"
emit existing_sui "$EXISTING_SUI"
emit existing_sui_version "$EXISTING_SUI_VERSION"
emit domain "$DOMAIN"
emit resolved_ip "$RESOLVED_IP"
emit public_ip "$PUBLIC_IP"
emit ntp_synced "$NTP_SYNCED"

FATAL=0
[ "$SYSTEMD" -eq 1 ] || FATAL=1
[ "$SS" -eq 1 ] || FATAL=1
[ -z "$TOOLS_MISSING" ] || FATAL=1
[ "$ARCH" != "unsupported" ] || FATAL=1
[ "$MEM_TOTAL_MB" -ge 256 ] || FATAL=1
[ "$DISK_FREE_MB" -ge 1024 ] || FATAL=1

emit fatal "$FATAL"
# 预检结果本身是结构化数据；致命项由后端 build_preflight_checks 判定，
# 不要用 ok=0 让脚本层提前抛错，否则前端拿不到逐项检查结果。
emit ok 1
exit 0
