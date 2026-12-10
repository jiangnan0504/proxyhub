#!/usr/bin/env bash
# 3x-ui 状态检查。
# 用法：xui_status.sh <params.env>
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
PANEL_PORT="${PANEL_PORT:-2053}"

ACTIVE=0
systemctl is-active --quiet x-ui 2>/dev/null && ACTIVE=1
LISTEN_ADDR="$(ss -lnt 2>/dev/null | awk -v p=":$PANEL_PORT" '$4 ~ p"$" {print $4; exit}' || true)"
VERSION=""
if [ -x /usr/local/x-ui/x-ui ]; then
  VERSION="$(/usr/local/x-ui/x-ui -v 2>&1 | head -n1 | cut -c1-60 || true)"
fi

CERT_END=""
if [ -f /etc/x-ui/cert/fullchain.pem ]; then
  CERT_END="$(openssl x509 -in /etc/x-ui/cert/fullchain.pem -noout -enddate 2>/dev/null | cut -d= -f2 || true)"
fi

emit ok 1
emit active "$ACTIVE"
emit listen_addr "$LISTEN_ADDR"
emit version "$VERSION"
emit cert_end "$CERT_END"
exit 0