#!/usr/bin/env bash
# ProxyHub 证书续期脚本。
# 用法：renew_cert.sh <params.env>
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
[ "$(id -u)" -eq 0 ] || die "需要 root 权限续期证书"

DOMAIN="${DOMAIN:-}"
ACME_VERSION="${ACME_VERSION:-3.1.1}"
CERT_DIR="${CERT_DIR:-}"
CF_TOKEN="${CF_TOKEN:-}"
FORCE="${FORCE:-0}"
ACME_ROOT=/opt/proxyhub/acme
ACME_HOME="$ACME_ROOT/home"
ACME_BIN="$ACME_ROOT/$ACME_VERSION/acme.sh"

[ -n "$DOMAIN" ] || die "缺少域名"
[ -x "$ACME_BIN" ] || die "acme.sh 未安装，请先执行签发"

DNS_ENV="$ACME_ROOT/dns.env"
if [ -n "$CF_TOKEN" ]; then
  umask 077
  printf 'CF_Token=%s\n' "$CF_TOKEN" > "$DNS_ENV"
  chmod 600 "$DNS_ENV"
fi
if [ -f "$DNS_ENV" ]; then
  # shellcheck disable=SC1090
  . "$DNS_ENV"
  export CF_Token
fi
[ -n "${CF_Token:-}" ] || die "缺少 Cloudflare API Token，请先在「Cloudflare DNS」页面配置"
export LE_WORKING_DIR="$ACME_HOME"

LOG="$(mktemp)"
EXTRA=""
[ "$FORCE" = "1" ] && EXTRA="--force"
if ! "$ACME_BIN" --home "$ACME_HOME" --renew -d "$DOMAIN" --ecc $EXTRA >"$LOG" 2>&1; then
  emit log_tail "$(tail -n 3 "$LOG")"
  rm -f "$LOG"
  die "证书续期失败"
fi
rm -f "$LOG"

CERT="$CERT_DIR/fullchain.pem"
KEY="$CERT_DIR/privkey.pem"
[ -s "$CERT" ] || die "续期后证书文件缺失"

NOT_AFTER_RAW="$(openssl x509 -in "$CERT" -noout -enddate | cut -d= -f2)"
NOT_AFTER="$(date -u -d "$NOT_AFTER_RAW" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "")"
FINGERPRINT="$(openssl x509 -in "$CERT" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':')"

if [ -x "$CERT_DIR/reload.sh" ]; then
  /bin/bash "$CERT_DIR/reload.sh" >/dev/null 2>&1 || true
fi

emit ok 1
emit domain "$DOMAIN"
emit not_after "$NOT_AFTER"
emit fingerprint "$FINGERPRINT"
exit 0
