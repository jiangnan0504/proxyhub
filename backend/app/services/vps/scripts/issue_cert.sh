#!/usr/bin/env bash
# ProxyHub 证书签发脚本（acme.sh + DNS-01）。
# 用法：issue_cert.sh <params.env>
# STAGING=1 时只做测试签发；STAGING=0 时正式签发并安装续期定时器。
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
[ "$(id -u)" -eq 0 ] || die "需要 root 权限签发证书"

DOMAIN="${DOMAIN:-}"
EMAIL="${EMAIL:-}"
ACME_VERSION="${ACME_VERSION:-3.1.1}"
ACME_SHA256="${ACME_SHA256:-}"
CF_TOKEN="${CF_TOKEN:-}"
CERT_DIR="${CERT_DIR:-}"
RELOAD_CMD="${RELOAD_CMD:-systemctl restart x-ui}"
STAGING="${STAGING:-0}"

[ -n "$DOMAIN" ] || die "缺少域名"
[ -n "$CERT_DIR" ] || die "缺少证书目录"
# DNS-01 无论正式还是 staging 都需要 Token（staging 只切换 CA，不改变 DNS 校验方式）
[ -n "$CF_TOKEN" ] || die "缺少 Cloudflare API Token"

ACME_ROOT=/opt/proxyhub/acme
ACME_HOME="$ACME_ROOT/home"
ACME_BIN="$ACME_ROOT/$ACME_VERSION/acme.sh"
mkdir -p "$ACME_ROOT" "$ACME_HOME" "$CERT_DIR"
chmod 700 "$ACME_ROOT" "$ACME_HOME" "$CERT_DIR"

if [ ! -x "$ACME_BIN" ]; then
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  TARBALL="$TMP_DIR/acme.tar.gz"
  URL="https://github.com/acmesh-official/acme.sh/archive/refs/tags/${ACME_VERSION}.tar.gz"
  curl -fL --retry 3 --connect-timeout 15 --max-time 120 -o "$TARBALL" "$URL" \
    || die "下载 acme.sh ${ACME_VERSION} 失败"
  if [ -n "$ACME_SHA256" ]; then
    ACTUAL="$(sha256sum "$TARBALL" | awk '{print $1}')"
    [ "$ACTUAL" = "$ACME_SHA256" ] || die "acme.sh 安装包 sha256 校验失败"
  fi
  tar -xzf "$TARBALL" -C "$ACME_ROOT"
  SRC="$(find "$ACME_ROOT" -maxdepth 1 -type d -name 'acme.sh-*' | head -n1)"
  [ -n "$SRC" ] && [ -d "$SRC" ] || die "acme.sh 安装包结构异常"
  rm -rf "$ACME_ROOT/$ACME_VERSION"
  mv "$SRC" "$ACME_ROOT/$ACME_VERSION"
  chmod +x "$ACME_BIN"
fi
emit acme_version "$ACME_VERSION"

DNS_ENV="$ACME_ROOT/dns.env"
umask 077
printf 'CF_Token=%s\n' "$CF_TOKEN" > "$DNS_ENV"
chmod 600 "$DNS_ENV"
# shellcheck disable=SC1090
. "$DNS_ENV"
export CF_Token

if [ "$STAGING" = "1" ]; then
  LE_SERVER="letsencrypt_test"
  EXTRA="--force"
else
  LE_SERVER="letsencrypt"
  # 首次安装时强制签发：避免上一次 staging 证书导致 acme.sh 跳过正式签发
  EXTRA="--force"
fi

if [ -n "$EMAIL" ]; then
  "$ACME_BIN" --home "$ACME_HOME" --register-account -m "$EMAIL" --server "$LE_SERVER" >/dev/null 2>&1 || true
fi

ISSUE_LOG="$(mktemp)"
if ! "$ACME_BIN" --home "$ACME_HOME" --issue --dns dns_cf -d "$DOMAIN" --keylength ec-256 \
  --server "$LE_SERVER" $EXTRA >"$ISSUE_LOG" 2>&1; then
  emit log_tail "$(tail -n 3 "$ISSUE_LOG")"
  rm -f "$ISSUE_LOG"
  die "证书签发失败（$LE_SERVER），请检查 DNS 解析与 Token 权限"
fi
rm -f "$ISSUE_LOG"

if [ "$STAGING" = "1" ]; then
  emit ok 1
  emit staging 1
  emit domain "$DOMAIN"
  exit 0
fi

RELOAD_SCRIPT="$CERT_DIR/reload.sh"
cat > "$RELOAD_SCRIPT" <<EOF
#!/usr/bin/env bash
set -u
# 证书可能早于面板/Web 服务安装完成：只在服务存在且配置有效时重载。
if systemctl list-unit-files 2>/dev/null | grep -q '^x-ui\.service'; then
  $RELOAD_CMD
fi
if systemctl is-active --quiet nginx 2>/dev/null; then
  nginx -t >/dev/null 2>&1 && systemctl reload nginx
fi
OPENRESTY_BASE=/opt/1panel/apps/openresty/openresty
OPENRESTY_SITE="\$OPENRESTY_BASE/www/sites/$DOMAIN/ssl"
OPENRESTY_ROOT="\$OPENRESTY_BASE/root/$DOMAIN"
if [ -d "\$OPENRESTY_SITE" ] && [ -f "\$OPENRESTY_BASE/conf/conf.d/$DOMAIN.conf" ] \
  && command -v docker >/dev/null 2>&1 \
  && docker inspect OpenResty >/dev/null 2>&1; then
  install -m 644 "$CERT_DIR/fullchain.pem" "\$OPENRESTY_SITE/fullchain.pem"
  install -m 600 "$CERT_DIR/privkey.pem" "\$OPENRESTY_SITE/privkey.pem"
  if [ -f "/var/www/proxyhub-camouflage/$DOMAIN/index.html" ] && [ -d "\$OPENRESTY_ROOT" ]; then
    install -m 644 "/var/www/proxyhub-camouflage/$DOMAIN/index.html" "\$OPENRESTY_ROOT/index.html"
  fi
  docker exec OpenResty nginx -t >/dev/null 2>&1 \
    && docker exec OpenResty nginx -s reload >/dev/null 2>&1
fi
EOF
chmod 700 "$RELOAD_SCRIPT"

"$ACME_BIN" --home "$ACME_HOME" --install-cert -d "$DOMAIN" --ecc \
  --key-file "$CERT_DIR/privkey.pem" \
  --fullchain-file "$CERT_DIR/fullchain.pem" \
  --reloadcmd "/bin/bash $RELOAD_SCRIPT" >/dev/null 2>&1 \
  || die "证书安装失败"

chmod 600 "$CERT_DIR/privkey.pem"
chmod 644 "$CERT_DIR/fullchain.pem"

CERT="$CERT_DIR/fullchain.pem"
KEY="$CERT_DIR/privkey.pem"
[ -s "$CERT" ] || die "证书文件为空"
[ -s "$KEY" ] || die "私钥文件为空"

PUB_CERT="$(openssl x509 -in "$CERT" -noout -pubkey 2>/dev/null | openssl sha256 || true)"
PUB_KEY="$(openssl pkey -in "$KEY" -pubout 2>/dev/null | openssl sha256 || true)"
[ -n "$PUB_CERT" ] && [ "$PUB_CERT" = "$PUB_KEY" ] || die "证书与私钥不匹配"

NOT_AFTER_RAW="$(openssl x509 -in "$CERT" -noout -enddate | cut -d= -f2)"
NOT_AFTER="$(date -u -d "$NOT_AFTER_RAW" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "")"
FINGERPRINT="$(openssl x509 -in "$CERT" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' )"
ISSUER="$(openssl x509 -in "$CERT" -noout -issuer | sed 's/^issuer=//')"

cat > /etc/systemd/system/proxyhub-acme-renew.service <<UNIT
[Unit]
Description=ProxyHub ACME certificate renewal
After=network-online.target

[Service]
Type=oneshot
EnvironmentFile=$ACME_ROOT/dns.env
ExecStart=$ACME_BIN --home $ACME_HOME --cron
UNIT

cat > /etc/systemd/system/proxyhub-acme-renew.timer <<'UNIT'
[Unit]
Description=Daily ProxyHub ACME renewal

[Timer]
OnCalendar=*-*-* 03:17:00
RandomizedDelaySec=3600
Persistent=true

[Install]
WantedBy=timers.target
UNIT

systemctl daemon-reload
systemctl enable --now proxyhub-acme-renew.timer >/dev/null 2>&1 \
  || die "证书续期定时器启用失败"
systemctl is-enabled --quiet proxyhub-acme-renew.timer \
  || die "证书续期定时器未设为开机自启"
systemctl is-active --quiet proxyhub-acme-renew.timer \
  || die "证书续期定时器未运行"

emit ok 1
emit staging 0
emit domain "$DOMAIN"
emit cert_path "$CERT"
emit key_path "$KEY"
emit not_after "$NOT_AFTER"
emit fingerprint "$FINGERPRINT"
emit issuer "$ISSUER"
emit renew_timer "proxyhub-acme-renew.timer"
emit renew_timer_enabled 1
exit 0
