#!/usr/bin/env bash
# ProxyHub camouflage HTTPS site using an existing project certificate.
# Usage: manage_camouflage.sh <params.env>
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
[ "$(id -u)" -eq 0 ] || die "需要 root 权限管理混淆网页"

ACTION="${ACTION:-deploy}"
DOMAIN="${DOMAIN:-}"
LOCAL_PORT="${LOCAL_PORT:-8443}"
CERT_PATH="${CERT_PATH:-}"
KEY_PATH="${KEY_PATH:-}"
ROOT_DIR="${ROOT_DIR:-}"
CONFIG_PATH="${CONFIG_PATH:-}"
SITE_TITLE="${SITE_TITLE:-}"
SITE_DESCRIPTION="${SITE_DESCRIPTION:-}"
HTML_B64="${HTML_B64:-}"

[[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63}$ ]] \
  || die "域名参数不合法"
[[ "$LOCAL_PORT" =~ ^[1-9][0-9]{3,4}$ ]] \
  || die "本机端口不合法"
[ "$LOCAL_PORT" -ge 1024 ] && [ "$LOCAL_PORT" -le 65535 ] \
  || die "本机端口必须在 1024-65535"

CERT_DIR="/etc/proxyhub/certs/$DOMAIN"
[ "$CERT_PATH" = "$CERT_DIR/fullchain.pem" ] || die "证书路径必须来自 ProxyHub 统一证书目录"
[ "$KEY_PATH" = "$CERT_DIR/privkey.pem" ] || die "证书私钥路径必须来自 ProxyHub 统一证书目录"
[ "$ROOT_DIR" = "/var/www/proxyhub-camouflage/$DOMAIN" ] || die "网页目录参数不合法"
[ "$CONFIG_PATH" = "/etc/nginx/conf.d/proxyhub-camouflage-$DOMAIN.conf" ] \
  || die "Nginx 配置路径参数不合法"

BACKUP_ROOT="/var/backups/proxyhub-camouflage"

install_nginx() {
  command -v nginx >/dev/null 2>&1 && return 0
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx \
      || die "安装 Nginx 失败，请检查系统软件源"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y nginx || die "安装 Nginx 失败，请检查系统软件源"
  else
    die "未找到 Nginx，且系统没有 apt-get 或 dnf"
  fi
  command -v nginx >/dev/null 2>&1 || die "Nginx 安装后仍未找到 nginx 命令"
}

disable_stock_default_site() {
  local stock="/etc/nginx/sites-available/default"
  local enabled="/etc/nginx/sites-enabled/default"
  # Port 80/443 may already be owned by another reverse proxy. If system
  # Nginx is stopped, remove only the exact Debian/Ubuntu stock default entry;
  # custom sites and active Nginx installations are left untouched.
  systemctl is-active --quiet nginx && return 0
  if [ -L "$enabled" ] && [ "$(readlink -f "$enabled")" = "$stock" ]; then
    mkdir -p "$BACKUP_ROOT"
    chmod 700 "$BACKUP_ROOT"
    cp -p -- "$stock" "$BACKUP_ROOT/debian-default-site-$(date -u +%Y%m%dT%H%M%SZ).conf" 2>/dev/null || true
    rm -f -- "$enabled"
  fi
}

validate_certificate() {
  [ -s "$CERT_PATH" ] || die "项目证书不存在或为空：$CERT_PATH"
  [ -s "$KEY_PATH" ] || die "项目私钥不存在或为空：$KEY_PATH"
  openssl x509 -in "$CERT_PATH" -noout -checkhost "$DOMAIN" 2>/dev/null | grep -qi 'does match' \
    || die "项目证书与域名 $DOMAIN 不匹配"
  CERT_PUB="$(openssl x509 -in "$CERT_PATH" -noout -pubkey 2>/dev/null | openssl sha256 2>/dev/null || true)"
  KEY_PUB="$(openssl pkey -in "$KEY_PATH" -pubout 2>/dev/null | openssl sha256 2>/dev/null || true)"
  [ -n "$CERT_PUB" ] && [ "$CERT_PUB" = "$KEY_PUB" ] || die "项目证书与私钥不匹配"
}

ensure_selinux_cert_context() {
  command -v getenforce >/dev/null 2>&1 || return 0
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] || return 0
  if command -v semanage >/dev/null 2>&1; then
    semanage fcontext -a -t cert_t "$CERT_DIR(/.*)?" >/dev/null 2>&1 \
      || semanage fcontext -m -t cert_t "$CERT_DIR(/.*)?" >/dev/null 2>&1 \
      || true
    command -v restorecon >/dev/null 2>&1 && restorecon -RF "$CERT_DIR" >/dev/null 2>&1 || true
  elif command -v chcon >/dev/null 2>&1; then
    chcon -R -t cert_t "$CERT_DIR" >/dev/null 2>&1 || true
  fi
}

port_listeners() {
  ss -H -lntp "sport = :$LOCAL_PORT" 2>/dev/null || true
}

write_config() {
  local target="$1" temp
  temp="$(mktemp "${target}.XXXXXXXX")"
  cat >"$temp" <<EOF
# Managed by ProxyHub. Certificate is owned and renewed by ProxyHub.
server {
    listen 127.0.0.1:${LOCAL_PORT} ssl http2;
    server_name ${DOMAIN};
    server_tokens off;
    charset utf-8;

    ssl_certificate ${CERT_PATH};
    ssl_certificate_key ${KEY_PATH};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_timeout 1d;

    root ${ROOT_DIR};
    index index.html;
    access_log /var/log/nginx/proxyhub-camouflage-access.log;
    error_log /var/log/nginx/proxyhub-camouflage-error.log;

    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy strict-origin-when-cross-origin always;

    location / {
        try_files \$uri \$uri/ =404;
    }
}
EOF
  chmod 644 "$temp"
  mv -fT -- "$temp" "$target"
}

backup_config() {
  [ -f "$CONFIG_PATH" ] || return 0
  mkdir -p "$BACKUP_ROOT"
  chmod 700 "$BACKUP_ROOT"
  install -m 600 "$CONFIG_PATH" "$BACKUP_ROOT/$DOMAIN-$(date -u +%Y%m%dT%H%M%SZ).conf"
}

reload_nginx() {
  systemctl enable nginx >/dev/null 2>&1 || true
  if systemctl is-active --quiet nginx; then
    systemctl reload nginx || die "Nginx 重载失败"
  else
    systemctl start nginx || die "Nginx 启动失败"
  fi
}

collect_resolution() {
  PUBLIC_IP="$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)"
  RESOLVED_IPS="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '$1 !~ /^0\.0\.0\.0$/ && !seen[$1]++ {printf "%s%s", sep, $1; sep=","}' 2>/dev/null || true)"
  NGINX_ACTIVE=0
  systemctl is-active --quiet nginx 2>/dev/null && NGINX_ACTIVE=1
  CONFIG_CERT="$(awk '$1 == "ssl_certificate" {gsub(/;$/, "", $2); print $2; exit}' "$CONFIG_PATH" 2>/dev/null || true)"
  CONFIG_KEY="$(awk '$1 == "ssl_certificate_key" {gsub(/;$/, "", $2); print $2; exit}' "$CONFIG_PATH" 2>/dev/null || true)"
}

sync_openresty_mirror() {
  local base="/opt/1panel/apps/openresty/openresty"
  local public_conf="$base/conf/conf.d/$DOMAIN.conf"
  local public_root="$base/root/$DOMAIN"
  local public_ssl="$base/www/sites/$DOMAIN/ssl"
  local public_log="$base/www/sites/$DOMAIN/log"
  [ -d "$base" ] && [ -f "$public_conf" ] || return 0
  install -d -m 755 "$public_root" "$public_ssl" "$public_log"
  install -m 644 "$ROOT_DIR/index.html" "$public_root/index.html"
  install -m 644 "$CERT_PATH" "$public_ssl/fullchain.pem"
  install -m 600 "$KEY_PATH" "$public_ssl/privkey.pem"
  if command -v docker >/dev/null 2>&1 && docker inspect OpenResty >/dev/null 2>&1; then
    docker exec OpenResty nginx -t >/dev/null 2>&1 \
      && docker exec OpenResty nginx -s reload >/dev/null 2>&1
  fi
}

verify_local() {
  local body_file status served_fp
  body_file="$(mktemp)"
  status="$(curl --noproxy '*' --silent --show-error --max-time 12 \
    --cacert "$CERT_PATH" \
    --resolve "$DOMAIN:$LOCAL_PORT:127.0.0.1" \
    -A 'Mozilla/5.0 (compatible; ProxyHub-Camouflage-Verifier/1.0)' \
    -o "$body_file" -w '%{http_code}' \
    "https://$DOMAIN:$LOCAL_PORT/" 2>/dev/null || true)"
  BODY_SHA256="$(sha256sum "$body_file" | awk '{print $1}')"
  BODY_BYTES="$(wc -c <"$body_file" | tr -d ' ')"
  rm -f "$body_file"
  LOCAL_STATUS="${status:-0}"
  LOCAL_OK=0
  [ "$LOCAL_STATUS" = "200" ] && [ "$BODY_BYTES" -gt 0 ] && LOCAL_OK=1

  served_fp="$(printf '\n' | openssl s_client -connect "127.0.0.1:${LOCAL_PORT}" \
    -servername "$DOMAIN" -showcerts 2>/dev/null \
    | awk '/BEGIN CERTIFICATE/{flag=1} flag{print} /END CERTIFICATE/{exit}' \
    | openssl x509 -noout -fingerprint -sha256 2>/dev/null \
    | cut -d= -f2 | tr -d ':' || true)"
  FILE_FP="$(openssl x509 -in "$CERT_PATH" -noout -fingerprint -sha256 2>/dev/null \
    | cut -d= -f2 | tr -d ':' || true)"
  SERVED_FINGERPRINT="${served_fp:-}"
  FILE_FINGERPRINT="${FILE_FP:-}"
}

emit_state() {
  emit ok 1
  emit action "$ACTION"
  emit domain "$DOMAIN"
  emit local_port "$LOCAL_PORT"
  emit cert_path "$CONFIG_CERT"
  emit key_path "$CONFIG_KEY"
  emit nginx_active "$NGINX_ACTIVE"
  emit local_status "$LOCAL_STATUS"
  emit local_ok "$LOCAL_OK"
  emit body_sha256 "$BODY_SHA256"
  emit body_bytes "$BODY_BYTES"
  emit served_fingerprint "$SERVED_FINGERPRINT"
  emit file_fingerprint "$FILE_FINGERPRINT"
  emit public_ip "$PUBLIC_IP"
  emit resolved_ips "$RESOLVED_IPS"
}

case "$ACTION" in
  remove)
    if command -v nginx >/dev/null 2>&1; then
      backup_config
      rm -f -- "$CONFIG_PATH"
      nginx -t >/dev/null 2>&1 || die "移除混淆站后 Nginx 配置校验失败"
      reload_nginx
    else
      rm -f -- "$CONFIG_PATH"
    fi
    LOCAL_STATUS=0; LOCAL_OK=0; BODY_SHA256=""; BODY_BYTES=0
    SERVED_FINGERPRINT=""; FILE_FINGERPRINT=""
    collect_resolution
    emit ok 1
    emit action remove
    emit domain "$DOMAIN"
    emit nginx_active "$NGINX_ACTIVE"
    exit 0
    ;;
esac

validate_certificate
if [ "$ACTION" = "deploy" ]; then
  install_nginx
  disable_stock_default_site
  if [ -n "$(port_listeners)" ] && [ ! -f "$CONFIG_PATH" ]; then
    die "TCP $LOCAL_PORT 已被其他服务占用"
  fi

  mkdir -p "$ROOT_DIR"
  chmod 755 "$ROOT_DIR"
  if [ -n "$HTML_B64" ]; then
    temp_html="$(mktemp)"
    printf '%s' "$HTML_B64" | base64 -d >"$temp_html" \
      || die "网页内容解码失败"
    [ -s "$temp_html" ] || die "网页内容为空"
    install -m 644 "$temp_html" "$ROOT_DIR/index.html"
    rm -f "$temp_html"
  fi
  [ -s "$ROOT_DIR/index.html" ] || die "网页目录中没有 index.html"

  HAD_CONFIG=0
  backup_config
  [ -f "$CONFIG_PATH" ] && HAD_CONFIG=1
  write_config "$CONFIG_PATH"
  ensure_selinux_cert_context
  if ! nginx -t >/dev/null 2>&1; then
    if [ "$HAD_CONFIG" -eq 1 ]; then
      latest_backup="$(ls -1t "$BACKUP_ROOT/$DOMAIN-"*.conf 2>/dev/null | head -n1 || true)"
      [ -n "$latest_backup" ] && install -m 600 "$latest_backup" "$CONFIG_PATH"
    else
      rm -f "$CONFIG_PATH"
    fi
    die "Nginx 配置校验失败，已恢复原配置"
  fi
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -R "$ROOT_DIR" "$CONFIG_PATH" >/dev/null 2>&1 || true
  fi
  reload_nginx
elif [ "$ACTION" = "sync" ]; then
  install_nginx
  disable_stock_default_site
  ensure_selinux_cert_context
  [ -f "$CONFIG_PATH" ] || die "混淆网页配置不存在，请先重新部署"
  grep -Fq "ssl_certificate ${CERT_PATH};" "$CONFIG_PATH" \
    || die "混淆网页没有引用项目统一证书"
  grep -Fq "ssl_certificate_key ${KEY_PATH};" "$CONFIG_PATH" \
    || die "混淆网页没有引用项目统一私钥"
  nginx -t >/dev/null 2>&1 || die "Nginx 配置校验失败"
  reload_nginx
elif [ "$ACTION" != "verify" ]; then
  die "未知操作：$ACTION"
fi

collect_resolution
verify_local

if [ "$ACTION" = "deploy" ] && [ "$LOCAL_OK" -ne 1 ]; then
  die "本机 HTTPS 验收未通过（HTTP ${LOCAL_STATUS:-0}）"
fi
if [ "$ACTION" = "sync" ] && [ "$LOCAL_OK" -ne 1 ]; then
  die "证书重载后本机 HTTPS 验收未通过（HTTP ${LOCAL_STATUS:-0}）"
fi
if [ "$ACTION" = "deploy" ] || [ "$ACTION" = "sync" ]; then
  sync_openresty_mirror || die "OpenResty 公开站点同步失败"
fi

emit_state
exit 0
