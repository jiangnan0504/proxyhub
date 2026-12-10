#!/usr/bin/env bash
# ProxyHub 3x-ui 安装脚本。
# 用法：install_xui.sh <params.env>
# 说明：固定版本下载 + 可选 sha256 校验 + 失败回滚到旧目录。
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
[ "$(id -u)" -eq 0 ] || die "需要 root 权限安装面板"

XUI_VERSION="${XUI_VERSION:-}"
XUI_SHA256="${XUI_SHA256:-}"
PANEL_PORT="${PANEL_PORT:-2053}"
WEB_BASE_PATH="${WEB_BASE_PATH:-/}"
PANEL_USER="${PANEL_USER:-admin}"
PANEL_PASSWORD="${PANEL_PASSWORD:-}"
LISTEN_IP="${LISTEN_IP:-}"
CERT_FULLCHAIN="${CERT_FULLCHAIN:-}"
CERT_KEY="${CERT_KEY:-}"
BACKUP_DIR="${BACKUP_DIR:-/opt/proxyhub/backups}"

[ -n "$XUI_VERSION" ] || die "缺少 XUI_VERSION"
[ -n "$PANEL_PASSWORD" ] || die "缺少面板密码"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  armv7l|armv7*) ARCH="armv7" ;;
  *) die "不支持的 CPU 架构：$ARCH_RAW" ;;
esac

TMP_DIR="$(mktemp -d)"
ROLLBACK=0
restore() {
  if [ "$ROLLBACK" -eq 1 ]; then
    systemctl stop x-ui >/dev/null 2>&1 || true
    rm -rf /usr/local/x-ui
    if [ -d /usr/local/x-ui.old ]; then
      mv /usr/local/x-ui.old /usr/local/x-ui
      systemctl daemon-reload >/dev/null 2>&1 || true
      systemctl start x-ui >/dev/null 2>&1 || true
    fi
  fi
  rm -rf "$TMP_DIR"
}
trap restore EXIT

TARBALL="$TMP_DIR/x-ui.tar.gz"
URL="https://github.com/MHSanaei/3x-ui/releases/download/v${XUI_VERSION}/x-ui-linux-${ARCH}.tar.gz"
if ! curl -fL --retry 3 --connect-timeout 15 --max-time 180 -o "$TARBALL" "$URL"; then
  die "下载 3x-ui ${XUI_VERSION}（${ARCH}）失败"
fi

ACTUAL_SHA="$(sha256sum "$TARBALL" | awk '{print $1}')"
emit sha256 "$ACTUAL_SHA"
EXPECTED_SHA="$XUI_SHA256"
if [ -z "$EXPECTED_SHA" ]; then
  # 未内置校验和时，使用发布页同目录的 .sha256 文件（可发现截断/损坏的下载）
  if curl -fsSL --retry 2 --connect-timeout 10 --max-time 30 -o "$TMP_DIR/x-ui.tar.gz.sha256" "${URL}.sha256"; then
    EXPECTED_SHA="$(awk '{print $1}' "$TMP_DIR/x-ui.tar.gz.sha256")"
  fi
fi
if [ -n "$EXPECTED_SHA" ] && [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  die "安装包 sha256 校验失败（期望 $EXPECTED_SHA，实际 $ACTUAL_SHA）"
fi
emit sha256_enforced "$([ -n "$EXPECTED_SHA" ] && echo 1 || echo 0)"

tar -xzf "$TARBALL" -C "$TMP_DIR"
SRC="$TMP_DIR/x-ui"
if [ ! -d "$SRC" ]; then
  SRC="$(find "$TMP_DIR" -maxdepth 2 -type d -name 'x-ui' | head -n1)"
fi
[ -n "$SRC" ] && [ -d "$SRC" ] || die "安装包结构异常：未找到 x-ui 目录"

mkdir -p "$BACKUP_DIR"
BACKUP_PATH=""
if [ -d /etc/x-ui ]; then
  BACKUP_PATH="$BACKUP_DIR/x-ui-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
  if ! tar -czf "$BACKUP_PATH" -C /etc x-ui 2>/dev/null; then
    BACKUP_PATH=""
  fi
fi
emit backup_path "$BACKUP_PATH"

systemctl stop x-ui >/dev/null 2>&1 || true
rm -rf /usr/local/x-ui.old
if [ -d /usr/local/x-ui ]; then
  mv /usr/local/x-ui /usr/local/x-ui.old
fi
ROLLBACK=1

cp -a "$SRC" /usr/local/x-ui
chmod +x /usr/local/x-ui/x-ui
for binary in /usr/local/x-ui/bin/xray-linux-*; do
  [ -f "$binary" ] && chmod +x "$binary"
done

if [ -f /usr/local/x-ui/x-ui.service ]; then
  cp -f /usr/local/x-ui/x-ui.service /etc/systemd/system/x-ui.service
else
  cat > /etc/systemd/system/x-ui.service <<'UNIT'
[Unit]
Description=x-ui Service
After=network.target
Wants=network.target

[Service]
Type=simple
WorkingDirectory=/usr/local/x-ui/
Environment="XRAY_VMESS_AEAD_FORCED=false"
ExecStart=/usr/local/x-ui/x-ui
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT
fi

XUI_BIN=/usr/local/x-ui/x-ui
"$XUI_BIN" setting -port "$PANEL_PORT" -webBasePath "$WEB_BASE_PATH" \
  -username "$PANEL_USER" -password "$PANEL_PASSWORD" >/dev/null

# 3x-ui 的 CLI 即使写库失败也返回 0，因此必须回读关键设置，未生效就回滚。
SHOW_SETTINGS="$("$XUI_BIN" setting -show true 2>&1 || true)"
SHOW_PORT="$(printf '%s\n' "$SHOW_SETTINGS" | awk -F': ' '/^port: /{print $2; exit}')"
SHOW_BASE="$(printf '%s\n' "$SHOW_SETTINGS" | awk -F': ' '/^webBasePath: /{print $2; exit}')"
SHOW_DEFAULT="$(printf '%s\n' "$SHOW_SETTINGS" | awk -F': ' '/^hasDefaultCredential: /{print $2; exit}')"
[ "$SHOW_PORT" = "$PANEL_PORT" ] || die "面板端口未写入（期望 $PANEL_PORT，实际 ${SHOW_PORT:-空}）"
[ "${SHOW_BASE%/}" = "${WEB_BASE_PATH%/}" ] || die "Web Base Path 未写入（期望 $WEB_BASE_PATH，实际 ${SHOW_BASE:-空}）"
[ "$SHOW_DEFAULT" = "false" ] || die "面板默认凭据未替换，拒绝启动"

LISTEN_SUPPORTED=0
if [ -n "$LISTEN_IP" ]; then
  if "$XUI_BIN" setting -listenIP "$LISTEN_IP" >/dev/null 2>&1; then
    LISTEN_SUPPORTED=1
  fi
fi
emit listen_ip_supported "$LISTEN_SUPPORTED"

CERT_CONFIGURED=0
if [ -n "$CERT_FULLCHAIN" ] && [ -s "$CERT_FULLCHAIN" ] && [ -n "$CERT_KEY" ] && [ -s "$CERT_KEY" ]; then
  if "$XUI_BIN" cert -webCert "$CERT_FULLCHAIN" -webCertKey "$CERT_KEY" >/dev/null 2>&1; then
    CERT_CONFIGURED=1
  fi
fi
emit cert_configured "$CERT_CONFIGURED"
if [ -n "$CERT_FULLCHAIN" ] && [ "$CERT_CONFIGURED" -ne 1 ]; then
  die "面板证书未能写入（请检查证书文件与 x-ui cert 命令）"
fi
if [ "$CERT_CONFIGURED" -eq 1 ]; then
  CERT_SHOW="$("$XUI_BIN" setting -getCert true 2>&1 || true)"
  printf '%s\n' "$CERT_SHOW" | grep -Fq "cert: $CERT_FULLCHAIN" \
    || die "面板证书路径未写入（期望 $CERT_FULLCHAIN）"
  printf '%s\n' "$CERT_SHOW" | grep -Fq "key: $CERT_KEY" \
    || die "面板私钥路径未写入（期望 $CERT_KEY）"
fi

systemctl daemon-reload
systemctl enable x-ui >/dev/null 2>&1 || die "x-ui 开机自启设置失败"
systemctl restart x-ui

for _ in $(seq 1 40); do
  systemctl is-active --quiet x-ui && break
  sleep 1
done
systemctl is-active --quiet x-ui || die "x-ui 服务未能启动，请查看 journalctl -u x-ui"

LISTEN_ADDR=""
for _ in $(seq 1 30); do
  LISTEN_ADDR="$(ss -lnt 2>/dev/null | awk -v p=":$PANEL_PORT" '$4 ~ p"$" {print $4; exit}')"
  [ -n "$LISTEN_ADDR" ] && break
  sleep 1
done
[ -n "$LISTEN_ADDR" ] || die "面板端口 $PANEL_PORT 未监听"
emit listen_addr "$LISTEN_ADDR"

if [ "$LISTEN_IP" = "127.0.0.1" ]; then
  case "$LISTEN_ADDR" in
    127.0.0.1:*) : ;;
    *) die "面板未按预期只监听 127.0.0.1（实际 $LISTEN_ADDR），已回滚" ;;
  esac
fi

ROLLBACK=0
emit ok 1
emit version "$XUI_VERSION"
emit panel_port "$PANEL_PORT"
emit web_base_path "$WEB_BASE_PATH"
exit 0
