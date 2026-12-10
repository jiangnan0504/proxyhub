#!/usr/bin/env bash
# ProxyHub S-UI 安装脚本。
# 用法：install_sui.sh <params.env>
# 固定版本下载 + SHA256SUMS 校验 + 保留旧数据库 + 失败回滚。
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

SUI_VERSION="${SUI_VERSION:-}"
PANEL_PORT="${PANEL_PORT:-2095}"
WEB_BASE_PATH="${WEB_BASE_PATH:-/app/}"
PANEL_USER="${PANEL_USER:-admin}"
PANEL_PASSWORD="${PANEL_PASSWORD:-}"
SUB_PORT="${SUB_PORT:-2096}"
SUB_PATH="${SUB_PATH:-/sub/}"
BACKUP_DIR="${BACKUP_DIR:-/opt/proxyhub/backups}"

[ -n "$SUI_VERSION" ] || die "缺少 SUI_VERSION"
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
OLD_DIR=""
restore() {
  if [ "$ROLLBACK" -eq 1 ]; then
    systemctl stop s-ui >/dev/null 2>&1 || true
    rm -rf /usr/local/s-ui
    if [ -n "$OLD_DIR" ] && [ -d "$OLD_DIR" ]; then
      mv "$OLD_DIR" /usr/local/s-ui
      systemctl daemon-reload >/dev/null 2>&1 || true
      systemctl start s-ui >/dev/null 2>&1 || true
    else
      systemctl disable s-ui >/dev/null 2>&1 || true
      rm -f /etc/systemd/system/s-ui.service
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  fi
  rm -rf "$TMP_DIR"
}
trap restore EXIT

TARBALL="$TMP_DIR/s-ui.tar.gz"
SUMS="$TMP_DIR/SHA256SUMS"
BASE_URL="https://github.com/alireza0/s-ui/releases/download/v${SUI_VERSION}"
ARCHIVE_NAME="s-ui-linux-${ARCH}.tar.gz"

if ! curl -fL --retry 3 --connect-timeout 15 --max-time 240 -o "$TARBALL" "${BASE_URL}/${ARCHIVE_NAME}"; then
  die "下载 S-UI ${SUI_VERSION}（${ARCH}）失败"
fi
if ! curl -fL --retry 3 --connect-timeout 15 --max-time 60 -o "$SUMS" "${BASE_URL}/SHA256SUMS"; then
  die "下载 S-UI ${SUI_VERSION} 的 SHA256SUMS 失败"
fi

EXPECTED_SHA="$(awk -v f="$ARCHIVE_NAME" '$2 == f || $2 == "*" f { print $1; exit }' "$SUMS")"
[ -n "$EXPECTED_SHA" ] || die "SHA256SUMS 中没有 ${ARCHIVE_NAME} 的校验值"
ACTUAL_SHA="$(sha256sum "$TARBALL" | awk '{print $1}')"
[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || die "安装包 sha256 校验失败（期望 $EXPECTED_SHA，实际 $ACTUAL_SHA）"
emit sha256 "$ACTUAL_SHA"

tar -xzf "$TARBALL" -C "$TMP_DIR"
SRC="$TMP_DIR/s-ui"
if [ ! -d "$SRC" ]; then
  SRC="$(find "$TMP_DIR" -maxdepth 2 -type d -name 's-ui' | head -n1)"
fi
[ -n "$SRC" ] && [ -d "$SRC" ] || die "安装包结构异常：未找到 s-ui 目录"

mkdir -p "$BACKUP_DIR"
BACKUP_PATH=""
if [ -d /usr/local/s-ui ]; then
  BACKUP_PATH="$BACKUP_DIR/s-ui-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
  if ! tar -czf "$BACKUP_PATH" -C /usr/local s-ui 2>/dev/null; then
    BACKUP_PATH=""
  fi
fi
emit backup_path "$BACKUP_PATH"

systemctl stop s-ui >/dev/null 2>&1 || true
if [ -d /usr/local/s-ui ]; then
  OLD_DIR="/usr/local/s-ui.old.$$"
  rm -rf "$OLD_DIR"
  mv /usr/local/s-ui "$OLD_DIR"
fi
ROLLBACK=1

mkdir -p /usr/local
cp -a "$SRC" /usr/local/s-ui
chmod +x /usr/local/s-ui/sui
if [ -f /usr/local/s-ui/s-ui.sh ]; then
  cp -f /usr/local/s-ui/s-ui.sh /usr/bin/s-ui
  chmod +x /usr/bin/s-ui
fi

# 升级时保留旧数据库；新安装包本身不包含 db。
if [ -n "$OLD_DIR" ] && [ -d "$OLD_DIR/db" ]; then
  rm -rf /usr/local/s-ui/db
  cp -a "$OLD_DIR/db" /usr/local/s-ui/db
fi

if [ -f /usr/local/s-ui/s-ui.service ]; then
  cp -f /usr/local/s-ui/s-ui.service /etc/systemd/system/s-ui.service
else
  cat > /etc/systemd/system/s-ui.service <<'UNIT'
[Unit]
Description=s-ui Service
After=network.target
Wants=network.target

[Service]
Type=simple
WorkingDirectory=/usr/local/s-ui/
ExecStart=/usr/local/s-ui/sui
Restart=on-failure
RestartSec=10s
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=read-only

[Install]
WantedBy=multi-user.target
UNIT
fi

/usr/local/s-ui/sui migrate >/dev/null
/usr/local/s-ui/sui setting \
  -port "$PANEL_PORT" \
  -path "$WEB_BASE_PATH" \
  -subPort "$SUB_PORT" \
  -subPath "$SUB_PATH" >/dev/null
/usr/local/s-ui/sui admin -username "$PANEL_USER" -password "$PANEL_PASSWORD" >/dev/null

systemctl daemon-reload
systemctl enable s-ui >/dev/null 2>&1 || die "S-UI 开机自启设置失败"
systemctl restart s-ui

for _ in $(seq 1 40); do
  systemctl is-active --quiet s-ui && break
  sleep 1
done
systemctl is-active --quiet s-ui || die "S-UI 服务未能启动，请查看 journalctl -u s-ui"

LISTEN_ADDR=""
for _ in $(seq 1 30); do
  LISTEN_ADDR="$(ss -lnt 2>/dev/null | awk -v p=":$PANEL_PORT" '$4 ~ p"$" {print $4; exit}')"
  [ -n "$LISTEN_ADDR" ] && break
  sleep 1
done
[ -n "$LISTEN_ADDR" ] || die "面板端口 $PANEL_PORT 未监听"

ROLLBACK=0
emit ok 1
emit version "$SUI_VERSION"
emit panel_port "$PANEL_PORT"
emit web_base_path "$WEB_BASE_PATH"
emit listen_addr "$LISTEN_ADDR"
exit 0
