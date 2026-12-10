#!/usr/bin/env bash
# ProxyHub one-command installer.
#
# This script intentionally only prepares the runtime. Administrator creation,
# domain/DNS, local VPS registration, 3x-ui, certificate, node and Clash Verge
# subscription are completed in the browser onboarding wizard.
set -Eeuo pipefail
umask 022

INSTALL_DIR="${PROXYHUB_INSTALL_DIR:-/opt/proxyhub}"
SOURCE_DIR="${PROXYHUB_SOURCE_DIR:-/opt/proxyhub-src}"
REPO_URL="${PROXYHUB_REPO_URL:-https://github.com/jiangnan0504/proxyhub.git}"
REPO_REF="${PROXYHUB_REF:-main}"
IMAGE_TAG="${PROXYHUB_IMAGE_TAG:-latest}"
IMAGE_OWNER="${PROXYHUB_IMAGE_OWNER:-jiangnan0504}"
FRONTEND_PORT="${PROXYHUB_FRONTEND_PORT:-8081}"
PUBLIC_IP="${PROXYHUB_PUBLIC_IP:-}"
SSH_PORT="${PROXYHUB_LOCAL_SSH_PORT:-}"

log() { printf '\033[1;34m[ProxyHub]\033[0m %s\n' "$*"; }
ok() { printf '\033[1;32m[  OK  ]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[ FAIL ]\033[0m %s\n' "$*" >&2; exit 1; }
on_error() {
  local code=$?
  printf '\033[1;31m[ FAIL ]\033[0m line %s exited with %s\n' "${BASH_LINENO[0]:-?}" "$code" >&2
  printf 'Logs: cd %s && docker compose -p proxyhub -f compose.yaml -f compose.onboarding.yaml logs --tail=120\n' "$INSTALL_DIR" >&2
  exit "$code"
}
trap on_error ERR

random_hex() {
  openssl rand -hex "$1"
}

fernet_key() {
  openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n'
}

detect_public_ip() {
  local value=""
  for url in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    value="$(curl -fsS --max-time 8 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$value" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
      printf '%s' "$value"
      return 0
    fi
  done
  value="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}' || true)"
  if [[ "$value" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    printf '%s' "$value"
    return 0
  fi
  return 1
}

install_host_dependencies() {
  command -v apt-get >/dev/null 2>&1 || die "Currently supported on Debian/Ubuntu VPS only."
  log "Installing base packages"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y >/dev/null
  apt-get install -y ca-certificates curl git iproute2 openssl openssh-server >/dev/null
}

install_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "Docker Compose is already available"
    return 0
  fi
  log "Installing Docker Engine"
  curl -fsSL https://get.docker.com | sh >/dev/null
  systemctl enable --now docker >/dev/null 2>&1
  command -v docker >/dev/null 2>&1 || die "Docker installation failed"
  docker compose version >/dev/null 2>&1 || die "Docker Compose plugin is unavailable"
}

sync_source() {
  log "Downloading ProxyHub deployment files"
  if [ -d "$SOURCE_DIR/.git" ]; then
    git -C "$SOURCE_DIR" fetch --depth 1 origin "$REPO_REF" >/dev/null
    git -C "$SOURCE_DIR" checkout -q FETCH_HEAD
  else
    if [ -e "$SOURCE_DIR" ]; then
      die "Source directory exists but is not a Git checkout: $SOURCE_DIR"
    fi
    git clone --depth 1 --branch "$REPO_REF" "$REPO_URL" "$SOURCE_DIR" >/dev/null
  fi
  [ -f "$SOURCE_DIR/compose.yaml" ] || die "compose.yaml is missing from the source"
  [ -f "$SOURCE_DIR/compose.onboarding.yaml" ] || die "compose.onboarding.yaml is missing"
}

prepare_directories() {
  log "Preparing install directories"
  mkdir -p \
    "$INSTALL_DIR/data" \
    "$INSTALL_DIR/logs" \
    "$INSTALL_DIR/backups" \
    "$INSTALL_DIR/.ssh" \
    "$INSTALL_DIR/gateway" \
    /etc/proxyhub/certs
  chmod 755 "$INSTALL_DIR"
  chmod 700 "$INSTALL_DIR/.ssh"
  chmod 700 /etc/proxyhub/certs
  cp "$SOURCE_DIR/compose.yaml" "$INSTALL_DIR/compose.yaml"
  cp "$SOURCE_DIR/compose.onboarding.yaml" "$INSTALL_DIR/compose.onboarding.yaml"
  if [ ! -f "$INSTALL_DIR/gateway/Caddyfile" ]; then
    cp "$SOURCE_DIR/deploy/gateway/Caddyfile" "$INSTALL_DIR/gateway/Caddyfile"
  fi
}

prepare_local_ssh() {
  log "Preparing the local management SSH key"
  local key="$INSTALL_DIR/.ssh/proxyhub_ed25519"
  if [ ! -f "$key" ]; then
    ssh-keygen -q -t ed25519 -N '' -C "proxyhub-installer" -f "$key"
  fi
  chmod 600 "$key"
  chmod 644 "$key.pub"
  mkdir -p /root/.ssh
  chmod 700 /root/.ssh
  touch /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
  if ! grep -qxF "$(cat "$key.pub")" /root/.ssh/authorized_keys; then
    cat "$key.pub" >> /root/.ssh/authorized_keys
  fi
}

write_env() {
  local secret_key encryption_key existing_secret existing_encryption
  existing_secret=""
  existing_encryption=""
  if [ -f "$INSTALL_DIR/.env" ]; then
    existing_secret="$(sed -n 's/^PROXYHUB_SECRET_KEY=//p' "$INSTALL_DIR/.env" | head -n1)"
    existing_encryption="$(sed -n 's/^PROXYHUB_ENCRYPTION_KEY=//p' "$INSTALL_DIR/.env" | head -n1)"
  fi
  secret_key="${existing_secret:-$(random_hex 32)}"
  encryption_key="${existing_encryption:-$(fernet_key)}"
  log "Writing runtime configuration"
  cat > "$INSTALL_DIR/.env" <<EOF
PROXYHUB_BACKEND_IMAGE=ghcr.io/${IMAGE_OWNER}/proxyhub-public-backend:${IMAGE_TAG}
PROXYHUB_FRONTEND_IMAGE=ghcr.io/${IMAGE_OWNER}/proxyhub-public-frontend:${IMAGE_TAG}
PROXYHUB_FRONTEND_BIND=127.0.0.1
PROXYHUB_FRONTEND_PORT=${FRONTEND_PORT}
PROXYHUB_PUBLIC_IP=${PUBLIC_IP}
PROXYHUB_LOCAL_SSH_PORT=${SSH_PORT}
PROXYHUB_SOURCE_DIR=${SOURCE_DIR}
PROXYHUB_HOST_DATA_DIR=${INSTALL_DIR}/data
PROXYHUB_HOST_LOG_DIR=${INSTALL_DIR}/logs
PROXYHUB_HOST_BACKUP_DIR=${INSTALL_DIR}/backups
PROXYHUB_HOST_SSH_DIR=${INSTALL_DIR}/.ssh
PROXYHUB_HOST_GATEWAY_DIR=${INSTALL_DIR}/gateway
PROXYHUB_HOST_CERTS_DIR=/etc/proxyhub/certs
PROXYHUB_SECRET_KEY=${secret_key}
PROXYHUB_ENCRYPTION_KEY=${encryption_key}
PROXYHUB_ADMIN_PASSWORD=
PROXYHUB_CORS_ORIGINS=http://127.0.0.1:${FRONTEND_PORT},http://localhost:${FRONTEND_PORT}
PROXYHUB_LOG_LEVEL=INFO
PROXYHUB_SCHEDULER_ENABLED=true
EOF
  chmod 600 "$INSTALL_DIR/.env"
}

open_host_firewall() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    ufw allow 22/tcp >/dev/null 2>&1 || true
    ufw allow 80/tcp >/dev/null 2>&1 || true
    ufw allow 443/tcp >/dev/null 2>&1 || true
    ufw allow 8080/tcp >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-service=ssh >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-service=http >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-service=https >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=8080/tcp >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

compose() {
  docker compose \
    --project-name proxyhub \
    --project-directory "$INSTALL_DIR" \
    -f "$INSTALL_DIR/compose.yaml" \
    -f "$INSTALL_DIR/compose.onboarding.yaml" \
    "$@"
}

deploy_containers() {
  log "Pulling ProxyHub images"
  if ! compose pull backend frontend gateway; then
    log "Prebuilt images unavailable; building from source"
    compose build backend frontend
  fi
  log "Starting ProxyHub"
  compose up -d --remove-orphans
}

wait_for_health() {
  log "Waiting for ProxyHub health check"
  local code=""
  for _ in $(seq 1 60); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 \
      "http://127.0.0.1:8080/api/health" 2>/dev/null || true)"
    case "$code" in
      2??|3??)
        ok "ProxyHub is healthy (HTTP $code)"
        return 0
        ;;
    esac
    sleep 2
  done
  compose ps >&2 || true
  die "ProxyHub did not become reachable at http://127.0.0.1:8080/api/health"
}

print_summary() {
  cat <<EOF

================ ProxyHub installation complete ================
Open this address in your browser:

    http://${PUBLIC_IP}:8080

The page will guide you through:
  1. administrator account
  2. domain
  3. Cloudflare API Token and DNS
  4. current server
  5. 3x-ui installation
  6. certificate and node generation
  7. HTTPS switch and Clash Verge import

Install directory : ${INSTALL_DIR}
Runtime env       : ${INSTALL_DIR}/.env
Gateway config    : ${INSTALL_DIR}/gateway/Caddyfile

Cloud firewall reminder:
  Allow TCP 80, 443 and 8080 now. Allow the generated node port after step 6.
================================================================
EOF
}

main() {
  [ "$(id -u)" -eq 0 ] || die "Run this installer as root"
  install_host_dependencies
  install_docker
  if [ -z "$PUBLIC_IP" ]; then
    PUBLIC_IP="$(detect_public_ip || true)"
  fi
  [ -n "$PUBLIC_IP" ] || die "Unable to detect the public IPv4. Set PROXYHUB_PUBLIC_IP and retry."
  if [ -z "$SSH_PORT" ] && [ -n "${SSH_CONNECTION:-}" ]; then
    read -r _ssh_client_ip _ssh_client_port _ssh_server_ip SSH_PORT <<< "$SSH_CONNECTION"
  fi
  SSH_PORT="${SSH_PORT:-22}"
  [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || die "Invalid SSH port: $SSH_PORT"
  sync_source
  prepare_directories
  prepare_local_ssh
  write_env
  open_host_firewall
  deploy_containers
  wait_for_health
  print_summary
}

main "$@"
