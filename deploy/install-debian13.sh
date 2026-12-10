#!/usr/bin/env bash
# ProxyHub installer for a fresh Debian 12/13 VPS.
#
# Scope of this script:
#   * install Docker CE + Compose and Nginx
#   * obtain prebuilt images (offline bundle or registry) or build from source
#   * start ProxyHub on http://<public-ip>/
#   * optionally bind an existing TLS certificate and serve the web UI over HTTPS
#   * create the first administrator and register this host over SSH
#
# Certificate issuance, 3x-ui installation, node generation and certificate
# lifecycle management are intentionally left to the ProxyHub web UI after login.
#
# A bare VPS contains no source tree and no images. Pick one artifact source:
#   --bundle FILE|URL             offline bundle with compose.yaml + images.tar
#   --image-prefix PREFIX         pull prebuilt images, e.g. ghcr.io/owner
#   --source DIR                  build from a local source checkout
#   --archive FILE|URL            build from a source tarball
#   --repo URL                    clone and build from Git
#
# Examples:
#   sudo bash install-debian13.sh --ip 203.0.113.10 --bundle /root/proxyhub-bundle.tar.gz
#   sudo bash install-debian13.sh --ip 203.0.113.10 --image-prefix ghcr.io/owner
#   curl -fsSL https://example.com/install-debian13.sh | sudo bash -s -- \
#     --ip 203.0.113.10 --image-prefix ghcr.io/owner

set -Eeuo pipefail
umask 022

SOURCE_PATH="${BASH_SOURCE[0]:-}"
if [ -n "$SOURCE_PATH" ]; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "$SOURCE_PATH")" && pwd)"
else
  # curl | bash: there is no script path; resolve artifacts from the CWD.
  SCRIPT_DIR="$PWD"
fi
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

INSTALL_DIR="/opt/proxyhub"
PUBLIC_IP=""
NODE_HOST=""
SSH_HOST=""
WEB_DOMAIN=""
WEB_TLS_CERT=""
WEB_TLS_KEY=""
WEB_TLS_DISABLED=0
BUNDLE=""
IMAGE_PREFIX=""
IMAGE_TAG="0.2.0"
SOURCE_DIR=""
ARCHIVE=""
REPO_URL=""
GIT_TOKEN=""
REGISTRY_USER=""
REGISTRY_TOKEN=""
ADMIN_USER="admin"
ADMIN_PASSWORD=""
BOOTSTRAP_PASSWORD=""
SSH_PORT="22"
FRONTEND_PORT="8080"
CREDENTIALS_FILE="/root/proxyhub-credentials.txt"
REGISTER_SELF=1
WITH_NGINX=1
SKIP_DOCKER_INSTALL=0
ALLOW_BUILD=0
DRY_RUN=0
ARTIFACT_MODE=""
ADMIN_VERIFIED=0

TOKEN=""
HTTP_CODE=""
HTTP_BODY=""
WEB_URL=""
SERVER_ID=""
SECRET_KEY=""
ENCRYPTION_KEY=""
SSH_KEY=""

log()  { printf '\033[1;34m[ProxyHub]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[  OK  ]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[ WARN ]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[ FAIL ]\033[0m %s\n' "$*" >&2; exit 1; }

on_error() {
  local code=$?
  printf '\033[1;31m[ FAIL ]\033[0m line %s exited with %s\n' "${BASH_LINENO[0]:-?}" "$code" >&2
  printf 'Logs: cd %s && docker compose -p proxyhub logs --tail=120\n' "$INSTALL_DIR" >&2
  exit "$code"
}
trap on_error ERR

usage() {
  cat <<'USAGE'
ProxyHub installer for a fresh Debian 12/13 VPS

Usage:
  sudo bash install-debian13.sh --ip PUBLIC_IP (--bundle FILE|URL | --image-prefix PREFIX)

Required on a bare VPS (pick one artifact source):
  --bundle FILE|URL        Offline bundle: compose.yaml + images.tar
  --image-prefix PREFIX    Pull prebuilt images, e.g. ghcr.io/owner
  --source DIR             Build from a local source directory
  --archive FILE|URL       Build from a source .tar.gz
  --repo URL               Clone and build from a Git repository

Common options:
  --ip IP                  Public IPv4 of this VPS (prompted if omitted)
  --node-host HOST         Address written into generated node links
                           (default: --ip)
  --ssh-host HOST          SSH address used for self-management and node links
                           (default: --ip; must be reachable from the container)
  --ssh-port PORT          SSH port (default: 22)
  --web-domain DOMAIN      Serve the web UI over HTTPS using an existing certificate
  --web-cert FILE          TLS full-chain file (default: /etc/proxyhub/certs/DOMAIN/fullchain.pem)
  --web-key FILE           TLS private key file (default: /etc/proxyhub/certs/DOMAIN/privkey.pem)
  --no-web-tls             Ignore a previously configured HTTPS web domain
  --image-tag TAG          Prebuilt image tag (default: 0.2.0)
  --registry-user USER     Registry username for --image-prefix
  --registry-token TOKEN   Registry token for --image-prefix
  --admin-user USER        ProxyHub admin username (default: admin)
  --admin-password PASS    ProxyHub admin password (default: random)
  --frontend-port PORT     Local frontend port (default: 8080)
  --install-dir DIR        Install directory (default: /opt/proxyhub)
  --credentials-file FILE  Credential output file
  --no-nginx               Do not install host Nginx; expose port 8080
  --no-self-manage         Do not register this host in VPS management
  --allow-build            Allow a source build on less than 1.5 GB RAM
  --skip-docker-install    Docker/Compose must already be available
  --dry-run                Print the plan without changing the system
  -h, --help               Show this help

Post-install flow:
  1. Open the printed HTTP/HTTPS URL and log in.
  2. Use DDNS / Cloudflare DNS to point a domain at this VPS.
  3. Use VPS Management to install 3x-ui, generate a node and import it.
  4. Use Config Generation to publish a subscription for Clash Verge.
USAGE
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --ip) PUBLIC_IP="${2:-}"; shift 2 ;;
      --node-host) NODE_HOST="${2:-}"; shift 2 ;;
      --ssh-host) SSH_HOST="${2:-}"; shift 2 ;;
      --web-domain) WEB_DOMAIN="${2:-}"; shift 2 ;;
      --web-cert) WEB_TLS_CERT="${2:-}"; shift 2 ;;
      --web-key) WEB_TLS_KEY="${2:-}"; shift 2 ;;
      --no-web-tls) WEB_TLS_DISABLED=1; WEB_DOMAIN=""; WEB_TLS_CERT=""; WEB_TLS_KEY=""; shift ;;
      --bundle) BUNDLE="${2:-}"; shift 2 ;;
      --image-prefix) IMAGE_PREFIX="${2:-}"; shift 2 ;;
      --image-tag) IMAGE_TAG="${2:-}"; shift 2 ;;
      --registry-user) REGISTRY_USER="${2:-}"; shift 2 ;;
      --registry-token) REGISTRY_TOKEN="${2:-}"; shift 2 ;;
      --source) SOURCE_DIR="${2:-}"; shift 2 ;;
      --archive) ARCHIVE="${2:-}"; shift 2 ;;
      --repo) REPO_URL="${2:-}"; shift 2 ;;
      --git-token) GIT_TOKEN="${2:-}"; shift 2 ;;
      --admin-user) ADMIN_USER="${2:-}"; shift 2 ;;
      --admin-password) ADMIN_PASSWORD="${2:-}"; shift 2 ;;
      --ssh-port) SSH_PORT="${2:-}"; shift 2 ;;
      --frontend-port) FRONTEND_PORT="${2:-}"; shift 2 ;;
      --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
      --credentials-file) CREDENTIALS_FILE="${2:-}"; shift 2 ;;
      --no-nginx) WITH_NGINX=0; shift ;;
      --no-self-manage) REGISTER_SELF=0; shift ;;
      --allow-build) ALLOW_BUILD=1; shift ;;
      --skip-docker-install) SKIP_DOCKER_INSTALL=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "Unknown option: $1 (use --help)" ;;
    esac
  done

  [[ "$ADMIN_USER" =~ ^[A-Za-z0-9._-]{3,64}$ ]] || die "Invalid --admin-user"
  [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && [ "$SSH_PORT" -ge 1 ] && [ "$SSH_PORT" -le 65535 ] \
    || die "Invalid --ssh-port"
  [[ "$FRONTEND_PORT" =~ ^[0-9]+$ ]] && [ "$FRONTEND_PORT" -ge 1 ] && [ "$FRONTEND_PORT" -le 65535 ] \
    || die "Invalid --frontend-port"
  [[ "$IMAGE_TAG" =~ ^[A-Za-z0-9._-]+$ ]] || die "Invalid --image-tag"
  [ -n "$NODE_HOST" ] || NODE_HOST="$PUBLIC_IP"
  WEB_DOMAIN="$(printf '%s' "$WEB_DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
  if [ -n "$WEB_DOMAIN" ]; then
    [[ "$WEB_DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] \
      || die "Invalid --web-domain"
  fi
  if [ "$WITH_NGINX" -eq 0 ] && [ -n "$WEB_DOMAIN" ]; then
    die "--web-domain cannot be used together with --no-nginx"
  fi
  if { [ -n "$WEB_TLS_CERT" ] || [ -n "$WEB_TLS_KEY" ]; } && [ -z "$WEB_DOMAIN" ]; then
    die "--web-cert/--web-key require --web-domain"
  fi
}

load_saved_web_tls() {
  [ "$WEB_TLS_DISABLED" -eq 0 ] || return 0
  [ -f "$INSTALL_DIR/.env" ] || return 0
  [ -n "$WEB_DOMAIN" ] || WEB_DOMAIN="$(env_get PROXYHUB_WEB_DOMAIN)"
  [ -n "$WEB_TLS_CERT" ] || WEB_TLS_CERT="$(env_get PROXYHUB_WEB_TLS_CERT)"
  [ -n "$WEB_TLS_KEY" ] || WEB_TLS_KEY="$(env_get PROXYHUB_WEB_TLS_KEY)"
}

validate_web_tls() {
  [ -n "$WEB_DOMAIN" ] || return 0
  WEB_TLS_CERT="${WEB_TLS_CERT:-/etc/proxyhub/certs/$WEB_DOMAIN/fullchain.pem}"
  WEB_TLS_KEY="${WEB_TLS_KEY:-/etc/proxyhub/certs/$WEB_DOMAIN/privkey.pem}"
  [ -r "$WEB_TLS_CERT" ] || die "TLS certificate is not readable: $WEB_TLS_CERT"
  [ -r "$WEB_TLS_KEY" ] || die "TLS private key is not readable: $WEB_TLS_KEY"
}

select_artifact_mode() {
  if [ -n "$BUNDLE" ]; then
    ARTIFACT_MODE="bundle"
  elif [ -n "$IMAGE_PREFIX" ]; then
    ARTIFACT_MODE="images"
  elif [ -n "$SOURCE_DIR" ] || [ -n "$ARCHIVE" ] || [ -n "$REPO_URL" ]; then
    ARTIFACT_MODE="build"
  elif [ -f "$REPO_ROOT/compose.yaml" ] && [ -f "$REPO_ROOT/backend/Dockerfile" ]; then
    ARTIFACT_MODE="build"
    SOURCE_DIR="$REPO_ROOT"
  else
    ARTIFACT_MODE=""
  fi
}

require_root() {
  [ "$(id -u)" -eq 0 ] || die "Please run as root (sudo bash $0 ...)"
}

detect_os() {
  [ -r /etc/os-release ] || die "/etc/os-release not found"
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-unknown}"
  OS_VERSION="${VERSION_ID:-unknown}"
  OS_PRETTY="${PRETTY_NAME:-$OS_ID $OS_VERSION}"
  case "$OS_ID" in
    debian) ;;
    *) die "This installer targets Debian 12/13, detected: $OS_PRETTY" ;;
  esac
  case "$OS_VERSION" in
    12|13) ;;
    *) warn "Tested on Debian 12/13; detected $OS_PRETTY. Continuing." ;;
  esac
  ARCH_RAW="$(uname -m)"
  case "$ARCH_RAW" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "Unsupported CPU architecture: $ARCH_RAW" ;;
  esac
}

detect_public_ip_raw() {
  local ip=""
  if command -v curl >/dev/null 2>&1; then
    ip="$(curl -4 -fsS --max-time 10 https://api.ipify.org 2>/dev/null || true)"
    if [ -z "$ip" ]; then
      ip="$(curl -4 -fsS --max-time 10 https://ifconfig.me/ip 2>/dev/null || true)"
    fi
  elif command -v wget >/dev/null 2>&1; then
    ip="$(wget -4 -qO- --timeout=10 https://api.ipify.org 2>/dev/null || true)"
  elif command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 -o addr show scope global 2>/dev/null | awk 'NR==1 {split($4,a,"/"); print a[1]}')"
  fi
  printf '%s' "$ip"
}

validate_ipv4() {
  local ip="$1" octet
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  IFS=. read -r -a octets <<< "$ip"
  for octet in "${octets[@]}"; do
    [ "$octet" -ge 0 ] && [ "$octet" -le 255 ] || return 1
  done
  return 0
}

resolve_public_ip() {
  local detected answer=""
  detected="$(detect_public_ip_raw || true)"
  if [ -z "$PUBLIC_IP" ]; then
    if [ -r /dev/tty ]; then
      if [ -n "$detected" ]; then
        printf 'Public IPv4 of this VPS [%s]: ' "$detected" > /dev/tty
      else
        printf 'Public IPv4 of this VPS: ' > /dev/tty
      fi
      IFS= read -r answer < /dev/tty || answer=""
      PUBLIC_IP="${answer:-$detected}"
    else
      PUBLIC_IP="$detected"
    fi
  fi
  [ -n "$PUBLIC_IP" ] || die "Cannot determine the public IPv4. Re-run with --ip PUBLIC_IP."
  validate_ipv4 "$PUBLIC_IP" || die "Invalid IPv4 address: $PUBLIC_IP"
  if [ -n "$detected" ] && [ "$detected" != "$PUBLIC_IP" ]; then
    warn "Detected public address $detected, using $PUBLIC_IP instead (NAT / elastic IP)."
  fi
  [ -n "$NODE_HOST" ] || NODE_HOST="$PUBLIC_IP"
  [ -n "$SSH_HOST" ] || SSH_HOST="$PUBLIC_IP"
  if [ -n "$WEB_DOMAIN" ]; then
    WEB_URL="https://$WEB_DOMAIN/"
  elif [ "$WITH_NGINX" -eq 0 ]; then
    WEB_URL="http://$PUBLIC_IP:$FRONTEND_PORT/"
  else
    WEB_URL="http://$PUBLIC_IP/"
  fi
}

check_resources() {
  local mem_mb free_mb
  mem_mb="$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo)"
  free_mb="$(df -Pm / | awk 'NR==2 {print $4}')"
  if [ "$free_mb" -lt 2048 ]; then
    die "Only ${free_mb}MB free on /; need at least 2GB for images and container data."
  fi
  if [ "$free_mb" -lt 4096 ]; then
    warn "Only ${free_mb}MB free on /; 4GB or more is recommended."
  fi
  if [ "$ARTIFACT_MODE" = "build" ] && [ "$mem_mb" -lt 1536 ] && [ "$ALLOW_BUILD" -ne 1 ]; then
    die "Building on ${mem_mb}MB RAM is unsafe. Use --bundle or --image-prefix, or pass --allow-build."
  fi
  ok "Resources: ${mem_mb}MB RAM, ${free_mb}MB free disk"
}

install_base_packages() {
  log "Installing base packages"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends \
    ca-certificates curl jq openssl gnupg git tar gzip openssh-client \
    iproute2 findutils procps
  if [ "$WITH_NGINX" -eq 1 ]; then
    apt-get install -y -qq --no-install-recommends nginx
  fi
  ok "Base packages ready"
}

install_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    systemctl enable --now docker >/dev/null 2>&1 || true
    if docker info >/dev/null 2>&1; then
      ok "Docker and Compose plugin already available"
      return 0
    fi
    warn "Docker CLI exists but the daemon is not healthy; reinstalling Docker CE"
  fi
  if [ "$SKIP_DOCKER_INSTALL" -eq 1 ]; then
    die "Docker/Compose is missing and --skip-docker-install was given"
  fi

  log "Installing Docker CE from download.docker.com"
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL --retry 3 --max-time 60 https://download.docker.com/linux/debian/gpg \
    -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck disable=SC1091
  . /etc/os-release
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian %s stable\n' \
    "$(dpkg --print-architecture)" "${VERSION_CODENAME:-trixie}" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  systemctl enable --now docker
  docker compose version >/dev/null 2>&1 || die "Docker Compose plugin installation failed"
  ok "Docker CE installed"
}

ensure_swap() {
  local mem_mb swap_mb free_mb size_mb
  mem_mb="$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo)"
  swap_mb="$(awk '/SwapTotal:/ {print int($2/1024)}' /proc/meminfo)"
  if [ "$mem_mb" -ge 2048 ] || [ "$swap_mb" -ge 512 ]; then
    return 0
  fi
  free_mb="$(df -Pm / | awk 'NR==2 {print $4}')"
  if [ "$free_mb" -ge 4096 ]; then size_mb=1024
  elif [ "$free_mb" -ge 3072 ]; then size_mb=768
  elif [ "$free_mb" -ge 2048 ]; then size_mb=512
  else
    warn "Low memory (${mem_mb}MB) and low disk (${free_mb}MB); swap not created."
    return 0
  fi
  log "Creating ${size_mb}MB swap"
  if ! fallocate -l "${size_mb}M" /swapfile 2>/dev/null; then
    dd if=/dev/zero of=/swapfile bs=1M count="$size_mb" status=none
  fi
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  ok "Swap enabled"
}

download_file() {
  local url="$1" dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 --connect-timeout 15 --max-time 900 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -O "$dest" "$url"
  else
    die "curl/wget is required to download $url"
  fi
}

copy_tree() {
  local src="$1" dst="$2"
  mkdir -p "$dst"
  if [ "$(cd "$src" && pwd -P)" = "$(cd "$dst" && pwd -P)" ]; then
    return 0
  fi
  tar -C "$src" -cf - \
    --exclude='./.git' --exclude='./.github' --exclude='./data' \
    --exclude='./logs' --exclude='./backups' --exclude='./.env' \
    --exclude='./.ssh' --exclude='./.tmp' --exclude='./frontend/node_modules' \
    --exclude='./frontend/dist' --exclude='./deploy-staging-*' \
    --exclude='./deploy-files.txt' --exclude='./proxyhub-update-*.tar.gz' \
    --exclude='./dist' --exclude='./*.tar.gz' --exclude='./__pycache__' \
    . | tar -C "$dst" -xf -
}

prepare_bundle() {
  local bundle_path="$BUNDLE" tmp root
  if [[ "$BUNDLE" =~ ^https?:// ]]; then
    bundle_path="/tmp/proxyhub-bundle.tar.gz"
    log "Downloading offline bundle"
    download_file "$BUNDLE" "$bundle_path"
  fi
  [ -f "$bundle_path" ] || die "Bundle not found: $bundle_path"

  log "Extracting offline bundle"
  tmp="$(mktemp -d)"
  tar -xzf "$bundle_path" -C "$tmp"
  root="$(find "$tmp" -maxdepth 3 -name compose.yaml -printf '%h\n' | head -n1)"
  if [ -z "$root" ]; then
    root="$(find "$tmp" -maxdepth 3 -name compose.prebuilt.yaml -printf '%h\n' | head -n1)"
  fi
  [ -n "$root" ] || die "compose.yaml / compose.prebuilt.yaml not found in bundle"
  copy_tree "$root" "$INSTALL_DIR"
  rm -rf "$tmp"

  if [ -f "$INSTALL_DIR/compose.prebuilt.yaml" ] && [ ! -f "$INSTALL_DIR/compose.yaml" ]; then
    cp "$INSTALL_DIR/compose.prebuilt.yaml" "$INSTALL_DIR/compose.yaml"
  fi
  [ -f "$INSTALL_DIR/compose.yaml" ] || die "Bundle did not provide compose.yaml"
  if [ -f "$INSTALL_DIR/image-tag" ]; then
    IMAGE_TAG="$(head -n1 "$INSTALL_DIR/image-tag" | tr -d '[:space:]')"
  fi
  [ -n "$IMAGE_TAG" ] || IMAGE_TAG="0.2.0"

  if [ -f "$INSTALL_DIR/images.tar" ]; then
    log "Loading prebuilt Docker images (this can take a minute)"
    docker load -i "$INSTALL_DIR/images.tar"
    rm -f "$INSTALL_DIR/images.tar"
  else
    die "Bundle has no images.tar; use --image-prefix or a source build instead"
  fi
  ok "Offline bundle ready (tag $IMAGE_TAG)"
}

prepare_images() {
  local registry="${IMAGE_PREFIX%%/*}"
  if [ -n "$REGISTRY_TOKEN" ]; then
    log "Logging in to $registry"
    printf '%s' "$REGISTRY_TOKEN" | \
      docker login "$registry" -u "${REGISTRY_USER:-x}" --password-stdin >/dev/null
  fi
  log "Pulling prebuilt images from $IMAGE_PREFIX (tag $IMAGE_TAG)"
  docker pull "$IMAGE_PREFIX/proxyhub-backend:$IMAGE_TAG"
  docker pull "$IMAGE_PREFIX/proxyhub-frontend:$IMAGE_TAG"
  write_embedded_compose
  ok "Prebuilt images ready"
}

prepare_build() {
  local tmp
  if [ -n "$ARCHIVE" ]; then
    local archive_path="$ARCHIVE"
    if [[ "$ARCHIVE" =~ ^https?:// ]]; then
      archive_path="/tmp/proxyhub-src.tar.gz"
      download_file "$ARCHIVE" "$archive_path"
    fi
    [ -f "$archive_path" ] || die "Archive not found: $archive_path"
    tmp="$(mktemp -d)"
    tar -xzf "$archive_path" -C "$tmp"
    local root
    root="$(find "$tmp" -maxdepth 3 -name compose.yaml -printf '%h\n' | head -n1)"
    [ -n "$root" ] || die "compose.yaml not found in archive"
    copy_tree "$root" "$INSTALL_DIR"
    rm -rf "$tmp"
  elif [ -n "$SOURCE_DIR" ]; then
    [ -f "$SOURCE_DIR/compose.yaml" ] || die "compose.yaml not found in --source $SOURCE_DIR"
    copy_tree "$SOURCE_DIR" "$INSTALL_DIR"
  elif [ -n "$REPO_URL" ]; then
    tmp="$(mktemp -d)"
    if [ -n "$GIT_TOKEN" ]; then
      local auth
      auth="$(printf 'x-access-token:%s' "$GIT_TOKEN" | base64 -w0)"
      git -c "http.extraHeader=Authorization: Basic $auth" clone --depth 1 "$REPO_URL" "$tmp/src"
    else
      git clone --depth 1 "$REPO_URL" "$tmp/src"
    fi
    [ -f "$tmp/src/compose.yaml" ] || die "compose.yaml not found in cloned repository"
    copy_tree "$tmp/src" "$INSTALL_DIR"
    rm -rf "$tmp"
  else
    die "No source directory, archive or repository was provided"
  fi

  [ -f "$INSTALL_DIR/compose.yaml" ] || die "compose.yaml is missing after source copy"
  [ -f "$INSTALL_DIR/backend/Dockerfile" ] || die "backend/Dockerfile is missing"
  [ -f "$INSTALL_DIR/frontend/Dockerfile" ] || die "frontend/Dockerfile is missing"
  if ! grep -q '_REALITY_DEFAULT_SNI = "www.apple.com"' \
      "$INSTALL_DIR/backend/app/services/vps/node_generator.py" 2>/dev/null; then
    warn "Source does not contain the Reality SNI compatibility fix (www.apple.com)."
    warn "Nodes generated later in the UI may use an incompatible Microsoft SNI."
  fi
  ok "Source ready for build"
}

prepare_artifact() {
  mkdir -p "$INSTALL_DIR"
  case "$ARTIFACT_MODE" in
    bundle) prepare_bundle ;;
    images) prepare_images ;;
    build) prepare_build ;;
    *)
      die "No installation artifact. On a bare VPS pass --bundle, --image-prefix, --archive or --repo. Use --help for the full chain."
      ;;
  esac
}

write_embedded_compose() {
  cat > "$INSTALL_DIR/compose.yaml" <<'YAML'
services:
  backend:
    image: ${PROXYHUB_BACKEND_IMAGE:?set PROXYHUB_BACKEND_IMAGE}
    restart: unless-stopped
    stop_grace_period: 30s
    mem_limit: ${PROXYHUB_BACKEND_MEM_LIMIT:-256m}
    env_file:
      - .env
    environment:
      PROXYHUB_ENVIRONMENT: production
      PROXYHUB_LOG_LEVEL: ${PROXYHUB_LOG_LEVEL:-INFO}
      PROXYHUB_DATA_DIR: /app/data
      PROXYHUB_LOG_DIR: /app/logs
      PROXYHUB_BACKUP_DIR: /app/backups
      PROXYHUB_CONFIG_DIR: ${PROXYHUB_CONFIG_DIR:-/app/data/config}
      PROXYHUB_DATABASE_URL: ${PROXYHUB_DATABASE_URL:-}
      PROXYHUB_API_PREFIX: ${PROXYHUB_API_PREFIX:-/api}
      PROXYHUB_CORS_ORIGINS: ${PROXYHUB_CORS_ORIGINS:-}
      PROXYHUB_ADMIN_PASSWORD: ${PROXYHUB_ADMIN_PASSWORD:-}
      PROXYHUB_SECRET_KEY: ${PROXYHUB_SECRET_KEY:-}
      PROXYHUB_ENCRYPTION_KEY: ${PROXYHUB_ENCRYPTION_KEY:-}
      PROXYHUB_SCHEDULER_ENABLED: ${PROXYHUB_SCHEDULER_ENABLED:-true}
      PROXYHUB_DOH_ENABLED: ${PROXYHUB_DOH_ENABLED:-false}
      PROXYHUB_DOH_URL: ${PROXYHUB_DOH_URL:-https://223.5.5.5/dns-query}
      PROXYHUB_CLOUDFLARE_ZONE_NAME: ${PROXYHUB_CLOUDFLARE_ZONE_NAME:-}
      PROXYHUB_DEEPSEEK_API_KEY: ${PROXYHUB_DEEPSEEK_API_KEY:-}
      PROXYHUB_HOST: 0.0.0.0
      PROXYHUB_PORT: "8000"
      PUID: ${PUID:-1001}
      PGID: ${PGID:-1001}
    volumes:
      - "${PROXYHUB_HOST_DATA_DIR:-./data}:/app/data"
      - "${PROXYHUB_HOST_LOG_DIR:-./logs}:/app/logs"
      - "${PROXYHUB_HOST_BACKUP_DIR:-./backups}:/app/backups"
    expose:
      - "8000"
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=5)"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 30s
    dns:
      - ${PROXYHUB_DNS_PRIMARY:-223.5.5.5}
      - ${PROXYHUB_DNS_SECONDARY:-119.29.29.29}
    logging:
      driver: json-file
      options:
        max-size: ${PROXYHUB_LOG_MAX_SIZE:-10m}
        max-file: "${PROXYHUB_LOG_MAX_FILE:-3}"
    networks:
      - proxyhub

  frontend:
    image: ${PROXYHUB_FRONTEND_IMAGE:?set PROXYHUB_FRONTEND_IMAGE}
    restart: unless-stopped
    mem_limit: ${PROXYHUB_FRONTEND_MEM_LIMIT:-64m}
    depends_on:
      - backend
    ports:
      - "${PROXYHUB_FRONTEND_BIND:-127.0.0.1}:${PROXYHUB_FRONTEND_PORT:-8080}:80"
    healthcheck:
      test: ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1/ || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
    logging:
      driver: json-file
      options:
        max-size: ${PROXYHUB_LOG_MAX_SIZE:-10m}
        max-file: "${PROXYHUB_LOG_MAX_FILE:-3}"
    networks:
      - proxyhub

networks:
  proxyhub:
    driver: bridge
YAML
}

env_get() {
  local key="$1" default="${2:-}" value=""
  if [ -f "$INSTALL_DIR/.env" ]; then
    value="$(grep -E "^${key}=" "$INSTALL_DIR/.env" | head -n1 | cut -d= -f2- || true)"
  fi
  printf '%s' "${value:-$default}"
}

random_hex() { openssl rand -hex "$1"; }

fernet_key() {
  head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '\n'
}

prepare_env() {
  log "Preparing environment file"
  SECRET_KEY="$(env_get PROXYHUB_SECRET_KEY)"
  ENCRYPTION_KEY="$(env_get PROXYHUB_ENCRYPTION_KEY)"
  BOOTSTRAP_PASSWORD="$(env_get PROXYHUB_ADMIN_PASSWORD)"
  [ -n "$SECRET_KEY" ] || SECRET_KEY="$(random_hex 32)"
  [ -n "$ENCRYPTION_KEY" ] || ENCRYPTION_KEY="$(fernet_key)"
  [ -n "$BOOTSTRAP_PASSWORD" ] || BOOTSTRAP_PASSWORD="$(random_hex 16)"

  if [ -z "$ADMIN_PASSWORD" ] && [ -f "$CREDENTIALS_FILE" ]; then
    ADMIN_PASSWORD="$(grep -E '^ADMIN_PASSWORD=' "$CREDENTIALS_FILE" 2>/dev/null | head -n1 | cut -d= -f2- || true)"
  fi
  [ -n "$ADMIN_PASSWORD" ] || ADMIN_PASSWORD="$(random_hex 12)"

  local bind="127.0.0.1" env_tmp cors backend_image frontend_image
  local puid pgid dns1 dns2 log_size log_file
  puid="$(env_get PUID 1001)"
  pgid="$(env_get PGID 1001)"
  dns1="$(env_get PROXYHUB_DNS_PRIMARY 223.5.5.5)"
  dns2="$(env_get PROXYHUB_DNS_SECONDARY 119.29.29.29)"
  log_size="$(env_get PROXYHUB_LOG_MAX_SIZE 10m)"
  log_file="$(env_get PROXYHUB_LOG_MAX_FILE 3)"
  if [ "$WITH_NGINX" -eq 0 ]; then
    bind="0.0.0.0"
  fi
  cors="http://$PUBLIC_IP,http://$PUBLIC_IP:$FRONTEND_PORT,http://127.0.0.1:$FRONTEND_PORT"
  if [ -n "$WEB_DOMAIN" ]; then
    cors="https://$WEB_DOMAIN,http://$WEB_DOMAIN,$cors"
  fi
  if [ "$ARTIFACT_MODE" = "images" ]; then
    backend_image="$IMAGE_PREFIX/proxyhub-backend:$IMAGE_TAG"
    frontend_image="$IMAGE_PREFIX/proxyhub-frontend:$IMAGE_TAG"
  else
    backend_image="proxyhub-backend:$IMAGE_TAG"
    frontend_image="proxyhub-frontend:$IMAGE_TAG"
  fi

  env_tmp="$(mktemp)"
  if [ -f "$INSTALL_DIR/.env" ]; then
    grep -vE '^(PROXYHUB_ENVIRONMENT|PROXYHUB_FRONTEND_BIND|PROXYHUB_FRONTEND_PORT|PROXYHUB_SECRET_KEY|PROXYHUB_ENCRYPTION_KEY|PROXYHUB_ADMIN_PASSWORD|PROXYHUB_CORS_ORIGINS|PROXYHUB_BACKEND_IMAGE|PROXYHUB_FRONTEND_IMAGE|PROXYHUB_HOST_DATA_DIR|PROXYHUB_HOST_LOG_DIR|PROXYHUB_HOST_BACKUP_DIR|PUID|PGID|PROXYHUB_DNS_PRIMARY|PROXYHUB_DNS_SECONDARY|PROXYHUB_LOG_MAX_SIZE|PROXYHUB_LOG_MAX_FILE|PROXYHUB_WEB_DOMAIN|PROXYHUB_WEB_TLS_CERT|PROXYHUB_WEB_TLS_KEY)=' \
      "$INSTALL_DIR/.env" > "$env_tmp" || true
  fi
  cat >> "$env_tmp" <<EOF
PROXYHUB_ENVIRONMENT=production
PROXYHUB_FRONTEND_BIND=$bind
PROXYHUB_FRONTEND_PORT=$FRONTEND_PORT
PROXYHUB_SECRET_KEY=$SECRET_KEY
PROXYHUB_ENCRYPTION_KEY=$ENCRYPTION_KEY
PROXYHUB_ADMIN_PASSWORD=$BOOTSTRAP_PASSWORD
PROXYHUB_CORS_ORIGINS=$cors
PROXYHUB_BACKEND_IMAGE=$backend_image
PROXYHUB_FRONTEND_IMAGE=$frontend_image
PROXYHUB_HOST_DATA_DIR=$INSTALL_DIR/data
PROXYHUB_HOST_LOG_DIR=$INSTALL_DIR/logs
PROXYHUB_HOST_BACKUP_DIR=$INSTALL_DIR/backups
PUID=$puid
PGID=$pgid
PROXYHUB_DNS_PRIMARY=$dns1
PROXYHUB_DNS_SECONDARY=$dns2
PROXYHUB_LOG_MAX_SIZE=$log_size
PROXYHUB_LOG_MAX_FILE=$log_file
PROXYHUB_WEB_DOMAIN=$WEB_DOMAIN
PROXYHUB_WEB_TLS_CERT=$WEB_TLS_CERT
PROXYHUB_WEB_TLS_KEY=$WEB_TLS_KEY
EOF
  mv "$env_tmp" "$INSTALL_DIR/.env"
  chmod 600 "$INSTALL_DIR/.env"
  mkdir -p "$INSTALL_DIR/data" "$INSTALL_DIR/logs" "$INSTALL_DIR/backups"
  ok "Environment file ready"
}

compose() {
  ( cd "$INSTALL_DIR" && docker compose -p proxyhub -f compose.yaml "$@" )
}

deploy_app() {
  log "Starting ProxyHub"
  if [ "$ARTIFACT_MODE" = "build" ]; then
    compose up -d --build --remove-orphans
  else
    compose up -d --remove-orphans
  fi

  local code
  for _ in $(seq 1 120); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 \
      "http://127.0.0.1:$FRONTEND_PORT/api/health" 2>/dev/null || true)"
    if [ "$code" = "200" ]; then
      ok "ProxyHub is healthy on 127.0.0.1:$FRONTEND_PORT"
      if [ "$ARTIFACT_MODE" = "build" ]; then
        docker builder prune -f >/dev/null 2>&1 || true
      fi
      return 0
    fi
    sleep 2
  done
  compose logs --tail=120 backend || true
  die "ProxyHub did not become healthy within 4 minutes"
}

install_nginx() {
  if [ "$WITH_NGINX" -eq 0 ]; then
    warn "Host Nginx disabled; access ProxyHub on port $FRONTEND_PORT"
    return 0
  fi
  if [ -n "$WEB_DOMAIN" ]; then
    log "Configuring host Nginx for https://$WEB_DOMAIN"
    cat > /etc/nginx/sites-available/proxyhub.conf <<EOF
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    return 301 https://$WEB_DOMAIN\$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $WEB_DOMAIN;

    client_max_body_size 0;

    ssl_certificate $WEB_TLS_CERT;
    ssl_certificate_key $WEB_TLS_KEY;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:ProxyHubTLS:10m;
    ssl_session_timeout 1d;

    # 交互式 SSH 终端：WebSocket 长连接，空闲超时放宽到 24 小时。
    location ~ ^/api/vps/servers/[0-9]+/terminal\$ {
        proxy_pass http://127.0.0.1:$FRONTEND_PORT;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }

    location / {
        proxy_pass http://127.0.0.1:$FRONTEND_PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
EOF
  else
    log "Configuring host Nginx on port 80"
    cat > /etc/nginx/sites-available/proxyhub.conf <<EOF
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    client_max_body_size 0;

    # 交互式 SSH 终端：WebSocket 长连接，空闲超时放宽到 24 小时。
    location ~ ^/api/vps/servers/[0-9]+/terminal\$ {
        proxy_pass http://127.0.0.1:$FRONTEND_PORT;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_buffering off;
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }

    location / {
        proxy_pass http://127.0.0.1:$FRONTEND_PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
EOF
  fi
  ln -sfn /etc/nginx/sites-available/proxyhub.conf /etc/nginx/sites-enabled/proxyhub.conf
  rm -f /etc/nginx/sites-enabled/default
  nginx -t
  systemctl enable --now nginx
  systemctl reload nginx

  local code health_url curl_args=()
  if [ -n "$WEB_DOMAIN" ]; then
    health_url="https://$WEB_DOMAIN/api/health"
    curl_args=(-k --resolve "$WEB_DOMAIN:443:127.0.0.1")
  else
    health_url="http://127.0.0.1/api/health"
  fi
  for _ in $(seq 1 15); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 \
      "${curl_args[@]}" "$health_url" 2>/dev/null || true)"
    [ "$code" = "200" ] && { ok "Nginx reverse proxy is healthy"; return 0; }
    sleep 1
  done
  die "Nginx is running but $health_url is not reachable"
}

public_call() {
  local method="$1" path="$2" data="${3-}"
  local base="http://127.0.0.1:$FRONTEND_PORT"
  local args=(-sS --max-time 120 -X "$method" -H 'Accept: application/json')
  if [ -n "$data" ]; then
    args+=(-H 'Content-Type: application/json' --data-binary "$data")
  fi
  local raw
  raw="$(curl "${args[@]}" -w $'\n%{http_code}' "$base$path" || true)"
  HTTP_CODE="${raw##*$'\n'}"
  HTTP_BODY="${raw%$'\n'*}"
}

api_call() {
  local method="$1" path="$2" data="${3-}"
  local base="http://127.0.0.1:$FRONTEND_PORT"
  local args=(-sS --max-time 300 -X "$method" -H 'Accept: application/json' \
    -H "Authorization: Bearer $TOKEN")
  if [ -n "$data" ]; then
    args+=(-H 'Content-Type: application/json' --data-binary "$data")
  fi
  local raw
  raw="$(curl "${args[@]}" -w $'\n%{http_code}' "$base$path" || true)"
  HTTP_CODE="${raw##*$'\n'}"
  HTTP_BODY="${raw%$'\n'*}"
}

show_api_error() {
  local context="$1"
  warn "$context (HTTP $HTTP_CODE)"
  printf '%s\n' "${HTTP_BODY:0:2000}" >&2
}

ensure_admin() {
  log "Creating or logging in the ProxyHub administrator"
  public_call GET /api/auth/bootstrap
  [ "$HTTP_CODE" = "200" ] || { show_api_error "Bootstrap status failed"; die "Cannot read bootstrap status"; }
  local required
  required="$(printf '%s' "$HTTP_BODY" | jq -r '.registration_required')"

  local body
  if [ "$required" = "true" ]; then
    body="$(jq -n --arg u "$ADMIN_USER" --arg p "$ADMIN_PASSWORD" --arg b "$BOOTSTRAP_PASSWORD" \
      '{username:$u, password:$p, bootstrap_password:$b}')"
    public_call POST /api/auth/register "$body"
    if [ "$HTTP_CODE" != "200" ]; then
      show_api_error "Admin registration failed"
      die "Admin registration failed"
    fi
    TOKEN="$(printf '%s' "$HTTP_BODY" | jq -r '.token // empty')"
    [ -n "$TOKEN" ] || die "Registration response did not contain a token"
    ADMIN_VERIFIED=1
    ok "Administrator created: $ADMIN_USER"
    return 0
  fi

  body="$(jq -n --arg u "$ADMIN_USER" --arg p "$ADMIN_PASSWORD" '{username:$u, password:$p}')"
  public_call POST /api/auth/login "$body"
  if [ "$HTTP_CODE" != "200" ]; then
    warn "An administrator already exists and the supplied password was not accepted."
    warn "The web UI is still deployed. Log in with the existing account; skipping API setup."
    TOKEN=""
    return 0
  fi
  TOKEN="$(printf '%s' "$HTTP_BODY" | jq -r '.token // empty')"
  [ -n "$TOKEN" ] || die "Login response did not contain a token"
  ADMIN_VERIFIED=1
  ok "Administrator login succeeded: $ADMIN_USER"
}

setup_ssh_key() {
  log "Preparing the SSH key used by ProxyHub to manage this host"
  local ssh_dir="$INSTALL_DIR/.ssh"
  mkdir -p "$ssh_dir"
  chmod 700 "$ssh_dir"
  SSH_KEY="$ssh_dir/proxyhub_ed25519"
  [ -f "$SSH_KEY" ] || ssh-keygen -t ed25519 -N '' -C 'proxyhub-installer' -f "$SSH_KEY" >/dev/null
  chmod 600 "$SSH_KEY"
  local pub
  pub="$(cat "$SSH_KEY.pub")"
  mkdir -p /root/.ssh
  chmod 700 /root/.ssh
  touch /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
  if ! grep -qxF "$pub" /root/.ssh/authorized_keys; then
    printf '%s\n' "$pub" >> /root/.ssh/authorized_keys
  fi
  ok "SSH public key installed for root"
}

find_server() {
  api_call GET '/api/vps/servers?page=1&page_size=100'
  [ "$HTTP_CODE" = "200" ] || return 1
  SERVER_ID="$(printf '%s' "$HTTP_BODY" | jq -r --arg h "$SSH_HOST" --argjson sp "$SSH_PORT" \
    '.items[] | select(.host == $h and .ssh_port == $sp) | .id' | head -n1)"
  [ -n "$SERVER_ID" ]
}

create_server() {
  local name="$1" body
  body="$(jq -n --arg n "$name" --arg h "$SSH_HOST" --arg nh "$NODE_HOST" \
    --arg k "$(cat "$SSH_KEY")" --argjson sp "$SSH_PORT" \
    '{name:$n, host:$h, node_host:$nh, ssh_port:$sp, ssh_user:"root", auth_method:"key", private_key:$k}')"
  api_call POST /api/vps/servers "$body"
  [ "$HTTP_CODE" = "201" ] || return 1
  SERVER_ID="$(printf '%s' "$HTTP_BODY" | jq -r '.id // empty')"
  [ -n "$SERVER_ID" ]
}

register_self() {
  [ "$REGISTER_SELF" -eq 1 ] || { warn "Self-management registration disabled"; return 0; }
  if [ -z "$TOKEN" ]; then
    warn "Skipping local VPS registration because no admin token is available."
    return 0
  fi

  log "Registering this VPS in ProxyHub"
  setup_ssh_key
  if ssh -i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
      -o ConnectTimeout=10 -p "$SSH_PORT" root@127.0.0.1 true >/dev/null 2>&1; then
    ok "Local SSH key test passed"
  else
    warn "Local SSH key test failed; check PermitRootLogin and the SSH port."
  fi

  if find_server; then
    ok "VPS already registered (id=$SERVER_ID)"
  else
    local name="local-vps"
    if ! create_server "$name"; then
      name="local-vps-$SSH_PORT"
      create_server "$name" || { warn "Could not register this VPS; add it manually in VPS Management."; return 0; }
    fi
    ok "VPS registered (id=$SERVER_ID, ssh=$SSH_HOST:$SSH_PORT)"
  fi

  api_call POST "/api/vps/servers/$SERVER_ID/check"
  if [ "$HTTP_CODE" = "200" ] && [ "$(printf '%s' "$HTTP_BODY" | jq -r '.status // empty')" = "online" ]; then
    ok "SSH probe from the backend container succeeded"
  else
    warn "The backend container could not SSH to $SSH_HOST:$SSH_PORT."
    warn "If this VPS is behind NAT, register it manually with a reachable SSH address."
  fi
}

open_firewall() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    ufw allow 22/tcp >/dev/null 2>&1 || true
    ufw allow 80/tcp >/dev/null 2>&1 || true
    ufw allow 443/tcp >/dev/null 2>&1 || true
    ok "ufw: allowed 22/80/443"
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-service=ssh >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-service=http >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-service=https >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    ok "firewalld: allowed ssh/http/https"
  fi
}

write_credentials() {
  mkdir -p "$(dirname "$CREDENTIALS_FILE")"
  local admin_pass="$ADMIN_PASSWORD" admin_note=""
  if [ "$ADMIN_VERIFIED" -ne 1 ]; then
    admin_pass=""
    admin_note="existing administrator; password was not verified"
  fi
  cat > "$CREDENTIALS_FILE" <<EOF
# ProxyHub one-time credentials - keep this file private
WEB_URL=$WEB_URL
ADMIN_USER=$ADMIN_USER
ADMIN_PASSWORD=$admin_pass
ADMIN_PASSWORD_NOTE=$admin_note
BOOTSTRAP_PASSWORD=$BOOTSTRAP_PASSWORD
INSTALL_DIR=$INSTALL_DIR
COMPOSE_FILE=$INSTALL_DIR/compose.yaml
ARTIFACT_MODE=$ARTIFACT_MODE
IMAGE_TAG=$IMAGE_TAG
PUBLIC_IP=$PUBLIC_IP
SSH_HOST=$SSH_HOST
SSH_PORT=$SSH_PORT
NEXT_STEPS=Login -> DDNS/Cloudflare -> VPS Management -> 3x-ui -> generate node -> Config Generation -> Clash Verge
EOF
  chmod 600 "$CREDENTIALS_FILE"
  ok "Credentials written to $CREDENTIALS_FILE"
}

print_summary() {
  local admin_pass_display="$ADMIN_PASSWORD"
  if [ "$ADMIN_VERIFIED" -ne 1 ]; then
    admin_pass_display="(existing administrator; password not verified)"
  fi
  cat <<EOF

================ ProxyHub deployment complete ================
Web UI      : $WEB_URL
Admin user  : $ADMIN_USER
Admin pass  : $admin_pass_display
Install dir : $INSTALL_DIR
Artifact    : $ARTIFACT_MODE (tag $IMAGE_TAG)
SSH target  : $SSH_HOST:$SSH_PORT
Credentials : $CREDENTIALS_FILE

Next steps (all inside the web UI):
  1. Log in with the credentials above.
  2. Optional: use DDNS / Cloudflare DNS to point a domain at $PUBLIC_IP.
  3. Open VPS Management -> local-vps -> install 3x-ui (tunnel mode).
  4. Generate a node (VLESS Reality recommended), then import it into Nodes.
  5. Open Config Generation, create the Mihomo subscription, and import it
     into Clash Verge.

Notes:
  * This installer does not issue a TLS certificate. Pass --web-domain after
    ProxyHub has issued a certificate to serve the web UI over HTTPS.
  * Open TCP 80 in the VPS cloud security group. Open node ports only after
    the node is generated; the panel port stays tunnel-only.
  * With --web-domain, TCP 443 is also required and HTTP redirects to HTTPS.
===============================================================
EOF
}

dry_run() {
  local mem_mb free_mb artifact
  mem_mb="$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo unknown)"
  free_mb="$(df -Pm / 2>/dev/null | awk 'NR==2 {print $4}' || echo unknown)"
  case "$ARTIFACT_MODE" in
    bundle) artifact="bundle: $BUNDLE" ;;
    images) artifact="registry: $IMAGE_PREFIX (tag $IMAGE_TAG)" ;;
    build) artifact="source build: ${SOURCE_DIR:-${ARCHIVE:-$REPO_URL}}" ;;
    *) artifact="MISSING (pass --bundle or --image-prefix)" ;;
  esac
  cat <<EOF
Dry run only - no changes will be made
  OS              : $OS_PRETTY ($ARCH_RAW/$ARCH)
  Public IPv4     : $PUBLIC_IP
  Node host       : $NODE_HOST
  SSH target      : $SSH_HOST:$SSH_PORT
  Resources       : ${mem_mb}MB RAM, ${free_mb}MB free on /
  Install dir     : $INSTALL_DIR
  Artifact        : $artifact
  ProxyHub URL    : $WEB_URL
  Host Nginx      : $([ "$WITH_NGINX" -eq 1 ] && echo yes || echo no)
  Web domain      : ${WEB_DOMAIN:-disabled}
  TLS certificate : ${WEB_TLS_CERT:-none}
  TLS private key : ${WEB_TLS_KEY:-none}
  Register VPS    : $([ "$REGISTER_SELF" -eq 1 ] && echo yes || echo no)
  Admin user      : $ADMIN_USER
  Admin password  : $([ -n "$ADMIN_PASSWORD" ] && echo provided || echo random)
  Docker install  : $([ "$SKIP_DOCKER_INSTALL" -eq 1 ] && echo skipped || echo yes)
  Reboot required : no
EOF
  ok "Dry run complete"
}

main() {
  parse_args "$@"
  load_saved_web_tls
  validate_web_tls
  select_artifact_mode
  [ "$DRY_RUN" -eq 1 ] || require_root
  detect_os
  if [ "$DRY_RUN" -ne 1 ] && [ -z "$ARTIFACT_MODE" ]; then
    die "No installation artifact. Pass --bundle, --image-prefix, --archive or --repo. See --help for the bare-VPS chain."
  fi
  resolve_public_ip

  if [ "$DRY_RUN" -eq 1 ]; then
    dry_run
    return 0
  fi

  check_resources
  install_base_packages
  install_docker
  ensure_swap
  prepare_artifact
  prepare_env
  deploy_app
  install_nginx
  open_firewall
  ensure_admin
  register_self
  write_credentials
  print_summary
}

main "$@"
