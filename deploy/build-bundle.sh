#!/usr/bin/env bash
# Build a self-contained ProxyHub offline bundle on Linux/macOS/CI.
#
# Usage:
#   bash deploy/build-bundle.sh [TAG] [PLATFORM]
#   NO_BUILD=1 bash deploy/build-bundle.sh 0.2.0 linux/amd64
#
# Output:
#   dist/proxyhub-bundle-<arch>-<tag>.tar.gz
#
# The bundle contains prebuilt images, compose.yaml and install-debian13.sh.
# It is the recommended artifact for a fresh Debian VPS with a private repo.

set -Eeuo pipefail
umask 022

TAG="${1:-0.2.0}"
PLATFORM="${2:-linux/amd64}"
case "$PLATFORM" in
  linux/amd64) ARCH=amd64 ;;
  linux/arm64) ARCH=arm64 ;;
  *) printf 'Unsupported platform: %s\n' "$PLATFORM" >&2; exit 1 ;;
esac

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$ROOT/dist/proxyhub-bundle-$ARCH"
BUNDLE="$ROOT/dist/proxyhub-bundle-$ARCH-$TAG.tar.gz"
IMAGES_TAR="$STAGE/images.tar"

command -v docker >/dev/null 2>&1 || { echo "docker is required" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "docker compose plugin is required" >&2; exit 1; }

mkdir -p "$STAGE" "$ROOT/dist"

if [ "${NO_BUILD:-0}" != "1" ]; then
  echo "[1/5] Building backend image ($PLATFORM)"
  docker build --platform "$PLATFORM" -t "proxyhub-backend:$TAG" "$ROOT/backend"
  echo "[2/5] Building frontend image ($PLATFORM)"
  docker build --platform "$PLATFORM" -t "proxyhub-frontend:$TAG" "$ROOT/frontend"
else
  echo "[1/5] Skipping image build (NO_BUILD=1)"
fi

echo "[3/5] Saving images"
docker save -o "$IMAGES_TAR" "proxyhub-backend:$TAG" "proxyhub-frontend:$TAG"

echo "[4/5] Staging bundle"
cp "$ROOT/compose.prebuilt.yaml" "$STAGE/compose.yaml"
cp "$ROOT/deploy/install-debian13.sh" "$STAGE/install-debian13.sh"
printf '%s\n' "$TAG" > "$STAGE/image-tag"
printf 'tag=%s\nplatform=%s\nbuilt=%s\n' "$TAG" "$PLATFORM" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$STAGE/VERSION"
cat > "$STAGE/README.txt" <<'EOF'
ProxyHub offline bundle

1. Upload this directory (or the .tar.gz) to the VPS.
2. Run:
   bash install-debian13.sh --ip <public-ip> --bundle <bundle.tar.gz>
3. Open http://<public-ip>/ and log in with the printed credentials.

The bundle contains prebuilt Docker images. No Node/Python build is needed.
EOF

echo "[5/5] Creating $BUNDLE"
tar -czf "$BUNDLE" -C "$STAGE" .
sha256sum "$BUNDLE" | tee "$BUNDLE.sha256"

SIZE_MB="$(du -m "$BUNDLE" | awk '{print $1}')"
printf '\nBundle : %s\nSize   : %s MB\n' "$BUNDLE" "$SIZE_MB"
printf '\nUpload:\n  scp %s %s.sha256 root@VPS:/root/\n' "$BUNDLE" "$BUNDLE"
printf '  ssh root@VPS "bash /root/install-debian13.sh --ip <public-ip> --bundle /root/%s"\n' "$(basename "$BUNDLE")"
