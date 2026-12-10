#!/usr/bin/env bash
# Build an offline source archive for deploy/install-debian13.sh.
# The archive contains the current working tree, including uncommitted fixes.
set -Eeuo pipefail
umask 022

OUT="${1:-proxyhub-src.tar.gz}"
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
case "$OUT" in
  /*) ;;
  *) OUT="$PWD/$OUT" ;;
esac

tar -C "$ROOT" -czf "$OUT" \
  --exclude='./.git' --exclude='./.github' --exclude='./data' \
  --exclude='./logs' --exclude='./backups' --exclude='./.env' \
  --exclude='./.ssh' --exclude='./.tmp' \
  --exclude='./frontend/node_modules' --exclude='./frontend/dist' \
  --exclude='./deploy-staging-*' --exclude='./deploy-files.txt' \
  --exclude='./proxyhub-update-*.tar.gz' --exclude='./*.tar.gz' \
  --exclude='./*.tgz' --exclude='./__pycache__' .

printf 'Created: %s\n' "$OUT"
sha256sum "$OUT"
