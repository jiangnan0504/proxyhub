#!/bin/sh
# 容器入口：修正 bind mount 属主、降权，然后执行迁移并启动单进程 API。
set -eu

exec python /usr/local/bin/run_as.py -- /bin/sh -c '
  echo "[entrypoint] 执行数据库迁移: alembic upgrade head"
  alembic upgrade head
  echo "[entrypoint] 启动 API: ${PROXYHUB_HOST:-0.0.0.0}:${PROXYHUB_PORT:-8000}"
  exec uvicorn app.main:app \
    --host "${PROXYHUB_HOST:-0.0.0.0}" \
    --port "${PROXYHUB_PORT:-8000}" \
    --no-access-log
'
