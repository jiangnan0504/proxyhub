# ProxyHub 后端镜像：FastAPI + SQLite（Alembic 迁移在容器启动时执行）
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

LABEL org.opencontainers.image.title="ProxyHub backend" \
      org.opencontainers.image.version="0.2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PROXYHUB_ENVIRONMENT=production \
    PROXYHUB_DATA_DIR=/app/data \
    PROXYHUB_LOG_DIR=/app/logs \
    PROXYHUB_BACKUP_DIR=/app/backups \
    PROXYHUB_HOST=0.0.0.0 \
    PROXYHUB_PORT=8000 \
    PUID=1001 \
    PGID=1001

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY run_as.py /usr/local/bin/run_as.py

RUN chmod 755 /usr/local/bin/docker-entrypoint.sh \
    /usr/local/bin/run_as.py \
 && mkdir -p /app/data /app/logs /app/backups

# 注意：这里只声明容器内端口，是否对外发布由 compose.yaml 决定
EXPOSE 8000

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
