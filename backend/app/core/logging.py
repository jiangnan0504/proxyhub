"""日志配置：输出到控制台，同时写入日志目录下的滚动文件。"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler

from app.core.config import Settings

LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def configure_logging(settings: Settings) -> None:
    """配置根日志器，重复调用不会产生重复的 handler。"""
    settings.ensure_directories()

    level = logging.getLevelNamesMapping().get(settings.log_level.strip().upper(), logging.INFO)
    formatter = logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT)

    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        handler.close()

    console_handler = logging.StreamHandler(stream=sys.stdout)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)

    try:
        file_handler = RotatingFileHandler(
            settings.log_dir / settings.log_file_name,
            maxBytes=settings.log_max_bytes,
            backupCount=settings.log_backup_count,
            encoding="utf-8",
        )
    except OSError as exc:  # 日志目录不可写时不能影响应用启动
        root_logger.warning("无法写入日志文件，仅输出到控制台: %s", exc)
    else:
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)

    logging.getLogger("alembic").setLevel(logging.INFO)
    for noisy_logger in ("uvicorn.access",):
        logging.getLogger(noisy_logger).setLevel(max(level, logging.INFO))