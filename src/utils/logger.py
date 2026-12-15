"""Rotating file logger and thread-safe GUI status queue handler."""

from __future__ import annotations

import logging
import queue
from logging.handlers import RotatingFileHandler
from pathlib import Path

from src.utils.config import get_log_file_path

LOGGER_NAME = "local_dns_sinkhole"


class QueueLogHandler(logging.Handler):
    """Non-blocking logging handler pushing formatted status messages to a Queue."""

    def __init__(self, target_queue: queue.Queue[str], max_queue_size: int = 256) -> None:
        super().__init__()
        self._queue = target_queue
        self._max_queue_size = max_queue_size

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            while self._queue.qsize() >= self._max_queue_size:
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    break
            self._queue.put_nowait(msg)
        except Exception:
            self.handleError(record)


def setup_logger(
    level: str = "INFO",
    log_path: Path | None = None,
    status_queue: queue.Queue[str] | None = None,
) -> logging.Logger:
    """Configure and return the application rotating file logger."""
    logger = logging.getLogger(LOGGER_NAME)
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)
    logger.propagate = False

    # Avoid duplicating handlers if called repeatedly
    if logger.handlers:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            try:
                handler.close()
            except Exception:
                pass

    target_log = log_path if log_path is not None else get_log_file_path()
    target_log.parent.mkdir(parents=True, exist_ok=True)

    file_handler = RotatingFileHandler(
        filename=str(target_log),
        maxBytes=2 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setLevel(numeric_level)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)-7s | %(name)s | %(message)s")
    )
    logger.addHandler(file_handler)

    if status_queue is not None:
        q_handler = QueueLogHandler(status_queue)
        q_handler.setLevel(numeric_level)
        q_handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        logger.addHandler(q_handler)

    return logger


def get_logger() -> logging.Logger:
    """Return the configured application logger (initializing lazily if needed)."""
    logger = logging.getLogger(LOGGER_NAME)
    if not logger.handlers:
        return setup_logger()
    return logger
