# util/logger.py
import logging
import logging.handlers
import os
import sys
import re
from pathlib import Path

# ---------------------------------------------------------------------- #
#  Configuración                                                          #
# ---------------------------------------------------------------------- #
LOG_DIR = Path("./logs")
LOG_DIR.mkdir(exist_ok=True)

LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Nivel por defecto del ARCHIVO (siempre DEBUG para poder depurar)
# Nivel por defecto de la CONSOLA (configurable con LOG_LEVEL, default DEBUG)
CONSOLE_LEVEL = os.getenv("LOG_LEVEL", "DEBUG").upper()
FILE_LEVEL = "DEBUG"

# ---------------------------------------------------------------------- #
#  Sanitización de datos sensibles                                        #
# ---------------------------------------------------------------------- #
SENSITIVE_PATTERNS = [
    (r'token[=:]\s*([a-zA-Z0-9_\-]+)', r'token=***'),
    (r'Bearer\s+([a-zA-Z0-9_\-\.]+)', r'Bearer ***'),
    (r'password[=:]\s*([^&\s]+)', r'password=***'),
    (r'secret[=:]\s*([a-zA-Z0-9_\-]+)', r'secret=***'),
    (r'hash[=:]\s*([a-f0-9]+)', r'hash=***'),
    (r'X-API-Key:\s*([a-zA-Z0-9_\-]+)', r'X-API-Key: ***'),
]


class SensitiveDataFilter(logging.Filter):
    """Reemplaza información sensible en los mensajes de log."""

    def filter(self, record):
        if hasattr(record, "msg") and isinstance(record.msg, str):
            for pattern, replacement in SENSITIVE_PATTERNS:
                record.msg = re.sub(pattern, replacement, record.msg,
                                    flags=re.IGNORECASE)
        return True


# ---------------------------------------------------------------------- #
#  Configuración global                                                   #
# ---------------------------------------------------------------------- #
def setup_logging(force: bool = False):
    """
    Configura el logging de toda la aplicación.

    - root logger SIEMPRE en DEBUG (para que todo llegue a los handlers).
    - Consola: controlada por LOG_LEVEL (default DEBUG).
    - Archivos: SIEMPRE a DEBUG (app.log, debug.log) y ERROR (error.log).
    """
    root_logger = logging.getLogger()

    if root_logger.handlers and not force:
        # Ya configurado. Asegurarse igualmente de que el nivel sea DEBUG.
        root_logger.setLevel(logging.DEBUG)
        return root_logger

    # Si force=True, limpiar handlers previos
    if force:
        for h in list(root_logger.handlers):
            root_logger.removeHandler(h)

    # 🔑 CLAVE: root en DEBUG. Los handlers filtran por su propio nivel.
    root_logger.setLevel(logging.DEBUG)

    sensitive_filter = SensitiveDataFilter()
    formatter = logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT)

    # -------- Consola --------
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(getattr(logging, CONSOLE_LEVEL, logging.DEBUG))
    console_handler.addFilter(sensitive_filter)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)

    # -------- app.log (rotativo, DEBUG) --------
    app_handler = logging.handlers.RotatingFileHandler(
        LOG_DIR / "app.log",
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    app_handler.setLevel(getattr(logging, FILE_LEVEL, logging.DEBUG))
    app_handler.addFilter(sensitive_filter)
    app_handler.setFormatter(formatter)
    root_logger.addHandler(app_handler)

    # -------- debug.log (rotativo, DEBUG) --------
    debug_handler = logging.handlers.RotatingFileHandler(
        LOG_DIR / "debug.log",
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    debug_handler.setLevel(logging.DEBUG)
    debug_handler.addFilter(sensitive_filter)
    debug_handler.setFormatter(formatter)
    root_logger.addHandler(debug_handler)

    # -------- error.log (rotativo, ERROR) --------
    error_handler = logging.handlers.RotatingFileHandler(
        LOG_DIR / "error.log",
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    error_handler.setLevel(logging.ERROR)
    error_handler.addFilter(sensitive_filter)
    error_handler.setFormatter(formatter)
    root_logger.addHandler(error_handler)

    root_logger.info(
        f"📝 Logging configurado | consola={CONSOLE_LEVEL} archivos=DEBUG | dir={LOG_DIR.resolve()}"
    )
    return root_logger


def get_logger(name: str) -> logging.Logger:
    """Obtiene un logger configurado con el nombre dado."""
    setup_logging()
    return logging.getLogger(name)