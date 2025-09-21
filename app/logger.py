from loguru import logger
from pathlib import Path
from .config import Settings

def init_logging(settings: Settings):
    log_dir = Path(settings.app.logs_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    logger.remove()
    # Console
    logger.add(lambda msg: print(msg, end=''), level="INFO")
    # File
    if settings.audit.enabled:
        logger.add(
            log_dir / "app.log",
            rotation="10 MB",
            retention=settings.audit.retention,
            level="INFO",
            encoding="utf-8"
        )
        logger.add(
            Path(settings.audit.file),
            rotation="10 MB",
            retention=settings.audit.retention,
            level="INFO",
            encoding="utf-8"
        )
    return logger

def audit(event: str, **kwargs):
    # structured audit line
    from datetime import datetime
    payload = {**kwargs}
    line = f"AUDIT | ts={datetime.utcnow().isoformat()} | event={event} | data={payload}"
    logger.info(line)
