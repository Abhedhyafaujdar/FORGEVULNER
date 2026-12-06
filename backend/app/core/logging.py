import logging
from pathlib import Path


def configure_logging(
    log_level: str = "INFO",
    audit_log_path: Path | None = None,
) -> logging.Logger:
    """Configure root application logging and dedicated security audit logger."""
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )

    audit_logger = logging.getLogger("forgevulner.audit")
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = False

    if audit_log_path is not None:
        audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        resolved_target = str(audit_log_path.resolve())
        existing_files = {
            getattr(handler, "baseFilename", None) for handler in audit_logger.handlers
        }
        if resolved_target not in existing_files:
            file_handler = logging.FileHandler(resolved_target, encoding="utf-8")
            file_handler.setFormatter(
                logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
            )
            audit_logger.addHandler(file_handler)

    return audit_logger
