# SqliFrog v1.3 — central logging (levels instead of ad-hoc debug prints).
import logging
import sys

_configured = False


def get_logger(name: str = "sqlifrog", debug: bool = False) -> logging.Logger:
    global _configured
    if not _configured:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
        root = logging.getLogger("sqlifrog")
        root.addHandler(handler)
        root.propagate = False
        _configured = True
    logger = logging.getLogger(name)
    logging.getLogger("sqlifrog").setLevel(logging.DEBUG if debug else logging.INFO)
    return logger
