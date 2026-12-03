"""Everything printed via `print()` is captured both in the terminal and in the `logs/hub.log` file.
When a file reaches 1 MB, a new file is created; up to 5 older files are kept (totaling approximately 6 MB)."""
import os
import sys
import logging
from logging.handlers import RotatingFileHandler

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOG_DIR = os.path.join(ROOT, "logs")


class Tee:
    def __init__(self, stream, logger, level):
        self.stream, self.logger, self.level = stream, logger, level
        self.buf = ""

    def write(self, text):
        try:
            self.stream.write(text)
        except Exception:
            pass  # Ensure that logs do not stop due to terminal encoding issues.
        self.buf += text
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            if line.strip():
                self.logger.log(self.level, line)

    def flush(self):
        try:
            self.stream.flush()
        except Exception:
            pass

    def __getattr__(self, name):
        return getattr(self.stream, name)


def setup():
    os.makedirs(LOG_DIR, exist_ok=True)
    handler = RotatingFileHandler(os.path.join(LOG_DIR, "hub.log"),
                                  maxBytes=1_000_000, backupCount=5,
                                  encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger = logging.getLogger("hub")
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    logger.propagate = False
    sys.stdout = Tee(sys.stdout, logger, logging.INFO)
    sys.stderr = Tee(sys.stderr, logger, logging.ERROR)
    print("Logging enabled: logs/hub.log")