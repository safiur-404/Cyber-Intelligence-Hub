"""print() এর সব লেখা terminal-এর পাশাপাশি logs/hub.log file-এও জমায়।
file ১ MB হলে নতুন file শুরু হয়, সর্বোচ্চ ৫টা পুরনো file থাকে (প্রায় ৬ MB)।"""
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
            pass  # terminal-এর encoding সমস্যায় log যেন বন্ধ না হয়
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
    print("Logging চালু: logs/hub.log")