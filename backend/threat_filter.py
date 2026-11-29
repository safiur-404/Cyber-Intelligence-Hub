import re

RULES = [
    ("CRITICAL", "Zero-Day", ["zero-day", "zero day", "0-day"]),
    ("CRITICAL", "Actively Exploited",
     ["actively exploited", "active exploitation", "exploited in the wild",
      "under attack", "in-the-wild"]),
    ("HIGH", "Ransomware", ["ransomware"]),
    ("HIGH", "Remote Code Execution", ["remote code execution", "rce"]),
    ("HIGH", "Supply Chain Attack", ["supply chain attack", "supply-chain attack"]),
    ("HIGH", "Data Breach", ["data breach"]),
]


def _match(text):
    text = text.lower()
    for level, category, words in RULES:
        for w in words:
            if re.search(r"\b" + re.escape(w) + r"\b", text):
                return level, category
    return None


def classify(title, summary=""):
    """শিরোনামে মিললে পুরো গুরুত্ব। শুধু summary-তে মিললে CRITICAL কমে HIGH হয়,
    আর HIGH-এর শব্দ summary-তে মিললে ধরা হয় না।"""
    hit = _match(title)
    if hit:
        return hit
    hit = _match(summary)
    if hit and hit[0] == "CRITICAL":
        return "HIGH", hit[1]
    return None