import re

# (level, category, keywords)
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

def classify(title, summary=""):
    """গুরুত্বপূর্ণ হলে (level, category) ফেরত দেয়, নাহলে None।"""
    text = f"{title} {summary}".lower()
    for level, category, words in RULES:
        for w in words:
            if re.search(r"\b" + re.escape(w) + r"\b", text):
                return level, category
    return None