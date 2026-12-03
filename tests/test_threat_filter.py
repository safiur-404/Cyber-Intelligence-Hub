import pytest

from threat_filter import classify


@pytest.mark.parametrize("title, expected", [
    ("Zero-day exploited in Chrome", ("CRITICAL", "Zero-Day")),
    ("New 0-day found in router firmware", ("CRITICAL", "Zero-Day")),
    ("Citrix flaw actively exploited by attackers", ("CRITICAL", "Actively Exploited")),
    ("Hospital hit by ransomware attack", ("HIGH", "Ransomware")),
    ("Critical remote code execution bug patched", ("HIGH", "Remote Code Execution")),
    ("Major data breach exposes customer records", ("HIGH", "Data Breach")),
    ("npm supply-chain attack hits developers", ("HIGH", "Supply Chain Attack")),
])
def test_title_keywords(title, expected):
    assert classify(title) == expected


def test_case_insensitive():
    assert classify("ZERO-DAY IN WINDOWS") == ("CRITICAL", "Zero-Day")


def test_ordinary_news_is_ignored():
    assert classify("Company announces new security product") is None


def test_word_boundary_avoids_false_match():
    # "rce" must not match inside "source" or "resource"
    assert classify("Open source resource guide released") is None


def test_critical_keyword_only_in_summary_is_downgraded_to_high():
    assert classify("Quarterly threat report", "bugs exploited in the wild") == \
        ("HIGH", "Actively Exploited")


def test_high_keyword_only_in_summary_is_ignored():
    assert classify("Weekly roundup", "mentions ransomware briefly") is None


def test_title_match_wins_over_summary():
    assert classify("Zero-day in VPN", "ransomware") == ("CRITICAL", "Zero-Day")
