import cirt_monitor

SAMPLE = """
<div class="list">
  <div class="card">
    <a href="/advisories/sidewinder-apt-campaign">SideWinder APT: Spear-Phishing Campaign</a>
    <p>Targeted phishing using lookalike domains.</p>
    <span>23-Nov-2026 14:30:00</span>
    <a href="/advisories/sidewinder-apt-campaign">Read Details</a>
  </div>
  <div class="card">
    <a href="/advisories/oracle-java-vulns">Critical Vulnerabilities in Oracle Java SE</a>
    <p>Potential remote code execution.</p>
    <span>18-Nov-2026 14:00:00</span>
    <a href="/advisories/oracle-java-vulns">Read Details</a>
  </div>
  <a href="/advisories?page=1">Next page</a>
</div>
"""


class FakeResponse:
    text = SAMPLE

    def raise_for_status(self):
        pass


def test_to_iso_valid_and_invalid():
    assert cirt_monitor.to_iso("23-Nov-2026 14:30:00") == "2026-11-23 14:30:00"
    assert cirt_monitor.to_iso("not a date") == ""


def test_scrape_extracts_each_advisory_once(monkeypatch):
    monkeypatch.setattr(cirt_monitor.requests, "get", lambda *a, **k: FakeResponse())
    items = cirt_monitor.scrape_section("Advisory", "/advisories")
    assert len(items) == 2
    url, kind, title, published, summary = items[0]
    assert url == "https://cirt.gov.bd/advisories/sidewinder-apt-campaign"
    assert kind == "Advisory"
    assert title.startswith("SideWinder APT")
    assert published == "2026-11-23 14:30:00"
    assert "lookalike domains" in summary
    assert "Read Details" not in summary


def test_pagination_and_read_details_links_are_ignored(monkeypatch):
    monkeypatch.setattr(cirt_monitor.requests, "get", lambda *a, **k: FakeResponse())
    urls = [i[0] for i in cirt_monitor.scrape_section("Advisory", "/advisories")]
    assert all("page=" not in u for u in urls)
    assert len(urls) == len(set(urls))
