import time
import requests
from datetime import datetime, timedelta

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_RATE_DELAY = 6  # NVD allows ~5 req/30s without an API key


def fetch_cves(keyword: str, days_back: int = 30, limit: int = 100) -> list[dict]:
    end = datetime.utcnow()
    start = end - timedelta(days=days_back)
    params = {
        "keywordSearch": keyword,
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": min(limit, 2000),
    }
    time.sleep(_RATE_DELAY)
    resp = requests.get(NVD_BASE, params=params, timeout=30)
    resp.raise_for_status()
    return resp.json().get("vulnerabilities", [])


def parse_cve(vuln: dict) -> dict:
    cve = vuln.get("cve", {})

    descriptions = cve.get("descriptions", [])
    desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "")

    metrics = cve.get("metrics", {})
    cvss_score, severity = None, "NONE"
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            data = entries[0].get("cvssData", {})
            cvss_score = data.get("baseScore")
            severity = (data.get("baseSeverity") or entries[0].get("baseSeverity", "NONE")).upper()
            break

    refs = [r["url"] for r in cve.get("references", [])[:3]]

    return {
        "id": cve.get("id", ""),
        "description": desc[:280] + "…" if len(desc) > 280 else desc,
        "cvss_score": cvss_score,
        "severity": severity,
        "published": cve.get("published", "")[:10],
        "modified": cve.get("lastModified", "")[:10],
        "references": refs,
    }
