import requests
from .finance_keywords import FINANCIAL_VENDORS, FINANCIAL_KEYWORDS

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch_kev() -> list[dict]:
    resp = requests.get(CISA_KEV_URL, timeout=30)
    resp.raise_for_status()
    return resp.json().get("vulnerabilities", [])


def _is_financial(vuln: dict) -> bool:
    text = " ".join([
        vuln.get("vendorProject", ""),
        vuln.get("product", ""),
        vuln.get("vulnerabilityName", ""),
        vuln.get("shortDescription", ""),
    ]).lower()
    return any(kw in text for kw in FINANCIAL_VENDORS + FINANCIAL_KEYWORDS)


def filter_financial(vulnerabilities: list[dict]) -> list[dict]:
    return [v for v in vulnerabilities if _is_financial(v)]


def parse_kev(vuln: dict) -> dict:
    return {
        "id": vuln.get("cveID", ""),
        "vendor": vuln.get("vendorProject", ""),
        "product": vuln.get("product", ""),
        "name": vuln.get("vulnerabilityName", ""),
        "description": vuln.get("shortDescription", ""),
        "date_added": vuln.get("dateAdded", ""),
        "due_date": vuln.get("dueDate", ""),
        "ransomware": vuln.get("knownRansomwareCampaignUse", "Unknown"),
    }
