# FinShield

A real-time threat intelligence dashboard focused on CVEs affecting financial sector infrastructure — banks, fintech platforms, payment processors, and trading systems.

## Features

- **CVE tracking** — queries the NVD API for vulnerabilities matching financial sector keywords (banking, payment, swift, fintech, etc.)
- **CISA KEV integration** — cross-references results against the Known Exploited Vulnerabilities catalog and flags active threats
- **Severity analysis** — CVSS scoring with breakdown by CRITICAL / HIGH / MEDIUM / LOW
- **Trend visualization** — daily CVE volume over configurable lookback windows (7–90 days)
- **Filterable table** — sort and explore CVEs by CVSS score, severity, or KEV status

## Data Sources

| Source | Description |
|--------|-------------|
| [NVD (NIST)](https://nvd.nist.gov/developers/vulnerabilities) | National Vulnerability Database CVE feed |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known Exploited Vulnerabilities catalog |

## Setup

```bash
git clone https://github.com/akshatg10104/finshield.git
cd finshield
pip install -r requirements.txt
streamlit run app.py
```

Python 3.10+ required.

## Project Structure

```
finshield/
├── app.py                  # Streamlit dashboard
├── utils/
│   ├── nvd_client.py       # NVD API wrapper
│   ├── cisa_client.py      # CISA KEV client + financial filter
│   └── finance_keywords.py # Vendor/keyword lists
└── requirements.txt
```

## Notes

- The NVD API rate-limits unauthenticated requests to ~5 req/30s. Data is cached for 1 hour to stay within limits. For higher volume, set `NVD_API_KEY` in a `.env` file (see [NVD API key request](https://nvd.nist.gov/developers/request-an-api-key)).
- CISA KEV financial filtering uses keyword matching across vendor, product, and description fields — it may miss niche vendors not in the keyword list.
