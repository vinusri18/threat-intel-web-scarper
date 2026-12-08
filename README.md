# Simple Web Scraper for Threat Intelligence

**Task 4 — Python**

## Project details

- Intern ID: `ADD YOUR INTERN ID`
- Full name: Vaishnavi B
- Internship duration: `ADD NUMBER OF WEEKS`
- Project name: Simple Web Scraper for Threat Intelligence

## Project scope

Build a simple Python scraper that collects publicly available security advisory pages and extracts threat intelligence: headlines, CVE identifiers and indicators of compromise (IOCs) such as IP addresses, domains and file hashes.

## Features

- Fetches a public web page with `requests` (custom User-Agent, timeout, error handling).
- Respects `robots.txt` and waits between requests.
- Parses HTML with BeautifulSoup to extract headlines and links.
- Extracts CVE IDs, IPv4 addresses, domains, and MD5 / SHA-1 / SHA-256 hashes using regular expressions.
- Defangs IPs and domains in the output (for example `203[.]0[.]113[.]45`) so they are safe to share.
- Saves results as CSV, JSON and a text summary.

## Demo data

`sample_advisory_page.html` is a fictional advisory page used to run the scraper offline. The IP addresses use reserved documentation ranges and the domains use `example` names, so no real infrastructure is involved.

## How to run

```
pip install -r requirements.txt

# Offline demo
python threat_intel_scraper.py

# Scrape a public advisory page
python threat_intel_scraper.py --url https://example.com/advisories
```

## Sample output (offline demo)

```
Source: sample_advisory_page.html (offline demo)
Headlines found: 5
CVE    : 4
Domain : 3
IPv4   : 3
MD5    : 2
SHA256 : 1
Results saved in the 'outputs' folder.
```

## Output files

| File | Description |
|------|-------------|
| `outputs/iocs.csv` | Extracted CVEs and IOCs (defanged) with source and timestamp |
| `outputs/iocs.json` | Same data in JSON along with headlines |
| `outputs/headlines.csv` | Headlines and links |
| `outputs/summary.txt` | Count of each indicator type |

## Project structure

```
├── threat_intel_scraper.py
├── sample_advisory_page.html
├── requirements.txt
├── README.md
└── outputs/
```

## Responsible use

Scrape only pages that you are permitted to access, follow each website's terms of service and `robots.txt`, and keep request rates low. The extracted indicators are unverified and should be validated before being used for blocking or reporting.

## Tools used

Python, requests, BeautifulSoup, regular expressions
