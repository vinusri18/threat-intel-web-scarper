"""
Simple Web Scraper for Threat Intelligence
Task 4 - Python

Collects publicly available security advisory pages and extracts:
  - headlines and links
  - CVE identifiers
  - indicators of compromise (IOCs): IPv4 addresses, domains, MD5/SHA-1/SHA-256 hashes

Usage:
  python threat_intel_scraper.py                  # offline demo using sample_advisory_page.html
  python threat_intel_scraper.py --url <page-url> # scrape a public advisory page

Only scrape pages you are allowed to access. The scraper checks robots.txt,
sends an identifying User-Agent and waits between requests.
"""
import argparse
import csv
import json
import os
import re
import time
from collections import Counter
from datetime import datetime, timezone
from urllib import robotparser
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

OUT = "outputs"
USER_AGENT = "ThreatIntelScraper/1.0 (educational project)"
DELAY_SECONDS = 2  # polite delay between requests

# ---------- Regex patterns for IOC extraction ----------
PATTERNS = {
    "CVE": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "IPv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "SHA256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "SHA1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "MD5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "Domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top)\b",
                         re.IGNORECASE),
}


def allowed_by_robots(url):
    """Check robots.txt before fetching a page."""
    parts = urlparse(url)
    rp = robotparser.RobotFileParser()
    rp.set_url(f"{parts.scheme}://{parts.netloc}/robots.txt")
    try:
        rp.read()
        return rp.can_fetch(USER_AGENT, url)
    except Exception:
        return False  # if robots.txt cannot be read, do not scrape


def fetch_page(url):
    """Download a page with a timeout and error handling."""
    if not allowed_by_robots(url):
        print(f"[!] Blocked by robots.txt (or unreachable): {url}")
        return None
    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=15)
        resp.raise_for_status()
        time.sleep(DELAY_SECONDS)
        return resp.text
    except requests.RequestException as err:
        print(f"[!] Request failed: {err}")
        return None


def extract_headlines(soup, base_url):
    """Get headline text and absolute links from <h1>-<h3> links and list links."""
    items, seen = [], set()
    for tag in soup.select("h1 a, h2 a, h3 a, li a"):
        title = tag.get_text(strip=True)
        href = urljoin(base_url, tag.get("href", ""))
        if title and href not in seen:
            seen.add(href)
            items.append({"title": title, "link": href})
    return items


def extract_iocs(text):
    """Find CVEs and IOCs in text. Hashes are matched longest-first to avoid overlap."""
    found, used_hashes = [], set()
    for ioc_type in ["CVE", "IPv4", "SHA256", "SHA1", "MD5", "Domain"]:
        for match in set(m.upper() if ioc_type == "CVE" else m.lower()
                         for m in PATTERNS[ioc_type].findall(text)):
            if ioc_type in ("SHA256", "SHA1", "MD5"):
                if any(match in h for h in used_hashes):
                    continue  # part of a longer hash
                used_hashes.add(match)
            found.append({"type": ioc_type, "value": match})
    return found


def defang(value, ioc_type):
    """Make IOCs safe to share (so links/IPs are not clickable)."""
    if ioc_type == "IPv4":
        return value.replace(".", "[.]")
    if ioc_type == "Domain":
        return value.replace(".", "[.]")
    return value


def save_results(headlines, iocs, source):
    os.makedirs(OUT, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    with open(f"{OUT}/headlines.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["title", "link"])
        w.writeheader()
        w.writerows(headlines)

    rows = [{"type": i["type"], "value": defang(i["value"], i["type"]),
             "source": source, "collected_at": stamp} for i in iocs]
    with open(f"{OUT}/iocs.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["type", "value", "source", "collected_at"])
        w.writeheader()
        w.writerows(rows)

    with open(f"{OUT}/iocs.json", "w", encoding="utf-8") as f:
        json.dump({"source": source, "collected_at": stamp,
                   "headlines": headlines, "iocs": rows}, f, indent=2)

    counts = Counter(i["type"] for i in iocs)
    with open(f"{OUT}/summary.txt", "w", encoding="utf-8") as f:
        f.write(f"Threat Intelligence Scrape Summary\nSource: {source}\nCollected: {stamp}\n\n")
        f.write(f"Headlines found: {len(headlines)}\n")
        for t, c in sorted(counts.items()):
            f.write(f"{t}: {c}\n")
    return counts


def main():
    parser = argparse.ArgumentParser(description="Simple threat intelligence web scraper")
    parser.add_argument("--url", help="public advisory page to scrape (default: offline demo file)")
    args = parser.parse_args()

    if args.url:
        html, source = fetch_page(args.url), args.url
    else:
        with open("sample_advisory_page.html", encoding="utf-8") as f:
            html = f.read()
        source = "sample_advisory_page.html (offline demo)"

    if not html:
        print("No page content to analyze.")
        return

    soup = BeautifulSoup(html, "html.parser")
    base = args.url or "https://example.com"
    headlines = extract_headlines(soup, base)
    iocs = extract_iocs(soup.get_text(" ", strip=True))
    counts = save_results(headlines, iocs, source)

    print(f"Source: {source}")
    print(f"Headlines found: {len(headlines)}")
    for t, c in sorted(counts.items()):
        print(f"{t:7}: {c}")
    print("Results saved in the 'outputs' folder.")


if __name__ == "__main__":
    main()
