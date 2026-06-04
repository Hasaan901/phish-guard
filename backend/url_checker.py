from __future__ import annotations

import logging
import os

import requests

LOGGER = logging.getLogger(__name__)


def check_urls(urls: list[str]) -> list[dict]:
    return [check_single_url(url) for url in urls]


def check_single_url(url: str) -> dict:
    phishtank_hit = False
    urlscan_id = ""
    ipqs_unsafe = False

    try:
        phishtank_hit = check_phishtank(url)
    except requests.RequestException as exc:
        LOGGER.warning("PhishTank check failed for %s: %s", url, exc)

    try:
        urlscan_id = submit_urlscan(url)
    except requests.RequestException as exc:
        LOGGER.warning("URLScan submission failed for %s: %s", url, exc)

    try:
        ipqs_unsafe = check_ipqualityscore(url)
    except requests.RequestException as exc:
        LOGGER.warning("IPQualityScore check failed for %s: %s", url, exc)

    return {
        "url": url,
        "phishtank_hit": phishtank_hit,
        "urlscan_id": urlscan_id,
        "ipqualityscore_unsafe": ipqs_unsafe,
    }


def check_phishtank(url: str) -> bool:
    api_key = os.getenv("PHISHTANK_API_KEY", "")
    response = requests.post(
        "https://checkurl.phishtank.com/checkurl/",
        data={"url": url, "format": "json", "app_key": api_key},
        timeout=5,
        headers={"User-Agent": "phishing-detector"},
    )
    response.raise_for_status()
    payload = response.json()
    results = payload.get("results", {})
    return bool(results.get("in_database") and results.get("valid"))


def submit_urlscan(url: str) -> str:
    api_key = os.getenv("URLSCAN_API_KEY", "")
    if not api_key:
        return ""
    response = requests.post(
        "https://urlscan.io/api/v1/scan/",
        json={"url": url, "visibility": "private"},
        timeout=5,
        headers={"API-Key": api_key, "Content-Type": "application/json"},
    )
    response.raise_for_status()
    payload = response.json()
    return payload.get("uuid", "") or payload.get("api", "").rsplit("/", 1)[-1]


def check_ipqualityscore(url: str) -> bool:
    api_key = os.getenv("IPQUALITYSCORE_API_KEY", "")
    if not api_key:
        return False
    response = requests.get(
        f"https://www.ipqualityscore.com/api/json/url/{api_key}",
        params={"url": url, "strictness": 1},
        timeout=5,
    )
    response.raise_for_status()
    payload = response.json()
    return bool(payload.get("unsafe") or payload.get("phishing") or payload.get("malware"))
