from __future__ import annotations

import hashlib
import re

import requests

CREDENTIAL_HINT_RE = re.compile(
    r"(?:password|passcode|pin|code)\s*[:=]\s*([^\s,;]{4,})",
    re.IGNORECASE,
)


def extract_credential_hints(text: str) -> list[str]:
    return [match.group(1) for match in CREDENTIAL_HINT_RE.finditer(text or "")]


def pwned_password_count(secret: str, timeout: int = 5) -> int:
    sha1 = hashlib.sha1(secret.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    response = requests.get(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        timeout=timeout,
        headers={"Add-Padding": "true", "User-Agent": "phishing-detector"},
    )
    response.raise_for_status()
    for line in response.text.splitlines():
        returned_suffix, count = line.split(":", 1)
        if returned_suffix == suffix:
            return int(count)
    return 0


def check_embedded_credentials(text: str) -> list[dict]:
    results = []
    for hint in extract_credential_hints(text):
        try:
            count = pwned_password_count(hint)
        except requests.RequestException:
            continue
        results.append({"hint_length": len(hint), "pwned_count": count, "is_pwned": count > 0})
    return results
