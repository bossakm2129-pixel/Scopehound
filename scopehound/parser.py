from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from .models import Asset, AssetType, ProgramPolicy

DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b", re.I)
WILDCARD_RE = re.compile(r"\*\.[a-z0-9.-]+\.[a-z]{2,63}", re.I)
CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
URL_RE = re.compile(r"https?://[^\s)\]\"'<>]+", re.I)

SECTION_ALIASES = {
    "in_scope": ["in scope", "in-scope", "assets in scope", "targets"],
    "out_of_scope": ["out of scope", "out-of-scope", "not in scope", "excluded assets"],
    "excluded": ["excluded", "out of scope findings", "non-qualifying", "not eligible"],
    "rules": ["rules", "rules of engagement", "testing rules", "policy"],
}

PROHIBITED_HINTS = {
    "denial of service": "Denial of service is commonly prohibited",
    "dos": "Denial of service is commonly prohibited",
    "social engineering": "Social engineering is commonly prohibited",
    "phishing": "Phishing and social engineering are commonly prohibited",
    "physical": "Physical security testing is commonly prohibited",
    "third-party": "Third-party services are commonly out of scope",
    "third party": "Third-party services are commonly out of scope",
    "automated scanning": "Automated scanning may require permission",
}

EXCLUDED_HINTS = [
    "self-xss", "self xss", "missing security header", "missing headers",
    "clickjacking", "spf", "dmarc", "dkim", "rate limiting",
    "brute force", "password policy", "software version",
]

METHOD_WORDS = [
    "authentication", "access control", "authorization", "authorisation",
    "input validation", "business logic", "file upload", "api testing",
    "reconnaissance", "manual testing", "automated scanning",
]


def _clean_lines(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        line = re.sub(r"\s+", " ", raw).strip()
        line = re.sub(r"^[-•]\s+", "", line).strip()
        if line and len(line) < 500:
            lines.append(line)
    return lines


def _section(lines: list[str], names: list[str]) -> list[str]:
    result: list[str] = []
    active = False
    for line in lines:
        low = line.lower().strip(":")
        if any(low == n or low.startswith(n + ":") for n in names):
            active = True
            continue
        if active and low in {x for values in SECTION_ALIASES.values() for x in values}:
            active = False
        if active:
            result.append(line)
    return result


def classify_asset(value: str) -> AssetType:
    value = value.strip().rstrip(".,;")
    if CIDR_RE.fullmatch(value):
        try:
            ipaddress.ip_network(value, strict=False)
            return AssetType.CIDR
        except ValueError:
            return AssetType.UNKNOWN
    if value.startswith("*."):
        return AssetType.WILDCARD
    if value.startswith("http://") or value.startswith("https://"):
        return AssetType.URL
    if DOMAIN_RE.fullmatch(value):
        return AssetType.DOMAIN
    return AssetType.UNKNOWN


def extract_assets(lines: list[str]) -> list[Asset]:
    assets: list[Asset] = []
    seen: set[str] = set()
    for line in lines:
        candidates = []
        urls = URL_RE.findall(line)
        if urls:
            candidates.extend(urls)
        else:
            wildcards = WILDCARD_RE.findall(line)
            if wildcards:
                candidates.extend(wildcards)
            else:
                candidates.extend(CIDR_RE.findall(line))
                if not CIDR_RE.search(line):
                    candidates.extend(DOMAIN_RE.findall(line))
        for value in candidates:
            value = value.strip().rstrip(".,;")
            low = value.lower()
            if low in seen:
                continue
            if "@" in value:
                continue
            if low.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js")):
                continue
            seen.add(low)
            assets.append(Asset(value=value, type=classify_asset(value)))
    return assets


def _unique(items: list[str]) -> list[str]:
    out, seen = [], set()
    for item in items:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def parse_html(html: str, url: str) -> ProgramPolicy:
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "nav", "footer", "noscript"]):
        tag.decompose()

    title = ""
    if soup.title and soup.title.string:
        title = soup.title.string.strip()
    h1 = soup.find("h1")
    if h1:
        title = h1.get_text(" ", strip=True)[:160] or title

    main = soup.find("main") or soup.find("article") or soup.body or soup
    text = main.get_text("\n", strip=True)
    lines = _clean_lines(text)
    low_text = text.lower()

    in_lines = _section(lines, SECTION_ALIASES["in_scope"])
    out_lines = _section(lines, SECTION_ALIASES["out_of_scope"])
    excluded_lines = _section(lines, SECTION_ALIASES["excluded"])
    rule_lines = _section(lines, SECTION_ALIASES["rules"])

    in_scope = extract_assets(in_lines)
    out_scope = extract_assets(out_lines)

    prohibited = []
    conditional = []
    allowed = []
    for line in lines:
        low = line.lower()
        for hint, reason in PROHIBITED_HINTS.items():
            if hint in low:
                prohibited.append(reason)
        if any(w in low for w in ["rate limit", "requests per second", "test account", "prior approval", "written permission"]):
            conditional.append(line)
        if any(w in low for w in ["allowed", "permitted", "you may test", "authorised", "authorized"]):
            allowed.append(line)

    excluded = []
    for line in excluded_lines:
        if len(line) < 160:
            excluded.append(line)
    for hint in EXCLUDED_HINTS:
        if hint in low_text:
            excluded.append(hint)

    rate_match = re.search(r"(\d+\s*(?:requests?|req)\s*(?:per|/)\s*(?:second|sec|minute|min))", low_text)
    rate_limit = rate_match.group(1) if rate_match else None

    safe = None
    if "safe harbour" in low_text or "safe harbor" in low_text:
        safe = "Safe-harbour language detected. Read the exact clause in the live policy."

    description = " ".join(lines[:12])[:1200]

    return ProgramPolicy(
        name=title or urlparse(url).netloc,
        source_url=url,
        description=description,
        in_scope=in_scope,
        out_of_scope=out_scope,
        allowed_methods=_unique(allowed)[:20],
        conditional_methods=_unique(conditional)[:20],
        prohibited_methods=_unique(prohibited),
        excluded_findings=_unique(excluded)[:30],
        rate_limit=rate_limit,
        safe_harbour=safe,
        raw_text=text[:50000],
    )
