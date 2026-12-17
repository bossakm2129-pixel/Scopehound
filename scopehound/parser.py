from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from .models import Asset, AssetType, ProgramPolicy

DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b", re.I)
WILDCARD_RE = re.compile(r"\*\.[a-z0-9.-]+\.[a-z]{2,63}", re.I)
CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s)\]\"'<>]+", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
INLINE_HEAD_RE = re.compile(r"^([A-Za-z][A-Za-z \-/]{2,60}):\s*(.*)$")

HMARK = "\u00a7\u00a7H\u00a7\u00a7"

SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js",
    ".json", ".md", ".txt", ".pdf", ".html", ".php",
)

PROHIBITED_HINTS = {
    "denial of service": "Denial of service is mentioned as restricted",
    "dos": "Denial of service is mentioned as restricted",
    "social engineering": "Social engineering is mentioned as restricted",
    "phishing": "Phishing is mentioned as restricted",
    "physical": "Physical security testing is mentioned as restricted",
    "third-party": "Third-party services are mentioned as restricted",
    "third party": "Third-party services are mentioned as restricted",
    "automated scanning": "Automated scanning may require permission",
    "automated scanners": "Automated scanning may require permission",
}
HINT_RES = [(re.compile(r"\b" + re.escape(k) + r"\b", re.I), v) for k, v in PROHIBITED_HINTS.items()]

EXCLUDED_HINTS = [
    "self-xss", "self xss", "missing security header", "missing headers",
    "clickjacking", "spf", "dmarc", "dkim", "rate limiting",
    "brute force", "password policy", "software version",
]
EXCLUDED_HINT_RES = [(h, re.compile(r"\b" + re.escape(h) + r"\b", re.I)) for h in EXCLUDED_HINTS]

EXCLUSION_CUES = (
    "out of scope", "out-of-scope", "not in scope", "not eligible", "ineligible",
    "non-qualifying", "non qualifying", "will not be rewarded", "not rewarded",
    "not accepted", "do not report", "don't report",
)
NEG_SCOPE_CUES = (
    "out of scope", "out-of-scope", "not in scope", "excluded", "do not test",
    "don't test", "must not test", "not eligible",
)
NEG_RE = re.compile(
    r"\b(do not|don't|dont|must not|may not|not allowed|not permitted|prohibited|"
    r"forbidden|never|strictly forbidden|without permission)\b",
    re.I,
)
ALLOW_RE = re.compile(r"\b(allowed|permitted|you may test|authori[sz]ed)\b", re.I)
CONDITIONAL_RE = re.compile(
    r"\b(requests per second|prior approval|written permission|test account|rate limit\w*)\b", re.I
)
LACK_RE = re.compile(r"\b(lack of|missing|absence of|no rate limit\w*|without rate limit\w*)\b", re.I)


def _clean_lines(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        line = re.sub(r"\s+", " ", raw).strip()
        line = re.sub(r"^[-\u2022*]\s+", "", line).strip()
        if line and len(line) < 2000:
            lines.append(line)
    return lines


def _classify_heading(text: str) -> str:
    low = re.sub(r"[^a-z0-9 \-]", " ", text.lower())
    low = re.sub(r"\s+", " ", low).strip()
    finding_words = ("vulnerab", "finding", "issue", "bug", "report", "submission", "type")

    if any(k in low for k in ("non-qualifying", "non qualifying", "not eligible", "ineligible")):
        return "excluded"
    if any(k in low for k in ("out of scope", "out-of-scope", "not in scope")):
        return "excluded" if any(w in low for w in finding_words) else "out_of_scope"
    if "excluded" in low:
        return "out_of_scope" if "asset" in low or "domain" in low else "excluded"
    if any(k in low for k in ("in scope", "in-scope")) or low == "targets":
        return "other" if any(w in low for w in finding_words) else "in_scope"
    if low in {"rules", "rules of engagement", "testing rules", "program rules", "policy"}:
        return "rules"
    return "other"


def _split_sections(lines: list[str]) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {
        "in_scope": [], "out_of_scope": [], "excluded": [], "rules": [],
    }
    current = "other"
    for line in lines:
        if line.startswith(HMARK):
            current = _classify_heading(line[len(HMARK):].strip())
            continue
        m = INLINE_HEAD_RE.match(line)
        if m:
            kind = _classify_heading(m.group(1))
            rest = m.group(2).strip()
            if kind != "other":
                current = kind
                if rest:
                    sections[kind].append(rest)
                continue
            if not rest:
                current = "other"
                continue
        if current in sections:
            sections[current].append(line)
    return sections


def classify_asset(value: str) -> AssetType:
    value = value.strip().rstrip(".,;")
    if CIDR_RE.fullmatch(value):
        try:
            ipaddress.ip_network(value, strict=False)
            return AssetType.CIDR
        except ValueError:
            return AssetType.UNKNOWN
    try:
        ipaddress.ip_address(value)
        return AssetType.CIDR  # single IPs are stored as CIDR-type; scope.py matches by value
    except ValueError:
        pass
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
        rest = EMAIL_RE.sub(" ", line)
        candidates: list[str] = []

        candidates += URL_RE.findall(rest)
        rest = URL_RE.sub(" ", rest)
        candidates += WILDCARD_RE.findall(rest)
        rest = WILDCARD_RE.sub(" ", rest)
        candidates += CIDR_RE.findall(rest)
        rest = CIDR_RE.sub(" ", rest)
        for ip in IP_RE.findall(rest):
            try:
                ipaddress.ip_address(ip)
                candidates.append(ip)
            except ValueError:
                pass
        rest = IP_RE.sub(" ", rest)
        candidates += DOMAIN_RE.findall(rest)

        for value in candidates:
            value = value.strip().rstrip(".,;")
            low = value.lower()
            if not value or low in seen:
                continue
            if low.endswith(SKIP_SUFFIXES):
                continue
            if classify_asset(value) == AssetType.UNKNOWN:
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
    low_text = text.lower()

    for heading in main.find_all(["h1", "h2", "h3", "h4", "h5", "h6"]):
        heading_text = heading.get_text(" ", strip=True)
        heading.clear()
        heading.string = f"{HMARK} {heading_text}"
    marked_lines = _clean_lines(main.get_text("\n", strip=True))
    lines = [ln for ln in marked_lines if not ln.startswith(HMARK)]

    sections = _split_sections(marked_lines)
    excluded_lines = sections["excluded"]

    in_lines: list[str] = []
    out_lines = list(sections["out_of_scope"])
    for line in sections["in_scope"]:
        if any(cue in line.lower() for cue in NEG_SCOPE_CUES):
            out_lines.append(line)
        else:
            in_lines.append(line)

    in_scope = extract_assets(in_lines)
    out_scope = extract_assets(out_lines)
    out_values = {a.value.lower() for a in out_scope}
    in_scope = [a for a in in_scope if a.value.lower() not in out_values]

    exclusion_context = set(excluded_lines) | set(sections["out_of_scope"])

    prohibited: list[str] = []
    conditional: list[str] = []
    allowed: list[str] = []
    excluded: list[str] = [ln for ln in excluded_lines if len(ln) < 160]

    for line in lines:
        low = line.lower()
        negated = bool(NEG_RE.search(low))

        for pattern, reason in HINT_RES:
            if pattern.search(line) and (negated or line in exclusion_context):
                prohibited.append(f"{reason}: {line[:160]}")

        if negated and ALLOW_RE.search(line):
            prohibited.append(f"Policy restriction: {line[:160]}")

        if ALLOW_RE.search(line) and not negated:
            allowed.append(line[:200])

        if CONDITIONAL_RE.search(line) and not LACK_RE.search(low):
            conditional.append(line[:200])

        if any(cue in low for cue in EXCLUSION_CUES):
            for hint, pattern in EXCLUDED_HINT_RES:
                if pattern.search(line):
                    excluded.append(line[:160])
                    break

    rate_match = re.search(
        r"(\d+\s*(?:requests?|reqs?)\s*(?:per|/)\s*(?:second|sec|minute|min|hour)\b)", low_text
    )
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
        prohibited_methods=_unique(prohibited)[:30],
        excluded_findings=_unique(excluded)[:30],
        rate_limit=rate_limit,
        safe_harbour=safe,
        raw_text=text[:50000],
    )
