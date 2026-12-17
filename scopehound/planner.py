from __future__ import annotations

import re
from urllib.parse import urlparse

from .models import Asset, AssetType, ProgramPolicy, TestCard

# Tools that send traffic to the target in an automated way.
NETWORK_ACTIVE_TOOLS = {"ffuf", "OWASP ZAP", "nmap", "httpx", "EyeWitness", "Custom scripts"}

BASE_NOTE = (
    "Confirm this method is allowed by the live policy before testing. "
    "Use only your own test accounts and data. No DoS, brute force or credential stuffing."
)

CATALOG = {
    "web": [
        ("Authentication", "Beginner", "Low", "Review login, logout, password reset and session expiry with your own accounts.", ["Burp Suite Community", "Browser developer tools"]),
        ("Access control", "Intermediate", "Medium", "Compare actions between two of your own test accounts with different roles.", ["Burp Suite", "OWASP ZAP"]),
        ("Input handling", "Intermediate", "Medium", "Check how the application handles harmless invalid input and file uploads, a few requests at a time.", ["Burp Suite", "ffuf"]),
        ("Business logic", "Intermediate", "Medium", "Test whether workflow steps, limits or approvals can be bypassed using your own accounts and no real transactions.", ["Burp Suite", "Postman"]),
        ("Client-side security", "Beginner", "Low", "Review JavaScript, storage and postMessage handling.", ["Browser developer tools", "LinkFinder"]),
    ],
    "api": [
        ("Object-level authorisation", "Intermediate", "Medium", "Check whether one of your test accounts can access another test account's object.", ["Burp Suite", "Postman"]),
        ("Authentication", "Intermediate", "Medium", "Review token handling, expiry and session behaviour.", ["Burp Suite", "mitmproxy"]),
        ("Excessive data exposure", "Intermediate", "Medium", "Compare returned fields with the minimum required by the UI.", ["Burp Suite", "Postman"]),
        ("Rate limit documentation", "Beginner", "Low", "Read the documented limits and the policy's request-rate rules. Do not send high-volume requests to test them.", ["Manual review"]),
    ],
    "mobile": [
        ("Local storage", "Beginner", "Low", "Check whether sensitive values are stored insecurely on your own test device.", ["adb", "Manual review"]),
        ("Network traffic", "Intermediate", "Medium", "Inspect app traffic on your own test device.", ["Burp Suite", "mitmproxy"]),
        ("Authentication", "Intermediate", "Medium", "Review login, logout and token refresh behaviour.", ["Burp Suite", "Frida (only if policy permits)"]),
    ],
    "repo": [
        ("Secret exposure", "Beginner", "Low", "Look for committed credentials and keys in the in-scope repository.", ["gitleaks", "TruffleHog"]),
        ("Dependency risk", "Intermediate", "Medium", "Review dependency versions and known vulnerabilities.", ["Semgrep", "Manual review"]),
        ("CI/CD permissions", "Advanced", "Medium", "Review workflow permissions and secret exposure by reading the config.", ["Manual review"]),
    ],
    "cidr": [
        ("Service inventory", "Intermediate", "High", "Identify exposed services only if the policy explicitly allows network scanning of this range.", ["nmap", "httpx"]),
        ("Admin interface exposure", "Intermediate", "Medium", "Check whether administrative interfaces are unnecessarily exposed, using a browser and low request volume.", ["httpx", "Browser developer tools"]),
    ],
    "wildcard": [
        ("Subdomain discovery", "Beginner", "Low", "Find subdomains using passive sources only.", ["subfinder", "Amass (passive mode)"]),
        ("Takeover indicators", "Intermediate", "Medium", "Check for dangling DNS records and unclaimed services on hosts that pass the scope check.", ["dig", "httpx"]),
        ("Staging exposure", "Intermediate", "Medium", "Identify forgotten environments within scope using a browser.", ["Browser developer tools", "EyeWitness"]),
    ],
}

_MOBILE_RE = re.compile(r"\b(android|ios|mobile|apk|ipa)\b", re.I)
_REPO_HOSTS = {"github.com", "gitlab.com", "bitbucket.org"}


def _host_and_path(value: str) -> tuple[str, str]:
    raw = value.strip().lower()
    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    try:
        host = (parsed.hostname or "").strip(".")
    except ValueError:
        host = ""
    return host, parsed.path or ""


def asset_family(asset: Asset) -> str:
    if asset.type == AssetType.CIDR:
        return "cidr"
    if asset.type == AssetType.WILDCARD:
        return "wildcard"
    host, path = _host_and_path(asset.value)
    if host in _REPO_HOSTS or host.endswith(tuple("." + h for h in _REPO_HOSTS)):
        return "repo"
    if _MOBILE_RE.search(asset.value):
        return "mobile"
    labels = host.split(".")
    if (labels and labels[0] in {"api", "apis"}) or path.startswith(("/api", "/v1", "/v2", "/graphql")):
        return "api"
    return "web"


def _automation_restricted(policy: ProgramPolicy) -> bool:
    pattern = re.compile(r"automat|scanner|scanning", re.I)
    return any(pattern.search(item) for item in policy.prohibited_methods)


def _build_note(family: str, policy: ProgramPolicy, restricted: bool, removed: list[str], active: list[str]) -> str:
    note = BASE_NOTE
    if restricted and removed:
        note += (
            " Policy mentions restrictions on automated scanning, so these tools were removed: "
            + ", ".join(removed)
            + ". Manual testing only."
        )
    elif active:
        note += (
            " " + ", ".join(active)
            + " are automated: use them only if the policy allows automated testing, at a low request rate."
        )
    if family == "cidr":
        note += " Network scanning needs explicit permission in the policy. If unclear, skip."
    if family == "wildcard":
        note += " Run every discovered host through `scopehound check` before touching it."
    if policy.rate_limit:
        note += f" Policy rate limit detected: {policy.rate_limit}. Verify it on the live page."
    return note


def build_test_cards(policy: ProgramPolicy, max_per_asset: int = 6) -> list[TestCard]:
    cards: list[TestCard] = []
    restricted = _automation_restricted(policy)

    for a_idx, asset in enumerate(policy.in_scope, start=1):
        family = asset_family(asset)
        entries = CATALOG.get(family, CATALOG["web"])[:max_per_asset]
        for idx, (category, skill, risk, objective, tools) in enumerate(entries, start=1):
            active = [t for t in tools if t in NETWORK_ACTIVE_TOOLS]
            removed: list[str] = []
            use_tools = list(tools)
            if restricted and active:
                removed = active
                use_tools = [t for t in tools if t not in NETWORK_ACTIVE_TOOLS] or ["Manual review"]
            cards.append(TestCard(
                test_id=f"A{a_idx:02d}-{family.upper()}-{idx:02d}",
                asset=asset.value,
                category=category,
                skill_level=skill,
                risk_level=risk,
                objective=objective,
                evidence=[
                    "Request and response or screenshots",
                    "Test account roles and preconditions",
                    "Timestamp and exact asset",
                ],
                stop_condition=(
                    "Stop and report if real customer data or unexpected access appears. "
                    "Do not access, change or keep other users' data beyond minimal proof."
                ),
                tools=use_tools,
                policy_note=_build_note(family, policy, restricted, removed, [] if restricted else active),
            ))
    return cards
