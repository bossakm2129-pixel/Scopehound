from __future__ import annotations

from .models import Asset, AssetType, ProgramPolicy, TestCard

CATALOG = {
    "web": [
        ("Authentication", "Beginner", "Low", "Review login, logout, password reset and session expiry with your own accounts.", ["Burp Suite Community", "Browser developer tools"]),
        ("Access control", "Intermediate", "Medium", "Compare actions between two test accounts with different roles.", ["Burp Suite", "OWASP ZAP"]),
        ("Input handling", "Intermediate", "Medium", "Check how the application handles harmless invalid input and file uploads.", ["Burp Suite", "ffuf"]),
        ("Business logic", "Intermediate", "Medium", "Test whether workflow steps, limits or approvals can be bypassed.", ["Burp Suite", "Postman"]),
        ("Client-side security", "Beginner", "Low", "Review JavaScript, storage and postMessage handling.", ["Browser developer tools", "LinkFinder"]),
    ],
    "api": [
        ("Object-level authorisation", "Intermediate", "Medium", "Check whether one account can access another account's object.", ["Burp Suite", "Postman"]),
        ("Authentication", "Intermediate", "Medium", "Review token handling, expiry and session behaviour.", ["Burp Suite", "mitmproxy"]),
        ("Excessive data exposure", "Intermediate", "Medium", "Compare returned fields with the minimum required by the UI.", ["Burp Suite", "Postman"]),
        ("Rate limits", "Advanced", "Medium", "Check whether documented limits are enforced. Stay within policy.", ["Burp Suite", "Custom scripts"]),
    ],
    "mobile": [
        ("Local storage", "Beginner", "Low", "Check whether sensitive values are stored insecurely on the device.", ["Browser developer tools", "adb"]),
        ("Network traffic", "Intermediate", "Medium", "Inspect app traffic on your own test device.", ["Burp Suite", "mitmproxy"]),
        ("Authentication", "Intermediate", "Medium", "Review login, logout and token refresh behaviour.", ["Burp Suite", "Frida (authorised use)"]),
    ],
    "repo": [
        ("Secret exposure", "Beginner", "Low", "Look for committed credentials and keys.", ["gitleaks", "TruffleHog"]),
        ("Dependency risk", "Intermediate", "Medium", "Review dependency versions and known vulnerabilities.", ["Semgrep", "Dependency scanner"]),
        ("CI/CD permissions", "Advanced", "Medium", "Review workflow permissions and secret exposure.", ["Manual review"]),
    ],
    "cidr": [
        ("Service inventory", "Intermediate", "Medium", "Identify exposed services and versions in the allowed range.", ["nmap", "httpx"]),
        ("Admin interface exposure", "Intermediate", "Medium", "Check whether administrative interfaces are unnecessarily exposed.", ["httpx", "Browser developer tools"]),
    ],
    "wildcard": [
        ("Subdomain discovery", "Beginner", "Low", "Find subdomains using passive sources.", ["subfinder", "Amass"]),
        ("Takeover indicators", "Intermediate", "Medium", "Check for dangling DNS records and unclaimed services.", ["dig", "httpx"]),
        ("Staging exposure", "Intermediate", "Medium", "Identify forgotten environments within scope.", ["httpx", "EyeWitness"]),
    ],
}


def asset_family(asset: Asset) -> str:
    value = asset.value.lower()
    if asset.type == AssetType.CIDR:
        return "cidr"
    if asset.type == AssetType.WILDCARD:
        return "wildcard"
    if any(x in value for x in ["/api", "api."]):
        return "api"
    if any(x in value for x in ["android", "ios", "mobile"]):
        return "mobile"
    if any(x in value for x in ["github.com", "gitlab.com", "repository", "repo"]):
        return "repo"
    return "web"


def build_test_cards(policy: ProgramPolicy, max_per_asset: int = 6) -> list[TestCard]:
    cards: list[TestCard] = []
    for asset in policy.in_scope:
        family = asset_family(asset)
        for idx, (category, skill, risk, objective, tools) in enumerate(CATALOG.get(family, CATALOG["web"]), start=1):
            if len(cards) >= max_per_asset * max(1, len(policy.in_scope)):
                break
            cards.append(TestCard(
                test_id=f"{family.upper()}-{idx:02d}",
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
                stop_condition="Stop and report if real customer data or unexpected access appears.",
                tools=tools,
                policy_note="Confirm this method is allowed by the live policy before testing.",
            ))
    return cards
