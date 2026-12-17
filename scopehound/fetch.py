from __future__ import annotations

import urllib.robotparser
from urllib.parse import urlparse

import httpx

USER_AGENT = "ScopeHound/0.1 (+authorised security research; contact: local-user)"


def robots_allowed(url: str) -> bool:
    parsed = urlparse(url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    parser = urllib.robotparser.RobotFileParser()
    try:
        parser.set_url(robots_url)
        parser.read()
        return parser.can_fetch(USER_AGENT, url)
    except Exception:
        return True


def fetch_html(url: str, respect_robots: bool = True) -> str:
    if respect_robots and not robots_allowed(url):
        raise RuntimeError("robots.txt disallows fetching this URL. Use manual paste instead.")
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml"}
    with httpx.Client(follow_redirects=True, timeout=20) as client:
        response = client.get(url, headers=headers)
        response.raise_for_status()
        content_type = response.headers.get("content-type", "")
        if "html" not in content_type and "text" not in content_type:
            raise RuntimeError(f"Unsupported content type: {content_type}")
        return response.text
