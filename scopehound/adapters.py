from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from .models import Asset, ProgramPolicy
from .parser import classify_asset


class ApiError(RuntimeError):
    pass


_ID_RE = re.compile(r"[A-Za-z0-9._-]+")
_MAX_PAGES = 50


def _require(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise ApiError(f"Missing environment variable: {name}")
    return value


def _safe_id(value: str, label: str) -> str:
    value = value.strip()
    if not _ID_RE.fullmatch(value):
        raise ApiError(f"Invalid {label}. Use only letters, numbers, dot, dash and underscore.")
    return value


def _validated_base(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise ApiError("HACKER_API_URL must be an https URL, for example https://api.bugcrowd.com")
    if parsed.username or parsed.password:
        raise ApiError("HACKER_API_URL must not contain credentials.")
    return url.strip().rstrip("/")


def _h1_handle(value: str) -> str:
    value = value.strip().rstrip("/")
    if "hackerone.com/" in value:
        value = value.split("hackerone.com/", 1)[1].split("/")[0]
    return _safe_id(value, "HackerOne handle")


def _asset(value: str) -> Asset:
    value = value.strip()
    return Asset(value=value, type=classify_asset(value))


def _get(client: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
    try:
        return client.get(url, **kwargs)
    except httpx.TimeoutException as exc:
        raise ApiError("The API request timed out. Try again later.") from exc
    except httpx.HTTPError as exc:
        raise ApiError(f"Network error while contacting the API: {type(exc).__name__}") from exc


def _check_status(response: httpx.Response, platform: str) -> None:
    if response.status_code in (401, 403):
        raise ApiError(f"{platform} authentication failed or the token lacks access. Check your credentials.")
    if response.status_code == 404:
        raise ApiError(f"{platform} program was not found, or your account cannot access it.")
    if response.status_code == 429:
        raise ApiError(f"{platform} rate limit reached. Wait a while and retry.")
    if response.status_code >= 400:
        raise ApiError(f"{platform} API returned HTTP {response.status_code}.")


def fetch_hackerone(handle_or_url: str) -> ProgramPolicy:
    """Fetch program policy and structured scopes from the HackerOne Hacker API.

    Requires H1_USERNAME and H1_TOKEN. The token is used as the Basic Auth password.
    Scope classification must be verified manually against the program page.
    """
    username = _require("H1_USERNAME")
    token = _require("H1_TOKEN")
    handle = _h1_handle(handle_or_url)
    base = "https://api.hackerone.com/v1/hackers/programs"
    safe_handle = quote(handle, safe="")

    with httpx.Client(
        timeout=30,
        auth=(username, token),
        headers={"Accept": "application/json"},
        follow_redirects=False,
    ) as c:
        r = _get(c, f"{base}/{safe_handle}")
        _check_status(r, "HackerOne")
        program = r.json().get("data", {})
        attrs = program.get("attributes", {})

        scopes: list[dict[str, Any]] = []
        for page in range(1, _MAX_PAGES + 1):
            sr = _get(
                c,
                f"{base}/{safe_handle}/structured_scopes",
                params={"page[size]": 100, "page[number]": page},
            )
            _check_status(sr, "HackerOne")
            batch = sr.json().get("data", [])
            scopes.extend(batch)
            if len(batch) < 100:
                break

    in_scope: list[Asset] = []
    out_scope: list[Asset] = []
    for item in scopes:
        a = item.get("attributes", {})
        value = a.get("asset_identifier") or a.get("identifier")
        if not value:
            continue
        eligible = a.get("eligible_for_submission", True)
        (in_scope if eligible else out_scope).append(_asset(value))

    policy_text = attrs.get("policy") or ""
    return ProgramPolicy(
        name=attrs.get("name") or handle,
        source_url=f"https://hackerone.com/{handle}",
        description=(attrs.get("tagline") or "") + "\n\n" + policy_text[:4000],
        in_scope=in_scope,
        out_of_scope=out_scope,
        excluded_findings=[],
        raw_text=policy_text[:50000],
    )


def _walk_targets(obj: Any, out: list[dict[str, Any]], depth: int = 0) -> None:
    if depth > 20:
        return
    if isinstance(obj, dict):
        keys = {k.lower() for k in obj}
        if ("target" in keys or "asset" in keys or "identifier" in keys) and (
            "in_scope" in keys or "eligible" in keys or "scope" in keys
        ):
            out.append(obj)
        for value in obj.values():
            _walk_targets(value, out, depth + 1)
    elif isinstance(obj, list):
        for value in obj:
            _walk_targets(value, out, depth + 1)


def fetch_bugcrowd(engagement_id_or_url: str) -> ProgramPolicy:
    """Fetch engagement brief and scope from the Bugcrowd Hacker API (experimental).

    Requires HACKER_API_TOKEN and HACKER_API_URL (https only).
    Parsed scope must be verified manually against the engagement page.
    """
    token = _require("HACKER_API_TOKEN")
    base = _validated_base(_require("HACKER_API_URL"))
    value = engagement_id_or_url.strip().rstrip("/")
    engagement_id = _safe_id(value.split("/")[-1] if "/" in value else value, "engagement ID")
    safe_id = quote(engagement_id, safe="")
    headers = {"Authorization": token, "Accept": "application/json"}

    with httpx.Client(timeout=30, headers=headers, follow_redirects=False) as c:
        er = _get(c, f"{base}/v1/engagements/{safe_id}")
        _check_status(er, "Bugcrowd")
        engagement = er.json()
        sr = _get(c, f"{base}/v1/engagements/{safe_id}/scope")
        _check_status(sr, "Bugcrowd")
        scope = sr.json()

    attrs = engagement.get("data", {}).get("attributes", {})
    found: list[dict[str, Any]] = []
    _walk_targets(scope, found)

    in_scope: list[Asset] = []
    out_scope: list[Asset] = []
    for item in found:
        raw_value = item.get("target") or item.get("asset") or item.get("identifier") or item.get("name")
        if not isinstance(raw_value, str) or not raw_value.strip():
            continue
        scope_flag = item.get("in_scope", item.get("eligible", item.get("scope", True)))
        if isinstance(scope_flag, str):
            scope_flag = scope_flag.lower() not in {"out", "out_of_scope", "false", "no"}
        (in_scope if scope_flag else out_scope).append(_asset(raw_value))

    return ProgramPolicy(
        name=attrs.get("name") or f"Bugcrowd engagement {engagement_id}",
        source_url=f"https://bugcrowd.com/engagements/{engagement_id}",
        description=(attrs.get("description") or "")[:4000],
        in_scope=in_scope,
        out_of_scope=out_scope,
        raw_text=str(scope)[:50000],
    )
