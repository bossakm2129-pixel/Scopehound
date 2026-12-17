from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from .models import Asset, ProgramPolicy
from .parser import classify_asset


class ApiError(RuntimeError):
    pass


def _require(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise ApiError(f"Missing environment variable: {name}")
    return value


def _h1_handle(value: str) -> str:
    value = value.strip().rstrip("/")
    if "hackerone.com/" in value:
        return value.split("hackerone.com/", 1)[1].split("/")[0]
    return value


def _asset(value: str) -> Asset:
    return Asset(value=value.strip(), type=classify_asset(value.strip()))


def fetch_hackerone(handle_or_url: str) -> ProgramPolicy:
    """Fetch public/private program policy and structured scopes.

    Requires H1_USERNAME and H1_TOKEN. The token is created in HackerOne
    API settings and used as the Basic Auth password.
    """
    username = _require("H1_USERNAME")
    token = _require("H1_TOKEN")
    handle = _h1_handle(handle_or_url)
    auth = (username, token)
    base = "https://api.hackerone.com/v1/hackers/programs"

    with httpx.Client(timeout=30, auth=auth, headers={"Accept": "application/json"}) as c:
        r = c.get(f"{base}/{handle}")
        if r.status_code == 401:
            raise ApiError("HackerOne authentication failed. Check H1_USERNAME and H1_TOKEN.")
        r.raise_for_status()
        program = r.json().get("data", {})
        attrs = program.get("attributes", {})

        scopes: list[dict[str, Any]] = []
        page = 1
        while True:
            sr = c.get(f"{base}/{handle}/structured_scopes", params={"page[size]": 100, "page[number]": page})
            sr.raise_for_status()
            payload = sr.json()
            batch = payload.get("data", [])
            scopes.extend(batch)
            if len(batch) < 100:
                break
            page += 1

    in_scope, out_scope = [], []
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


def _walk_targets(obj: Any, out: list[dict[str, Any]]) -> None:
    if isinstance(obj, dict):
        keys = {k.lower() for k in obj}
        if ("target" in keys or "asset" in keys or "identifier" in keys) and (
            "in_scope" in keys or "eligible" in keys or "scope" in keys
        ):
            out.append(obj)
        for value in obj.values():
            _walk_targets(value, out)
    elif isinstance(obj, list):
        for value in obj:
            _walk_targets(value, out)


def fetch_bugcrowd(engagement_id_or_url: str) -> ProgramPolicy:
    """Fetch engagement brief and scope from the Bugcrowd Hacker API.

    Requires HACKER_API_TOKEN and HACKER_API_URL. Token must include
    read:engagement_list scope.
    """
    token = _require("HACKER_API_TOKEN")
    base = _require("HACKER_API_URL").rstrip("/")
    value = engagement_id_or_url.strip().rstrip("/")
    engagement_id = value.split("/")[-1] if "/" in value else value
    headers = {"Authorization": token, "Accept": "application/json"}

    with httpx.Client(timeout=30, headers=headers) as c:
        er = c.get(f"{base}/v1/engagements/{engagement_id}")
        if er.status_code in (401, 403):
            raise ApiError("Bugcrowd authentication or token scope failed. Check HACKER_API_TOKEN and read:engagement_list.")
        er.raise_for_status()
        engagement = er.json()
        sr = c.get(f"{base}/v1/engagements/{engagement_id}/scope")
        sr.raise_for_status()
        scope = sr.json()

    attrs = engagement.get("data", {}).get("attributes", {})
    found: list[dict[str, Any]] = []
    _walk_targets(scope, found)

    in_scope, out_scope = [], []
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
