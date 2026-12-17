from __future__ import annotations

import ipaddress
import posixpath
from typing import Optional
from urllib.parse import unquote, urlparse

from .models import Asset, ProgramPolicy, ScopeDecision


def _parse(target: str):
    value = target.strip()
    if "://" not in value:
        value = "http://" + value
    try:
        return urlparse(value)
    except ValueError:
        return None


def _host(target: str) -> str:
    parsed = _parse(target)
    if parsed is None:
        return ""
    try:
        host = (parsed.hostname or "").lower().strip(".")
    except ValueError:
        return ""
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return host


def _norm_path(path: str) -> str:
    path = unquote(path or "/").lower()
    path = posixpath.normpath("/" + path)
    return "/" + "/".join(p for p in path.split("/") if p)


def _path(target: str) -> str:
    parsed = _parse(target)
    return _norm_path(parsed.path if parsed else "/")


def _host_match(pattern: str, host: str) -> Optional[str]:
    """Return exact, subdomain, deep, child, apex or None."""
    if pattern.startswith("*."):
        base = pattern[2:]
        if not base or "*" in base:
            return None
        if host == base:
            return "apex"
        if host.endswith("." + base):
            prefix = host[: -(len(base) + 1)]
            return "subdomain" if "." not in prefix else "deep"
        return None
    if "*" in pattern:
        return None
    if host == pattern:
        return "exact"
    if host.endswith("." + pattern):
        return "child"
    return None


def _match(asset: Asset, host: str, path: str) -> Optional[str]:
    value = asset.value.lower().strip().rstrip(".")
    if not value or any(ch.isspace() for ch in value):
        return None

    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        network = None
    if network is not None:
        try:
            return "exact" if ipaddress.ip_address(host) in network else None
        except ValueError:
            return None

    if "/" in value:
        parsed = _parse(value)
        if parsed is None:
            return None
        try:
            pattern = (parsed.hostname or "").lower().strip(".")
        except ValueError:
            return None
        if not pattern:
            return None
        kind = _host_match(pattern, host)
        if kind is None:
            return None
        base_path = _norm_path(parsed.path.rstrip("*"))
        if base_path == "/" or path == base_path or path.startswith(base_path + "/"):
            return kind
        return None

    return _host_match(value, host)


def check_target(target: str, policy: ProgramPolicy) -> ScopeDecision:
    host = _host(target)
    path = _path(target)
    if not host:
        return ScopeDecision(target=target, allowed=False, reason="Could not parse a hostname.")

    for asset in policy.out_of_scope:
        if _match(asset, host, path) is not None:
            return ScopeDecision(
                target=target,
                allowed=False,
                reason="Target matches an out-of-scope rule. Exclusions override inclusions.",
                matched_rule=asset.value,
            )

    review_rule: Optional[str] = None
    review_reason = ""
    for asset in policy.in_scope:
        kind = _match(asset, host, path)
        if kind in ("exact", "subdomain"):
            return ScopeDecision(
                target=target,
                allowed=True,
                reason="Target matches an in-scope asset.",
                matched_rule=asset.value,
            )
        if kind and review_rule is None:
            review_rule = asset.value
            review_reason = {
                "apex": "Apex domain may or may not be covered by the wildcard. Verify manually.",
                "deep": "Multi-level subdomain; programs differ on whether wildcards cover it. Verify manually.",
                "child": "Subdomain of a listed domain; the program may list only the exact host. Verify manually.",
            }[kind]

    if review_rule is not None:
        return ScopeDecision(
            target=target,
            allowed=False,
            needs_review=True,
            reason=review_reason,
            matched_rule=review_rule,
        )

    return ScopeDecision(
        target=target,
        allowed=False,
        reason="No in-scope rule matched. Default deny.",
    )
