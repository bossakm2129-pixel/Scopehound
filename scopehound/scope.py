from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from .models import Asset, AssetType, ProgramPolicy, ScopeDecision


def _host(target: str) -> str:
    value = target.strip()
    if "://" not in value:
        value = "http://" + value
    return (urlparse(value).hostname or "").lower().strip(".")


def _path(target: str) -> str:
    value = target.strip()
    if "://" not in value:
        value = "http://" + value
    return urlparse(value).path or "/"


def _matches(asset: Asset, host: str, path: str) -> bool:
    value = asset.value.lower().strip().rstrip(".")
    if asset.type == AssetType.WILDCARD:
        base = value[2:]
        return host.endswith("." + base) and host != base
    if asset.type == AssetType.DOMAIN:
        return host == value or host.endswith("." + value)
    if asset.type == AssetType.URL:
        parsed = urlparse(value if "://" in value else "http://" + value)
        if parsed.hostname and host != parsed.hostname.lower():
            return False
        base_path = parsed.path.rstrip("/") or "/"
        return path == base_path or path.startswith(base_path + "/") or base_path == "/"
    if asset.type == AssetType.CIDR:
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
    return False


def check_target(target: str, policy: ProgramPolicy) -> ScopeDecision:
    host = _host(target)
    path = _path(target)
    if not host:
        return ScopeDecision(target=target, allowed=False, reason="Could not parse a hostname.")

    for asset in policy.out_of_scope:
        if _matches(asset, host, path):
            return ScopeDecision(
                target=target,
                allowed=False,
                reason="Target matches an out-of-scope rule. Exclusions override inclusions.",
                matched_rule=asset.value,
            )

    for asset in policy.in_scope:
        if _matches(asset, host, path):
            if asset.type == AssetType.WILDCARD and host == asset.value[2:].lower():
                return ScopeDecision(
                    target=target,
                    allowed=False,
                    needs_review=True,
                    reason="Apex domain may or may not be covered by the wildcard. Verify manually.",
                    matched_rule=asset.value,
                )
            return ScopeDecision(
                target=target,
                allowed=True,
                reason="Target matches an in-scope asset.",
                matched_rule=asset.value,
            )

    return ScopeDecision(
        target=target,
        allowed=False,
        reason="No in-scope rule matched. Default deny.",
    )
