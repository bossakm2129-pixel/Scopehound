from __future__ import annotations

import html
import json
import re
from pathlib import Path

from .models import AssetType, ProgramPolicy, TestCard
from .scope import check_target


def _text(value: object) -> str:
    """Escape untrusted text for use in Markdown prose or table cells."""
    s = html.escape(str(value if value is not None else ""), quote=False)
    s = re.sub(r"\s+", " ", s).strip()
    return re.sub(r"([\\`\[\]|*_])", r"\\\1", s)


def _code(value: object, table: bool = False) -> str:
    """Render untrusted text as a safe inline code span."""
    s = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    out = f"{fence}{pad}{s}{pad}{fence}"
    return out.replace("|", "\\|") if table else out


def _warnings(policy: ProgramPolicy) -> list[str]:
    warnings: list[str] = []
    if not policy.in_scope:
        warnings.append("No in-scope assets were extracted. Do not assume anything is in scope.")
    if not policy.out_of_scope:
        warnings.append("No out-of-scope assets were extracted. This does not mean none exist.")
    if not policy.excluded_findings:
        warnings.append("No excluded finding types were extracted. Read the exclusions on the live policy.")
    if not policy.prohibited_methods:
        warnings.append("No prohibited methods were detected. Absence of a rule is not permission.")
    unknown = [a for a in policy.in_scope if a.type == AssetType.UNKNOWN]
    if unknown:
        warnings.append(
            f"{len(unknown)} in-scope asset(s) have an unknown type and are never auto-approved by the scope checker."
        )
    return warnings


def _asset_table(assets) -> list[str]:
    rows = ["| Asset | Type |", "|---|---|"]
    for a in assets:
        rows.append(f"| {_code(a.value, table=True)} | {_text(a.type.value)} |")
    return rows


def policy_to_markdown(policy: ProgramPolicy, cards: list[TestCard]) -> str:
    lines = [
        f"# Scope Analysis: {_text(policy.name)}",
        "",
        f"- Source: {_code(policy.source_url)}",
        f"- Fetched: {_text(policy.fetched_at)}",
        f"- Rate limit: {_text(policy.rate_limit) if policy.rate_limit else 'Not stated'}",
        f"- Safe harbour: {_text(policy.safe_harbour) if policy.safe_harbour else 'Not detected'}",
        "",
        "> Verify every extracted rule against the live program page. This report is not legal advice.",
        "> This file contains program policy text. If the program is private, do not publish or share it.",
        "",
        "## Parsing warnings",
        "",
    ]
    warnings = _warnings(policy)
    lines += [f"- {w}" for w in warnings] if warnings else ["- None. Still verify manually."]

    lines += ["", "## Program overview", "", _text(policy.description) or "No description extracted.", "", "## In-scope assets", ""]
    if policy.in_scope:
        lines += _asset_table(policy.in_scope)
    else:
        lines.append("No in-scope assets detected. Use manual paste mode.")

    lines += ["", "## Out-of-scope assets", ""]
    if policy.out_of_scope:
        lines += _asset_table(policy.out_of_scope)
    else:
        lines.append("No explicit exclusions detected.")

    lines += ["", "## Rules and exclusions", ""]
    for label, items in [
        ("Allowed methods", policy.allowed_methods),
        ("Conditional methods", policy.conditional_methods),
        ("Prohibited methods", policy.prohibited_methods),
        ("Excluded findings", policy.excluded_findings),
    ]:
        lines.append(f"### {label}")
        if items:
            lines += [f"- {_text(item)}" for item in items]
        else:
            lines.append("- Not detected; verify manually.")
        lines.append("")

    lines += ["## Recommended test plan", ""]
    if cards:
        by_asset: dict[str, list[TestCard]] = {}
        for card in cards:
            by_asset.setdefault(card.asset, []).append(card)
        for asset_value, group in by_asset.items():
            lines += [f"### Asset: {_code(asset_value)}", ""]
            for card in group:
                lines += [
                    f"#### {_text(card.test_id)}: {_text(card.category)}",
                    "",
                    f"- Skill: {_text(card.skill_level)}",
                    f"- Risk: {_text(card.risk_level)}",
                    f"- Objective: {_text(card.objective)}",
                    f"- Tools: {_text(', '.join(card.tools))}",
                    f"- Evidence: {_text('; '.join(card.evidence))}",
                    f"- Stop condition: {_text(card.stop_condition)}",
                    f"- Policy note: {_text(card.policy_note)}",
                    "",
                ]
    else:
        lines.append("No in-scope asset was detected, so no test cards were generated.")
        lines.append("")

    lines += [
        "## Submission checklist",
        "",
        "- Confirm the testing method was allowed by the live policy.",
        "- Verify the finding manually.",
        "- Use the minimum evidence required; redact customer data and tokens.",
        "- Check for duplicates.",
        "- Explain impact and remediation.",
        "- Confirm the asset is still in scope before submitting.",
        "",
    ]
    return "\n".join(lines)


def write_outputs(policy: ProgramPolicy, cards: list[TestCard], out: Path) -> None:
    json_path = out.with_suffix(".json")
    if json_path == out:
        raise ValueError("Use a .md output path; the .json file is created next to it automatically.")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(policy_to_markdown(policy, cards), encoding="utf-8")
    json_path.write_text(
        json.dumps(
            {
                "policy": policy.model_dump(mode="json"),
                "test_cards": [c.model_dump(mode="json") for c in cards],
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def scope_table(policy: ProgramPolicy, targets: list[str]) -> str:
    lines = [
        "| Target | Allowed | Needs review | Reason | Matched rule |",
        "|---|---|---|---|---|",
    ]
    for target in targets:
        d = check_target(target, policy)
        rule = _code(d.matched_rule, table=True) if d.matched_rule else "-"
        lines.append(
            f"| {_code(target, table=True)} | {'Yes' if d.allowed else 'No'} | "
            f"{'Yes' if d.needs_review else 'No'} | {_text(d.reason)} | {rule} |"
        )
    return "\n".join(lines)
