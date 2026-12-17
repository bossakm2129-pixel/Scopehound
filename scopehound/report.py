from __future__ import annotations

import json
from pathlib import Path

from .models import ProgramPolicy, TestCard
from .scope import check_target


def policy_to_markdown(policy: ProgramPolicy, cards: list[TestCard]) -> str:
    lines = [
        f"# Scope Analysis: {policy.name}",
        "",
        f"- Source: {policy.source_url}",
        f"- Fetched: {policy.fetched_at}",
        f"- Rate limit: {policy.rate_limit or 'Not stated'}",
        f"- Safe harbour: {policy.safe_harbour or 'Not detected'}",
        "",
        "> Verify every extracted rule against the live program page. This report is not legal advice.",
        "",
        "## Program overview",
        "",
        policy.description or "No description extracted.",
        "",
        "## In-scope assets",
        "",
    ]
    if policy.in_scope:
        lines += ["| Asset | Type |", "|---|---|"]
        for a in policy.in_scope:
            lines.append(f"| `{a.value}` | {a.type.value} |")
    else:
        lines.append("No in-scope assets detected. Use manual paste mode.")

    lines += ["", "## Out-of-scope assets", ""]
    if policy.out_of_scope:
        lines += ["| Asset | Type |", "|---|---|"]
        for a in policy.out_of_scope:
            lines.append(f"| `{a.value}` | {a.type.value} |")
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
            lines += [f"- {item}" for item in items]
        else:
            lines.append("- Not detected; verify manually.")
        lines.append("")

    lines += ["## Recommended test plan", ""]
    if cards:
        for card in cards:
            lines += [
                f"### {card.test_id}: {card.category}",
                "",
                f"- Asset: `{card.asset}`",
                f"- Skill: {card.skill_level}",
                f"- Risk: {card.risk_level}",
                f"- Objective: {card.objective}",
                f"- Tools: {', '.join(card.tools)}",
                f"- Stop condition: {card.stop_condition}",
                f"- Policy note: {card.policy_note}",
                "",
            ]
    else:
        lines.append("No in-scope asset was detected, so no test cards were generated.")

    lines += [
        "## Submission checklist",
        "",
        "- Verify the finding manually.",
        "- Use the minimum evidence required; redact customer data.",
        "- Check for duplicates.",
        "- Explain impact and remediation.",
        "- Confirm the asset is still in scope before submitting.",
        "",
    ]
    return "\n".join(lines)


def write_outputs(policy: ProgramPolicy, cards: list[TestCard], out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(policy_to_markdown(policy, cards), encoding="utf-8")
    json_path = out.with_suffix(".json")
    json_path.write_text(json.dumps({
        "policy": policy.model_dump(mode="json"),
        "test_cards": [c.model_dump(mode="json") for c in cards],
    }, indent=2), encoding="utf-8")


def scope_table(policy: ProgramPolicy, targets: list[str]) -> str:
    lines = ["| Target | Allowed | Reason |", "|---|---|---|"]
    for target in targets:
        d = check_target(target, policy)
        lines.append(f"| `{target}` | {'Yes' if d.allowed else 'No'} | {d.reason} |")
    return "\n".join(lines)
