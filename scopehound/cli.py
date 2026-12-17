from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from .config import config_path, load_env, masked_values, save_env
from .adapters import fetch_bugcrowd, fetch_hackerone
from .fetch import fetch_html
from .models import ProgramPolicy
from .parser import parse_html
from .planner import build_test_cards
from .report import policy_to_markdown, scope_table, write_outputs
from .scope import check_target

app = typer.Typer(help="Scope-aware bug bounty program analyzer.")
config_app = typer.Typer(help="Manage API credentials and local configuration.")
app.add_typer(config_app, name="config")
console = Console()


@app.callback()
def main() -> None:
    """Load credentials from .env and the ScopeHound config file."""
    load_env()


def _load_policy(path: Path) -> ProgramPolicy:
    data = json.loads(path.read_text(encoding="utf-8"))
    if "policy" in data:
        data = data["policy"]
    return ProgramPolicy.model_validate(data)


def _finish(policy: ProgramPolicy, out: Path) -> None:
    cards = build_test_cards(policy)
    write_outputs(policy, cards, out)
    console.print(f"Wrote [bold]{out}[/bold] and {out.with_suffix('.json')}")
    console.print(f"Program: {policy.name} | Assets: {len(policy.in_scope)} in scope, {len(policy.out_of_scope)} out of scope | Test cards: {len(cards)}")


@config_app.command("set")
def config_set(
    h1_username: Optional[str] = typer.Option(None, "--h1-username", help="HackerOne token identifier"),
    h1_token: Optional[str] = typer.Option(None, "--h1-token", help="HackerOne token value"),
    hacker_api_token: Optional[str] = typer.Option(None, "--bugcrowd-token", help="Bugcrowd Hacker API token"),
    hacker_api_url: Optional[str] = typer.Option(None, "--bugcrowd-url", help="Bugcrowd API base URL"),
):
    """Save API credentials to a local config file with 0600 permissions."""
    path = save_env({
        "H1_USERNAME": h1_username,
        "H1_TOKEN": h1_token,
        "HACKER_API_TOKEN": hacker_api_token,
        "HACKER_API_URL": hacker_api_url,
    })
    console.print(f"Saved credentials to [bold]{path}[/bold]")


@config_app.command("show")
def config_show():
    """Show configured keys with secrets masked."""
    table = Table(title="ScopeHound configuration")
    table.add_column("Key")
    table.add_column("Value")
    for key, value in masked_values().items():
        table.add_row(key, value)
    console.print(table)


@config_app.command("path")
def config_path_cmd():
    """Print the config file location."""
    console.print(str(config_path()))


@config_app.command("clear")
def config_clear():
    """Remove the saved config file."""
    path = config_path()
    if path.exists():
        path.unlink()
        console.print(f"Removed {path}")
    else:
        console.print("No config file found.")


@app.command()
def fetch(url: str, out: Path = typer.Option(Path("policy.json"), "--out", "-o")):
    """Fetch a public program page and save structured policy JSON."""
    html = fetch_html(url)
    policy = parse_html(html, url)
    out.write_text(policy.model_dump_json(indent=2), encoding="utf-8")
    console.print(f"Saved {len(policy.in_scope)} in-scope and {len(policy.out_of_scope)} out-of-scope assets to {out}")


@app.command()
def analyze(url: str, out: Path = typer.Option(Path("report.md"), "--out", "-o")):
    """Fetch, analyze and write a Markdown report plus JSON output."""
    html = fetch_html(url)
    policy = parse_html(html, url)
    _finish(policy, out)


@app.command()
def h1(handle_or_url: str, out: Path = typer.Option(Path("report.md"), "--out", "-o")):
    """Analyze a HackerOne program using saved or environment credentials."""
    policy = fetch_hackerone(handle_or_url)
    _finish(policy, out)


@app.command()
def bugcrowd(engagement_id_or_url: str, out: Path = typer.Option(Path("report.md"), "--out", "-o")):
    """Analyze a Bugcrowd engagement using saved or environment credentials."""
    policy = fetch_bugcrowd(engagement_id_or_url)
    _finish(policy, out)


@app.command()
def check(target: str, policy: Path = typer.Option(Path("policy.json"), "--policy", "-p")):
    """Check whether a target is in scope."""
    p = _load_policy(policy)
    decision = check_target(target, p)
    table = Table(title="Scope decision")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Target", target)
    table.add_row("Allowed", "Yes" if decision.allowed else "No")
    table.add_row("Needs review", "Yes" if decision.needs_review else "No")
    table.add_row("Reason", decision.reason)
    table.add_row("Matched rule", decision.matched_rule or "-")
    console.print(table)


@app.command()
def plan(policy: Path = typer.Option(Path("policy.json"), "--policy", "-p"), out: Path = typer.Option(Path("test-plan.md"), "--out", "-o")):
    """Generate a manual test plan from saved policy JSON."""
    p = _load_policy(policy)
    cards = build_test_cards(p)
    out.write_text(policy_to_markdown(p, cards), encoding="utf-8")
    console.print(f"Wrote {len(cards)} test cards to {out}")


@app.command()
def compare(policy: Path = typer.Option(Path("policy.json"), "--policy", "-p"), targets: str = typer.Option(..., "--targets", help="Comma-separated targets")):
    """Check several targets at once."""
    p = _load_policy(policy)
    items = [t.strip() for t in targets.split(",") if t.strip()]
    console.print(scope_table(p, items))


if __name__ == "__main__":
    app()
