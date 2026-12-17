from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import httpx
import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from .adapters import ApiError, fetch_bugcrowd, fetch_hackerone
from .config import config_path, load_env, masked_values, save_env
from .fetch import fetch_html
from .models import ProgramPolicy
from .parser import parse_html
from .planner import build_test_cards
from .report import policy_to_markdown, scope_table, write_outputs
from .scope import check_target

app = typer.Typer(help="Scope-aware bug bounty program analyzer. It never sends traffic to targets.")
config_app = typer.Typer(help="Manage API credentials and local configuration.")
app.add_typer(config_app, name="config")
console = Console()
err_console = Console(stderr=True)


@app.callback()
def main() -> None:
    """Load credentials from .env and the ScopeHound config file."""
    load_env()


def _fail(message: str) -> None:
    err_console.print(f"[red]Error:[/red] {message}")
    raise typer.Exit(1)


def _md_path(path: Path) -> Path:
    return path.with_suffix(".md") if path.suffix == "" else path


def _load_policy(path: Path) -> ProgramPolicy:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "policy" in data:
            data = data["policy"]
        return ProgramPolicy.model_validate(data)
    except FileNotFoundError:
        _fail(f"Policy file not found: {path}. Run 'scopehound fetch', 'h1' or 'bugcrowd' first.")
    except json.JSONDecodeError:
        _fail(f"{path} is not valid JSON.")
    except ValidationError:
        _fail(f"{path} does not look like a ScopeHound policy file.")
    raise typer.Exit(1)


def _fetch_policy_from_url(url: str) -> ProgramPolicy:
    try:
        html = fetch_html(url)
        return parse_html(html, url)
    except (RuntimeError, ValueError) as exc:
        _fail(str(exc))
    except httpx.HTTPStatusError as exc:
        _fail(f"The server returned HTTP {exc.response.status_code}.")
    except httpx.HTTPError as exc:
        _fail(f"Network error: {type(exc).__name__}")
    raise typer.Exit(1)


def _finish(policy: ProgramPolicy, out: Path) -> None:
    out = _md_path(out)
    cards = build_test_cards(policy)
    write_outputs(policy, cards, out)
    console.print(f"Wrote [bold]{out}[/bold] and {out.with_suffix('.json')}")
    console.print(
        f"Program: {policy.name} | Assets: {len(policy.in_scope)} in scope, "
        f"{len(policy.out_of_scope)} out of scope | Test cards: {len(cards)}"
    )
    console.print(
        "[yellow]Verify scope, exclusions and allowed testing methods manually "
        "on the official program page before any testing.[/yellow]"
    )


@config_app.command("set")
def config_set(
    h1_username: Optional[str] = typer.Option(None, "--h1-username", help="HackerOne API username"),
    h1_token: bool = typer.Option(False, "--h1-token", help="Prompt for HackerOne token (hidden input)"),
    bugcrowd_token: bool = typer.Option(False, "--bugcrowd-token", help="Prompt for Bugcrowd token (hidden input)"),
    bugcrowd_url: Optional[str] = typer.Option(None, "--bugcrowd-url", help="Bugcrowd API base URL (https only)"),
):
    """Save API credentials to a local config file. Tokens are asked via hidden prompt."""
    if bugcrowd_url and not bugcrowd_url.strip().lower().startswith("https://"):
        _fail("Bugcrowd URL must start with https://")

    updates: dict[str, Optional[str]] = {
        "H1_USERNAME": h1_username,
        "HACKER_API_URL": bugcrowd_url,
    }
    if h1_token:
        updates["H1_TOKEN"] = typer.prompt("HackerOne token", hide_input=True)
    if bugcrowd_token:
        updates["HACKER_API_TOKEN"] = typer.prompt("Bugcrowd token", hide_input=True)

    if not any(v for v in updates.values()):
        _fail("Nothing to save. Use --h1-username, --h1-token, --bugcrowd-token or --bugcrowd-url.")

    path = save_env(updates)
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
def config_clear(yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation")):
    """Remove the saved config file."""
    path = config_path()
    if not path.exists():
        console.print("No config file found.")
        return
    if not yes:
        typer.confirm("Delete saved credentials?", abort=True)
    path.unlink()
    console.print(f"Removed {path}")


@app.command()
def fetch(url: str, out: Path = typer.Option(Path("policy.json"), "--out", "-o")):
    """Fetch a public program page and save structured policy JSON."""
    policy = _fetch_policy_from_url(url)
    out.write_text(policy.model_dump_json(indent=2), encoding="utf-8")
    console.print(
        f"Saved {len(policy.in_scope)} in-scope and {len(policy.out_of_scope)} "
        f"out-of-scope assets to {out}"
    )


@app.command()
def analyze(url: str, out: Path = typer.Option(Path("report.md"), "--out", "-o")):
    """Fetch, analyze and write a Markdown report plus JSON output."""
    policy = _fetch_policy_from_url(url)
    _finish(policy, out)


@app.command()
def h1(handle_or_url: str, out: Path = typer.Option(Path("report.md"), "--out", "-o")):
    """Analyze a HackerOne program using saved or environment credentials."""
    try:
        policy = fetch_hackerone(handle_or_url)
    except ApiError as exc:
        _fail(str(exc))
    _finish(policy, out)


@app.command()
def bugcrowd(engagement_id_or_url: str, out: Path = typer.Option(Path("report.md"), "--out", "-o")):
    """Analyze a Bugcrowd engagement (experimental) using saved or environment credentials."""
    try:
        policy = fetch_bugcrowd(engagement_id_or_url)
    except ApiError as exc:
        _fail(str(exc))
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
def plan(
    policy: Path = typer.Option(Path("policy.json"), "--policy", "-p"),
    out: Path = typer.Option(Path("test-plan.md"), "--out", "-o"),
):
    """Generate a manual test plan from saved policy JSON."""
    p = _load_policy(policy)
    cards = build_test_cards(p)
    out = _md_path(out)
    out.write_text(policy_to_markdown(p, cards), encoding="utf-8")
    console.print(f"Wrote {len(cards)} test cards to {out}")


@app.command()
def compare(
    policy: Path = typer.Option(Path("policy.json"), "--policy", "-p"),
    targets: str = typer.Option(..., "--targets", help="Comma-separated targets"),
):
    """Check several targets at once."""
    p = _load_policy(policy)
    items = [t.strip() for t in targets.split(",") if t.strip()]
    if not items:
        _fail("No targets given. Example: --targets a.example.com,b.example.com")
    console.print(scope_table(p, items))


if __name__ == "__main__":
    app()
