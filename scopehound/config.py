from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

CONFIG_DIR = Path(os.getenv("SCOPEHOUND_CONFIG_DIR", Path.home() / ".config" / "scopehound"))
ENV_FILE = CONFIG_DIR / ".env"
LOCAL_ENV = Path.cwd() / ".env"

KEYS = ("H1_USERNAME", "H1_TOKEN", "HACKER_API_TOKEN", "HACKER_API_URL")
MASKED = {"H1_TOKEN", "HACKER_API_TOKEN"}


def _parse_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            values[key] = value
    return values


def load_env() -> None:
    """Load local .env first, then the global config file.

    Existing environment variables always win.
    """
    for path in (LOCAL_ENV, ENV_FILE):
        for key, value in _parse_env(path).items():
            if key not in os.environ:
                os.environ[key] = value


def save_env(updates: dict[str, Optional[str]]) -> Path:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    current = _parse_env(ENV_FILE)
    for key, value in updates.items():
        if value is None:
            continue
        value = value.strip()
        if value:
            current[key] = value
        else:
            current.pop(key, None)

    lines = ["# ScopeHound credentials. Do not commit this file."]
    for key in KEYS:
        if key in current:
            lines.append(f'{key}="{current[key]}"')
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        ENV_FILE.chmod(0o600)
    except OSError:
        pass
    return ENV_FILE


def masked_values() -> dict[str, str]:
    values = _parse_env(ENV_FILE)
    result: dict[str, str] = {}
    for key in KEYS:
        value = values.get(key, "")
        if not value:
            result[key] = "not set"
        elif key in MASKED:
            result[key] = value[:10] + "..." if len(value) > 10 else "***"
        else:
            result[key] = value
    return result


def config_path() -> Path:
    return ENV_FILE
