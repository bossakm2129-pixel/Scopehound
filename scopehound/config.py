from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Optional

KEYS = ("H1_USERNAME", "H1_TOKEN", "HACKER_API_TOKEN", "HACKER_API_URL")
MASKED = {"H1_TOKEN", "HACKER_API_TOKEN"}

CONFIG_DIR = Path(os.getenv("SCOPEHOUND_CONFIG_DIR", Path.home() / ".config" / "scopehound"))
ENV_FILE = CONFIG_DIR / ".env"


def _local_env() -> Path:
    return Path.cwd() / ".env"


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        inner = value[1:-1]
        out: list[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner) and inner[i + 1] in ('\\', '"'):
                out.append(inner[i + 1])
                i += 2
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    if len(value) >= 2 and value[0] == value[-1] == "'":
        return value[1:-1]
    return value


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _parse_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return values
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, value = line.split("=", 1)
        key = key.strip()
        if key:
            values[key] = _unquote(value)
    return values


def load_env() -> None:
    """Load local .env first, then the global config file.

    Existing environment variables always win. Only known keys are loaded.
    """
    for path in (_local_env(), ENV_FILE):
        for key, value in _parse_env(path).items():
            if key in KEYS and value and key not in os.environ:
                os.environ[key] = value


def _validate(key: str, value: str) -> None:
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError(f"{key} must not contain line breaks or null characters.")
    if key == "HACKER_API_URL" and not value.lower().startswith("https://"):
        raise ValueError("HACKER_API_URL must start with https://")


def save_env(updates: dict[str, Optional[str]]) -> Path:
    """Merge updates into the global config file.

    None means leave unchanged. An empty string removes the key.
    """
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    current = _parse_env(ENV_FILE)
    for key, value in updates.items():
        if key not in KEYS or value is None:
            continue
        value = value.strip()
        if value:
            _validate(key, value)
            current[key] = value
        else:
            current.pop(key, None)

    lines = ["# ScopeHound credentials. Do not commit this file."]
    for key in KEYS:
        if key in current:
            lines.append(f"{key}={_quote(current[key])}")
    content = "\n".join(lines) + "\n"

    fd, tmp_name = tempfile.mkstemp(dir=CONFIG_DIR, prefix=".env.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, ENV_FILE)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return ENV_FILE


def masked_values() -> dict[str, str]:
    values = _parse_env(ENV_FILE)
    result: dict[str, str] = {}
    for key in KEYS:
        value = values.get(key, "")
        if not value:
            result[key] = "not set"
        elif key in MASKED:
            result[key] = value[:4] + "..." if len(value) > 8 else "***"
        else:
            result[key] = value
    return result


def config_path() -> Path:
    return ENV_FILE
