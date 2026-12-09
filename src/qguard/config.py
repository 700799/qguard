"""Project configuration: ``[tool.qguard]`` in pyproject.toml, or a ``.qguard.toml`` file.

    [tool.qguard]
    exclude = ["tests/*", "vendor"]
    fail_on = "high"
    min_severity = "low"
    include_docs = false
    timeout = 8
    baseline = "qguard-baseline.json"

Command-line flags always win over the file.
"""

from __future__ import annotations

import os
from typing import Any, Optional

from .models import Severity

try:  # Python 3.11+
    import tomllib as _toml
except ModuleNotFoundError:  # pragma: no cover - exercised on 3.9 / 3.10
    try:
        import tomli as _toml  # type: ignore[no-redef]
    except ModuleNotFoundError:
        _toml = None  # type: ignore[assignment]

FILENAMES = (".qguard.toml", "pyproject.toml")
_SEVERITIES = [s.value for s in Severity]
_FORMATS = ["text", "md", "html", "json", "sarif", "cbom", "compliance"]

# key -> (type check, description)
SCHEMA = {
    "exclude": "list of glob strings",
    "include_docs": "boolean",
    "timeout": "positive number",
    "fail_on": "one of " + ", ".join(_SEVERITIES),
    "min_severity": "one of " + ", ".join(_SEVERITIES),
    "baseline": "path string",
    "format": "one of " + ", ".join(_FORMATS),
    "targets": "list of strings",
}


class ConfigError(ValueError):
    """The configuration file is malformed or holds an invalid value."""


def _validate(raw: dict, source: str) -> dict:
    unknown = sorted(set(raw) - set(SCHEMA))
    if unknown:
        raise ConfigError(
            f"{source}: unknown key(s) {', '.join(unknown)}; valid keys: {', '.join(sorted(SCHEMA))}")
    out: dict[str, Any] = {}

    def fail(key: str) -> None:
        raise ConfigError(f"{source}: `{key}` must be a {SCHEMA[key]} (got {raw[key]!r})")

    for key, value in raw.items():
        if key in ("exclude", "targets"):
            if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
                fail(key)
        elif key == "include_docs":
            if not isinstance(value, bool):
                fail(key)
        elif key == "timeout":
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                fail(key)
            value = float(value)
        elif key in ("fail_on", "min_severity"):
            if value not in _SEVERITIES:
                fail(key)
        elif key == "format":
            if value not in _FORMATS:
                fail(key)
        elif key == "baseline":
            if not isinstance(value, str) or not value:
                fail(key)
        out[key] = value
    return out


def _read(path: str) -> Optional[dict]:
    """The qguard table of one file, or None if the file has none."""
    if _toml is None:
        raise ConfigError("reading configuration on Python < 3.11 needs `pip install tomli`")
    try:
        with open(path, "rb") as fh:
            data = _toml.load(fh)
    except OSError as exc:
        raise ConfigError(f"{path}: {exc.strerror or exc}") from exc
    except Exception as exc:  # tomllib.TOMLDecodeError / tomli.TOMLDecodeError
        raise ConfigError(f"{path}: invalid TOML: {exc}") from exc
    if os.path.basename(path) == "pyproject.toml":
        table = data.get("tool", {}).get("qguard") if isinstance(data.get("tool"), dict) else None
    else:
        table = data.get("tool", {}).get("qguard", data) if isinstance(data, dict) else None
    if table is None:
        return None
    if not isinstance(table, dict):
        raise ConfigError(f"{path}: the qguard section must be a table")
    return _validate(table, path)


def find_config(start: str = ".") -> Optional[str]:
    """Nearest config file at or above ``start`` that has a qguard section."""
    here = os.path.abspath(start if os.path.isdir(start) else os.path.dirname(start) or ".")
    while True:
        for name in FILENAMES:
            candidate = os.path.join(here, name)
            if os.path.isfile(candidate):
                if name != "pyproject.toml":
                    return candidate
                try:
                    if _read(candidate) is not None:
                        return candidate
                except ConfigError:
                    return candidate  # surface the error when it is loaded
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent


def load_config(start: str = ".", path: Optional[str] = None) -> dict:
    """Load configuration. Returns ``{}`` when no file applies.

    The returned dict carries ``_source`` (the file used) and resolves
    ``baseline`` relative to that file.
    """
    explicit = path is not None
    path = path or find_config(start)
    if not path:
        return {}
    if explicit and not os.path.isfile(path):
        raise ConfigError(f"{path}: no such configuration file")
    table = _read(path)
    if table is None:
        if explicit:
            raise ConfigError(f"{path}: no [tool.qguard] section")
        return {}
    if "baseline" in table and not os.path.isabs(table["baseline"]):
        table["baseline"] = os.path.join(os.path.dirname(os.path.abspath(path)), table["baseline"])
    table["_source"] = path
    return table
