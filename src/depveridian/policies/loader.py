"""Safe YAML policy loader using yaml.safe_load exclusively."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from depveridian.policies.models import PolicyConfig


class PolicyConfigError(ValueError):
    """Raised when depveridian.yaml is invalid or unreadable."""


def load_default_policy() -> PolicyConfig:
    """Return the built-in default security policy."""
    return PolicyConfig()


def load_policy_from_text(yaml_text: str) -> PolicyConfig:
    """Parse and validate a YAML policy document via yaml.safe_load."""
    try:
        raw = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise PolicyConfigError(f"Invalid YAML syntax in policy: {exc}") from exc

    if raw is None:
        return PolicyConfig()
    if not isinstance(raw, dict):
        raise PolicyConfigError("Policy YAML root must be a mapping/object")

    try:
        return PolicyConfig.model_validate(raw)
    except ValidationError as exc:
        raise PolicyConfigError(f"Policy schema validation failed: {exc}") from exc


def load_policy_file(path: Path) -> PolicyConfig:
    """Load and validate a YAML policy file from disk."""
    if not path.exists():
        raise PolicyConfigError(f"Policy file does not exist: {path}")
    if not path.is_file():
        raise PolicyConfigError(f"Policy path is not a file: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyConfigError(f"Unable to read policy file {path}: {exc}") from exc
    return load_policy_from_text(text)
