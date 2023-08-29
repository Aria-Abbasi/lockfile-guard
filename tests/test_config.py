"""Policy configuration parsing and validation."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from lockfile_guard.config import (
    ConfigError,
    default_config,
    load_config,
    parse_config,
    render_default_config,
)


def test_default_policy_denies_copyleft() -> None:
    config = default_config()
    assert "GPL-3.0-only" in config.license.deny
    assert "AGPL-3.0-only" in config.license.deny
    assert "SSPL-1.0" in config.license.deny
    assert config.license.unknown == "flag"
    assert config.fail_on == "high"


def test_custom_allow_and_deny_are_normalised() -> None:
    config = parse_config(
        {
            "license": {
                "allow": ["mit", "apache-2.0"],
                "deny": ["gpl-3.0-only"],
                "unknown": "deny",
            },
            "scan": {"fail_on": "critical"},
        }
    )
    assert "MIT" in config.license.allow
    assert "Apache-2.0" in config.license.allow
    assert config.license.unknown == "deny"
    assert config.fail_on == "critical"


def test_unknown_keys_are_rejected() -> None:
    with pytest.raises(ConfigError):
        parse_config({"licence": {"allow": ["MIT"]}})
    with pytest.raises(ConfigError):
        parse_config({"license": {"allowed": ["MIT"]}})


def test_invalid_fail_on_is_rejected() -> None:
    with pytest.raises(ConfigError):
        parse_config({"fail_on": "blocker"})


def test_invalid_unknown_policy_is_rejected() -> None:
    with pytest.raises(ConfigError):
        parse_config({"license": {"unknown": "explode"}})


def test_exception_requires_reason() -> None:
    with pytest.raises(ConfigError):
        parse_config({"license": {"exceptions": [{"package": "foo"}]}})


def test_default_template_round_trips() -> None:
    text = render_default_config()
    config = parse_config(tomllib.loads(text))
    assert config.license.deny == default_config().license.deny


def test_load_config_from_file(tmp_path: Path) -> None:
    target = tmp_path / ".lockfile-guard.toml"
    target.write_text(
        '[scan]\nfail_on = "moderate"\n\n[license]\nallow = ["MIT"]\nunknown = "allow"\n',
        encoding="utf-8",
    )
    config = load_config(target, environ={})
    assert config.fail_on == "moderate"
    assert config.license.allow == frozenset({"MIT"})
    assert config.source == target


def test_missing_explicit_config_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.toml", environ={})
