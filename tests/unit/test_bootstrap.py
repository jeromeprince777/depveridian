"""Bootstrap smoke tests for Depveridian packaging, config, and CLI."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from depveridian import APP_NAME, PACKAGE_NAME, __version__
from depveridian.cli import app
from depveridian.config import DepveridianSettings


def test_package_metadata() -> None:
    assert APP_NAME == "Depveridian"
    assert PACKAGE_NAME == "depveridian"
    assert __version__ == "0.1.0"


def test_default_settings() -> None:
    settings = DepveridianSettings()
    assert settings.pypi_base_url == "https://pypi.org"
    assert settings.npm_base_url == "https://registry.npmjs.org"
    assert settings.osv_base_url == "https://api.osv.dev"
    assert settings.offline is False
    assert settings.allow_custom_registries is False


def test_settings_from_env(tmp_path: Path) -> None:
    settings = DepveridianSettings.from_env(
        {
            "DEPVERIDIAN_OFFLINE": "true",
            "DEPVERIDIAN_CACHE_DIR": str(tmp_path / "cache"),
            "DEPVERIDIAN_CACHE_TTL_SECONDS": "120",
            "DEPVERIDIAN_MAX_CONCURRENCY": "4",
        }
    )
    assert settings.offline is True
    assert settings.cache_dir == tmp_path / "cache"
    assert settings.cache_ttl_seconds == 120
    assert settings.max_concurrency == 4


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://pypi.org",
        "https://127.0.0.1/simple",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/registry",
        "https://user:pass@pypi.org",
        "https://evil.example.com",
    ],
)
def test_settings_rejects_untrusted_or_ssrf_urls(bad_url: str) -> None:
    with pytest.raises(ValidationError):
        DepveridianSettings(pypi_base_url=bad_url)


def test_settings_allows_custom_https_registry_when_enabled() -> None:
    settings = DepveridianSettings(
        pypi_base_url="https://packages.internal.example/pypi",
        allow_custom_registries=True,
    )
    assert settings.pypi_base_url == "https://packages.internal.example/pypi"


def test_cli_version_and_help() -> None:
    runner = CliRunner()
    version_result = runner.invoke(app, ["--version"])
    assert version_result.exit_code == 0
    assert "Depveridian 0.1.0" in version_result.stdout

    help_result = runner.invoke(app, ["--help"])
    assert help_result.exit_code == 0
    assert "Trust your dependencies" in help_result.stdout
