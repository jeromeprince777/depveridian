"""Unit tests for Python and JavaScript/TypeScript dependency parsers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from depveridian.parsers import (
    discover_manifests,
    parse_manifest_file,
    parse_package_json_file,
    parse_package_lock_file,
    parse_pyproject_file,
    parse_requirements_file,
    parse_target,
    parse_uv_lock_file,
)
from depveridian.schemas import DependencySourceKind, Ecosystem


def test_parse_requirements_txt_features_and_traversal_guard(tmp_path: Path) -> None:
    nested = tmp_path / "requirements-base.txt"
    nested.write_text("httpx>=0.27.0 # inline comment\n", encoding="utf-8")

    req_file = tmp_path / "requirements.txt"
    req_file.write_text(
        "\n".join(
            [
                "# Top comment",
                "-r requirements-base.txt",
                "-r ../outside-secret.txt",
                "PyYAML==6.0.2 --hash=sha256:abcd",
                "uvicorn[standard]>=0.30.0; python_version >= '3.12'",
                "-e ./local-pkg",
                "git+https://github.com/org/private-lib.git#egg=private-lib",
                "requests==2.32.3 \\",
                "  --hash=sha256:1234",
            ]
        ),
        encoding="utf-8",
    )

    inv = parse_requirements_file(req_file, root=tmp_path)
    by_name = {r.normalized_name: r for r in inv.records}

    assert "httpx" in by_name
    assert by_name["pyyaml"].resolved_version == "6.0.2"
    assert by_name["pyyaml"].location is not None
    assert by_name["pyyaml"].location.line == 4
    assert by_name["uvicorn"].extras == ["standard"]
    assert by_name["uvicorn"].platform_markers is not None
    assert by_name["local-pkg"].source_kind is DependencySourceKind.EDITABLE
    assert by_name["private-lib"].source_kind is DependencySourceKind.GIT
    assert by_name["requests"].resolved_version == "2.32.3"
    assert any("outside-secret.txt" in entry for entry in inv.unparsed_entries)


def test_parse_requirements_private_index(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(
        "--index-url https://artifacts.internal.example/simple\ninternal-sdk==1.0.0\n",
        encoding="utf-8",
    )
    inv = parse_requirements_file(req, root=tmp_path)
    assert len(inv.records) == 1
    assert inv.records[0].source_kind is DependencySourceKind.PRIVATE_REGISTRY
    assert inv.records[0].registry_source == "https://artifacts.internal.example/simple"


def test_parse_pyproject_pep621_pep735_and_uv_sources(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        """
[project]
name = "sample"
version = "0.1.0"
dependencies = [
  "pydantic>=2.8.0",
  "local-core>=0.1.0",
]

[project.optional-dependencies]
dev = ["pytest>=8.0"]

[dependency-groups]
lint = ["ruff>=0.6"]
ci = [{ include-group = "lint" }, "pyright>=1.1"]

[tool.uv.sources]
local-core = { workspace = true }
""",
        encoding="utf-8",
    )

    inv = parse_pyproject_file(pyproject, root=tmp_path)
    by_name = {(r.normalized_name, r.dependency_group): r for r in inv.records}

    assert by_name[("pydantic", "default")].source_kind is DependencySourceKind.REGISTRY
    assert by_name[("local-core", "default")].source_kind is DependencySourceKind.WORKSPACE
    assert by_name[("pytest", "dev")].is_optional is True
    assert ("ruff", "ci") in by_name
    assert ("pyright", "ci") in by_name


def test_parse_uv_lock_direct_and_transitive(tmp_path: Path) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        """
version = 1

[[package]]
name = "my-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "httpx" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "httpx"
version = "0.28.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "httpcore"
version = "1.0.9"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.3.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "custom-git"
version = "0.2.0"
source = { git = "https://github.com/org/custom.git" }
""",
        encoding="utf-8",
    )

    inv = parse_uv_lock_file(uv_lock, root=tmp_path)
    by_name = {r.normalized_name: r for r in inv.records}

    assert "my-app" not in by_name
    assert by_name["httpx"].is_direct is True
    assert by_name["httpx"].resolved_version == "0.28.1"
    assert by_name["httpcore"].is_direct is False
    assert by_name["pytest"].dependency_group == "dev"
    assert by_name["custom-git"].source_kind is DependencySourceKind.GIT


def test_parse_package_json_and_package_lock(tmp_path: Path) -> None:
    pkg_json = tmp_path / "package.json"
    pkg_json.write_text(
        json.dumps(
            {
                "name": "web-app",
                "dependencies": {
                    "express": "^4.21.0",
                    "@types/node": "22.10.1",
                    "shared-ui": "workspace:*",
                },
                "devDependencies": {"vitest": "^2.0.0"},
                "peerDependencies": {"react": "^18.0.0"},
                "peerDependenciesMeta": {"react": {"optional": True}},
                "optionalDependencies": {"local-addon": "file:./addon"},
            }
        ),
        encoding="utf-8",
    )

    inv_json = parse_package_json_file(pkg_json, root=tmp_path)
    by_name = {r.normalized_name: r for r in inv_json.records}
    assert by_name["express"].ecosystem is Ecosystem.NPM
    assert by_name["express"].resolved_version is None
    assert by_name["@types/node"].resolved_version == "22.10.1"
    assert by_name["shared-ui"].source_kind is DependencySourceKind.WORKSPACE
    assert by_name["react"].is_optional is True
    assert by_name["local-addon"].source_kind is DependencySourceKind.LOCAL_PATH

    pkg_lock = tmp_path / "package-lock.json"
    pkg_lock.write_text(
        json.dumps(
            {
                "name": "web-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {
                        "dependencies": {"express": "^4.21.0"},
                        "devDependencies": {"vitest": "^2.0.0"},
                    },
                    "node_modules/express": {
                        "version": "4.21.2",
                        "resolved": "https://registry.npmjs.org/express/-/express-4.21.2.tgz",
                    },
                    "node_modules/express/node_modules/ms": {
                        "version": "2.1.3",
                        "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
                    },
                    "node_modules/vitest": {"version": "2.1.8", "dev": True},
                    "node_modules/shared-ui": {"link": True, "resolved": "packages/shared-ui"},
                },
            }
        ),
        encoding="utf-8",
    )

    inv_lock = parse_package_lock_file(pkg_lock, root=tmp_path)
    lock_by_name = {r.normalized_name: r for r in inv_lock.records}
    assert lock_by_name["express"].is_direct is True
    assert lock_by_name["express"].resolved_version == "4.21.2"
    assert lock_by_name["ms"].is_direct is False
    assert lock_by_name["vitest"].dependency_group == "dev"
    assert lock_by_name["shared-ui"].source_kind is DependencySourceKind.WORKSPACE


def test_discovery_ignores_node_modules_and_blocks_traversal(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    ignored = tmp_path / "node_modules" / "foo"
    ignored.mkdir(parents=True)
    (ignored / "package.json").write_text('{"name":"foo"}', encoding="utf-8")

    manifests = discover_manifests(tmp_path)
    assert [m.name for m in manifests] == ["requirements.txt"]

    full = parse_target(tmp_path)
    assert len(full.records) == 1
    assert full.records[0].normalized_name == "requests"

    outside = tmp_path.parent / "outside.txt"
    outside.write_text("evil==1.0.0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Path traversal blocked"):
        parse_manifest_file(outside, root=tmp_path)
