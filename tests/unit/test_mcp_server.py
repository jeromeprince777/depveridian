"""Tests for read-only stdio MCP server tool registration, validation, and path confinement."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from mcp.types import CallToolResult

from depveridian.config import DepveridianSettings
from depveridian.mcp_server import create_mcp_server
from depveridian.registries import BoundedRegistryHTTPClient

EXPECTED_TOOLS = {
    "verify_package",
    "verify_package_version",
    "inspect_package_metadata",
    "check_package_vulnerabilities",
    "compare_dependency_changes",
    "evaluate_dependency_policy",
    "scan_dependency_manifest",
    "explain_security_finding",
}


def _extract_json_result(res: CallToolResult) -> dict:
    assert res.is_error is False
    text_blocks = [getattr(c, "text", "") for c in res.content]
    return json.loads("".join(text_blocks))


async def test_mcp_server_lists_eight_readonly_tools(tmp_path: Path) -> None:
    server = create_mcp_server(workspace_root=tmp_path)
    tools = await server.list_tools()
    tool_names = {t.name for t in tools}
    assert tool_names == EXPECTED_TOOLS
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False


async def test_mcp_tools_verify_scan_explain_and_block_traversal(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "requests==2.32.3\nhallucinated-mcp-pkg==0.1.0\n", encoding="utf-8"
    )
    outside = tmp_path.parent / "secret_outside.txt"
    outside.write_text("evil==1.0.0\n", encoding="utf-8")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "pypi.org/pypi/requests/json" in url:
            return httpx.Response(
                200,
                json={
                    "info": {
                        "name": "requests",
                        "version": "2.32.3",
                        "license_expression": "Apache-2.0",
                        "project_urls": {"Source": "https://github.com/psf/requests"},
                    },
                    "releases": {
                        "2.32.3": [
                            {"upload_time_iso_8601": "2024-05-29T00:00:00Z", "yanked": False}
                        ]
                    },
                },
            )
        if "api.osv.dev" in url:
            return httpx.Response(200, json={"results": [{"vulns": []}], "vulns": []})
        return httpx.Response(404, json={"message": "Not Found"})

    settings = DepveridianSettings(cache_dir=tmp_path / "cache", max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        server = create_mcp_server(
            workspace_root=tmp_path,
            settings=settings,
            http_client=client,
        )

        # 1. verify_package missing
        v_res = await server.call_tool(
            "verify_package", {"package_name": "hallucinated-mcp-pkg", "ecosystem": "pypi"}
        )
        assert isinstance(v_res, CallToolResult)
        v_data = _extract_json_result(v_res)
        assert v_data["summary"]["missing_dependencies"] == 1

        # 2. verify_package_version
        vv_res = await server.call_tool(
            "verify_package_version",
            {"package_name": "requests", "version": "2.32.3", "ecosystem": "pypi"},
        )
        assert isinstance(vv_res, CallToolResult)
        vv_data = _extract_json_result(vv_res)
        assert vv_data["summary"]["verified_dependencies"] == 1

        # 3. inspect_package_metadata
        meta_res = await server.call_tool(
            "inspect_package_metadata", {"package_name": "requests", "ecosystem": "pypi"}
        )
        assert isinstance(meta_res, CallToolResult)
        meta_data = _extract_json_result(meta_res)
        assert meta_data["status"] == "EXISTS"

        # 4. check_package_vulnerabilities
        vuln_res = await server.call_tool(
            "check_package_vulnerabilities",
            {"package_name": "requests", "version": "2.32.3", "ecosystem": "pypi"},
        )
        assert isinstance(vuln_res, CallToolResult)
        vuln_data = _extract_json_result(vuln_res)
        assert vuln_data["advisories"] == []

        # 5. scan_dependency_manifest
        scan_res = await server.call_tool(
            "scan_dependency_manifest", {"manifest_path": "requirements.txt"}
        )
        assert isinstance(scan_res, CallToolResult)
        scan_data = _extract_json_result(scan_res)
        assert scan_data["summary"]["total_dependencies"] == 2
        finding_id = scan_data["findings"][0]["finding_id"]

        # 6. explain_security_finding
        exp_res = await server.call_tool("explain_security_finding", {"finding_id": finding_id})
        assert isinstance(exp_res, CallToolResult)
        exp_data = _extract_json_result(exp_res)
        assert exp_data["finding_id"] == finding_id

        # 7. Path traversal outside workspace_root rejected
        with pytest.raises(Exception) as exc_info:
            await server.call_tool(
                "scan_dependency_manifest", {"manifest_path": "../secret_outside.txt"}
            )
        assert exc_info.value.__cause__ is not None
        assert "Path traversal blocked" in str(exc_info.value.__cause__)
