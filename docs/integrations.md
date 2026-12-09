# Depveridian Integrations Guide

## 1. Local Stdio MCP Server (AI Coding Agents)

Depveridian provides a read-only local stdio MCP server (`depveridian mcp`) exposing 8 verification, advisory, diff, and policy tools without shell execution or automatic package installation.

### Exposed MCP Tools

- `verify_package`
- `verify_package_version`
- `inspect_package_metadata`
- `check_package_vulnerabilities`
- `compare_dependency_changes`
- `evaluate_dependency_policy`
- `scan_dependency_manifest`
- `explain_security_finding`

### Verified Local Execution

Tested against the official `mcp` Python SDK (`MCPServer`) in automated unit/integration tests using `list_tools` and `call_tool`, plus `depveridian mcp --help`.

### Client Configuration Examples (Stdio Transport)

> [!NOTE]
> The JSON/TOML snippets below follow standard stdio MCP configuration conventions for each client. Verify exact file paths against your client version; only the Python `mcp` SDK stdio server itself has been executed and verified in this repository's automated test suite.

#### Antigravity / Claude Code / Cursor (`mcpServers` JSON)

```json
{
  "mcpServers": {
    "depveridian": {
      "command": "uv",
      "args": ["tool", "run", "depveridian", "mcp", "--workspace", "/path/to/your/project"]
    }
  }
}
```

#### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.depveridian]
command = "depveridian"
args = ["mcp", "--workspace", "."]
```

## 2. Security Boundaries for Agent Workflows

1. **Workspace containment:** File and Git diff paths are strictly confined to `--workspace` (or `DEPVERIDIAN_WORKSPACE_ROOT`). Path traversal outside the authorized root is rejected.
2. **Read-only guarantee:** Tools never run `pip install`, `npm install`, or target repository hooks.
3. **Human review on inconclusive results:** If a package returns `NOT_FOUND`, `VERSION_NOT_FOUND`, or `INCONCLUSIVE`, agents should prompt the developer rather than installing unverified dependencies.

## 3. GitHub Actions Dependency Security Gate

Depveridian ships a composite GitHub Action (`action.yml`) that evaluates dependency diffs or manifests without executing untrusted pull request build scripts.

```yaml
name: Dependency Gate

on:
  pull_request:

permissions:
  contents: read

jobs:
  depveridian-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - uses: jeromeprince777/depveridian@v0.1.0
        with:
          mode: diff
          base-ref: origin/${{ github.base_ref }}
          head-ref: HEAD
          policy: depveridian.yaml
```

### Untrusted Pull Request Security Model

- Runs on `pull_request` with `permissions: contents: read` (never `pull_request_target` with untrusted code checkout).
- Never exposes registry tokens or private secrets to fork pull requests.
- Passes all GitHub Action inputs via environment variables rather than inline shell template expansion.
- Emits a sanitized Markdown job summary to `$GITHUB_STEP_SUMMARY` and propagates exit codes `0`–`4`.

