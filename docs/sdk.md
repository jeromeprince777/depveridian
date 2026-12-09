# Depveridian Python SDK

Depveridian's CLI, reports, and MCP server share the same versioned Pydantic models and async verification engines.

## Quick Example: Verify a Package Programmatically

```python
import asyncio
from depveridian.analysis import VerificationEngine
from depveridian.policies import PolicyEvaluator, load_default_policy
from depveridian.reporters import build_scan_report, render_json_report
from depveridian.schemas import Ecosystem


async def main() -> None:
    engine = VerificationEngine()
    bundle = await engine.verify_package("requests", Ecosystem.PYPI, version="2.32.3")
    evaluation = PolicyEvaluator(load_default_policy()).evaluate_bundle(bundle)
    report = build_scan_report(target="pypi:requests", bundle=bundle, evaluation=evaluation)
    print(render_json_report(report))


asyncio.run(main())
```

## Offline Deterministic Demo

```python
import asyncio
from depveridian.demo import run_offline_demo

report, diff_report = asyncio.run(run_offline_demo())
print(report.gate_outcome, len(report.findings), len(diff_report.changes))
```
