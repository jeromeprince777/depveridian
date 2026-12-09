"""Reproducible deterministic evaluation and benchmark suite for Depveridian."""

from __future__ import annotations

import json
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from depveridian.analysis import VerificationEngine
from depveridian.cache import SQLiteCache
from depveridian.config import DepveridianSettings
from depveridian.intelligence import normalize_license_metadata
from depveridian.policies import PolicyEvaluator, load_default_policy
from depveridian.registries import BoundedRegistryHTTPClient
from depveridian.schemas import (
    DependencyInventory,
    DependencyRecord,
    Ecosystem,
    ExitCode,
    FindingCategory,
)


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Measured accuracy, error rates, latency, cache, and memory metrics on synthetic fixtures."""

    total_cases: int
    classification_accuracy: float
    false_positive_rate: float
    false_negative_rate: float
    vulnerability_match_correct: bool
    policy_decision_correct: bool
    cold_scan_ms: float
    warm_cache_scan_ms: float
    network_requests_cold: int
    network_requests_warm: int
    peak_memory_kib: float
    license_checks_passed: bool

    def to_dict(self) -> dict[str, object]:
        """Serialize measured metrics as plain JSON-safe dictionary."""
        return {
            "total_cases": self.total_cases,
            "classification_accuracy": round(self.classification_accuracy, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "false_negative_rate": round(self.false_negative_rate, 4),
            "vulnerability_match_correct": self.vulnerability_match_correct,
            "policy_decision_correct": self.policy_decision_correct,
            "cold_scan_ms": round(self.cold_scan_ms, 2),
            "warm_cache_scan_ms": round(self.warm_cache_scan_ms, 2),
            "network_requests_cold": self.network_requests_cold,
            "network_requests_warm": self.network_requests_warm,
            "peak_memory_kib": round(self.peak_memory_kib, 2),
            "license_checks_passed": self.license_checks_passed,
        }


async def run_deterministic_benchmark() -> BenchmarkReport:
    """Execute deterministic fixture evaluation measuring accuracy, latency, and cache gains."""
    request_counter = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        request_counter["count"] += 1
        url = str(request.url)
        if url == "https://pypi.org/pypi/requests/json":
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
        if url == "https://registry.npmjs.org/express":
            return httpx.Response(
                200,
                json={
                    "name": "express",
                    "dist-tags": {"latest": "4.21.2"},
                    "time": {"4.21.2": "2024-12-10T00:00:00Z"},
                    "versions": {
                        "4.21.2": {
                            "name": "express",
                            "version": "4.21.2",
                            "license": "MIT",
                            "repository": {"url": "https://github.com/expressjs/express"},
                        }
                    },
                },
            )
        if url == "https://pypi.org/pypi/vuln-demo/json":
            return httpx.Response(
                200,
                json={
                    "info": {
                        "name": "vuln-demo",
                        "version": "1.0.2",
                        "license_expression": "MIT",
                        "project_urls": {"Source": "https://example.org/vuln-demo"},
                    },
                    "releases": {
                        "1.0.0": [{"upload_time_iso_8601": "2024-01-01T00:00:00Z", "yanked": False}]
                    },
                },
            )
        if url == "https://pypi.org/pypi/outage-pkg/json":
            return httpx.Response(503)
        if url == "https://api.osv.dev/v1/querybatch":
            body = json.loads(request.content.decode("utf-8"))
            results = []
            for q in body.get("queries", []):
                pkg = q.get("package", {}).get("name")
                if pkg == "vuln-demo":
                    results.append({"vulns": [{"id": "GHSA-bench-vuln-1"}]})
                else:
                    results.append({"vulns": []})
            return httpx.Response(200, json={"results": results})
        if url == "https://api.osv.dev/v1/vulns/GHSA-bench-vuln-1":
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-bench-vuln-1",
                    "summary": "Benchmark synthetic high severity advisory",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {"ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.0.2"}]}]}
                    ],
                },
            )
        return httpx.Response(404)

    inventory = DependencyInventory(
        records=[
            DependencyRecord(
                raw_declaration="requests==2.32.3",
                raw_name="requests",
                normalized_name="requests",
                ecosystem=Ecosystem.PYPI,
                resolved_version="2.32.3",
            ),
            DependencyRecord(
                raw_declaration="express@4.21.2",
                raw_name="express",
                normalized_name="express",
                ecosystem=Ecosystem.NPM,
                resolved_version="4.21.2",
            ),
            DependencyRecord(
                raw_declaration="vuln-demo==1.0.0",
                raw_name="vuln-demo",
                normalized_name="vuln-demo",
                ecosystem=Ecosystem.PYPI,
                resolved_version="1.0.0",
            ),
            DependencyRecord(
                raw_declaration="reqeusts==1.0.0",
                raw_name="reqeusts",
                normalized_name="reqeusts",
                ecosystem=Ecosystem.PYPI,
                resolved_version="1.0.0",
            ),
            DependencyRecord(
                raw_declaration="corp-internal-lib==0.1.0",
                raw_name="corp-internal-lib",
                normalized_name="corp-internal-lib",
                ecosystem=Ecosystem.PYPI,
                resolved_version="0.1.0",
            ),
            DependencyRecord(
                raw_declaration="outage-pkg==1.0.0",
                raw_name="outage-pkg",
                normalized_name="outage-pkg",
                ecosystem=Ecosystem.PYPI,
                resolved_version="1.0.0",
            ),
        ]
    )

    # Expected ground-truth issue presence per record
    expected_flag = {
        "requests": False,
        "express": False,
        "vuln-demo": True,
        "reqeusts": True,
        "corp-internal-lib": True,
        "outage-pkg": True,
    }

    with TemporaryDirectory(prefix="depveridian-bench-") as tmp:
        cache_dir = Path(tmp) / "cache"
        settings = DepveridianSettings(cache_dir=cache_dir, max_retries=0)
        cache = SQLiteCache(cache_dir)

        tracemalloc.start()
        async with BoundedRegistryHTTPClient(
            settings, transport=httpx.MockTransport(handler)
        ) as client:
            engine = VerificationEngine(
                settings=settings,
                http_client=client,
                cache=cache,
                private_patterns=["corp-*"],
            )
            t0 = time.perf_counter()
            cold_bundle = await engine.verify_inventory(inventory)
            cold_ms = (time.perf_counter() - t0) * 1000.0
            cold_requests = request_counter["count"]

            request_counter["count"] = 0
            t1 = time.perf_counter()
            _ = await engine.verify_inventory(inventory)
            warm_ms = (time.perf_counter() - t1) * 1000.0
            warm_requests = request_counter["count"]

        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    flagged = {f.normalized_name for f in cold_bundle.findings}
    tp = fp = tn = fn = 0
    for pkg, should_flag in expected_flag.items():
        is_flagged = pkg in flagged
        if should_flag and is_flagged:
            tp += 1
        elif not should_flag and is_flagged:
            fp += 1
        elif not should_flag and not is_flagged:
            tn += 1
        else:
            fn += 1

    total = len(expected_flag)
    accuracy = (tp + tn) / total
    fpr = fp / max(1, fp + tn)
    fnr = fn / max(1, fn + tp)

    vuln_ok = any(
        f.normalized_name == "vuln-demo" and f.category is FindingCategory.VULNERABILITY
        for f in cold_bundle.findings
    )
    eval_res = PolicyEvaluator(load_default_policy()).evaluate_bundle(cold_bundle)
    policy_ok = eval_res.exit_code is ExitCode.POLICY_VIOLATION

    lic_ok = (
        normalize_license_metadata("MIT OR Apache-2.0").identifiers == ["MIT", "Apache-2.0"]
        and normalize_license_metadata(None, None).is_unknown is True
    )

    return BenchmarkReport(
        total_cases=total,
        classification_accuracy=accuracy,
        false_positive_rate=fpr,
        false_negative_rate=fnr,
        vulnerability_match_correct=vuln_ok,
        policy_decision_correct=policy_ok,
        cold_scan_ms=cold_ms,
        warm_cache_scan_ms=warm_ms,
        network_requests_cold=cold_requests,
        network_requests_warm=warm_requests,
        peak_memory_kib=peak_bytes / 1024.0,
        license_checks_passed=lic_ok,
    )


if __name__ == "__main__":
    import asyncio

    report = asyncio.run(run_deterministic_benchmark())
    print(json.dumps(report.to_dict(), indent=2))
