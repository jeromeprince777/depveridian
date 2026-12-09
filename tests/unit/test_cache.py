"""Unit tests for SQLite metadata and advisory cache."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from depveridian.cache import SQLiteCache
from depveridian.schemas import (
    Ecosystem,
    RegistryMetadata,
    SeverityLevel,
    VerificationStatus,
    VulnerabilityAdvisory,
)


def test_registry_cache_hit_expiry_and_offline_stale_indicator(tmp_path: Path) -> None:
    cache = SQLiteCache(tmp_path / "cache", default_ttl_seconds=60)
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    meta = RegistryMetadata(
        package_name="requests",
        normalized_name="requests",
        ecosystem=Ecosystem.PYPI,
        requested_version="2.32.3",
        status=VerificationStatus.EXISTS,
        latest_version="2.32.3",
        registry_source="https://pypi.org/pypi/requests/json",
    )
    cache.put_registry_metadata(meta, now=t0)

    # Fresh hit within TTL
    fresh = cache.get_registry_metadata(
        Ecosystem.PYPI, "requests", "2.32.3", now=t0 + timedelta(seconds=30)
    )
    assert fresh is not None
    assert fresh.from_cache is True
    assert fresh.is_stale is False

    # Expired in online mode -> cache miss
    expired_online = cache.get_registry_metadata(
        Ecosystem.PYPI,
        "requests",
        "2.32.3",
        allow_stale=False,
        now=t0 + timedelta(seconds=120),
    )
    assert expired_online is None

    # Expired in offline mode -> explicitly flagged is_stale=True
    expired_offline = cache.get_registry_metadata(
        Ecosystem.PYPI,
        "requests",
        "2.32.3",
        allow_stale=True,
        now=t0 + timedelta(seconds=120),
    )
    assert expired_offline is not None
    assert expired_offline.from_cache is True
    assert expired_offline.is_stale is True


def test_advisory_cache_status_and_clear(tmp_path: Path) -> None:
    cache = SQLiteCache(tmp_path / "cache", default_ttl_seconds=60)
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    empty_status = cache.status()
    assert empty_status.exists is False
    assert empty_status.registry_entries == 0
    assert cache.clear() == 0

    adv = VulnerabilityAdvisory(
        osv_id="GHSA-1234-5678-9012",
        aliases=["CVE-2025-9999"],
        ecosystem=Ecosystem.NPM,
        package_name="express",
        affected_version="4.17.0",
        severity_label=SeverityLevel.HIGH,
    )
    cache.put_advisories(Ecosystem.NPM, "express", "4.17.0", [adv], now=t0)

    hit = cache.get_advisories(Ecosystem.NPM, "express", "4.17.0", now=t0 + timedelta(seconds=10))
    assert hit is not None
    items, is_stale = hit
    assert len(items) == 1
    assert items[0].osv_id == "GHSA-1234-5678-9012"
    assert is_stale is False

    assert (
        cache.get_advisories(
            Ecosystem.NPM, "express", "4.17.0", allow_stale=False, now=t0 + timedelta(seconds=120)
        )
        is None
    )
    stale_hit = cache.get_advisories(
        Ecosystem.NPM, "express", "4.17.0", allow_stale=True, now=t0 + timedelta(seconds=120)
    )
    assert stale_hit is not None
    assert stale_hit[1] is True

    st = cache.status(now=t0 + timedelta(seconds=120))
    assert st.exists is True
    assert st.advisory_entries == 1
    assert st.stale_entries == 1
    assert st.size_bytes > 0

    assert cache.clear() == 1
    assert cache.status().advisory_entries == 0
