"""SQLite metadata and vulnerability advisory cache with explicit staleness tracking."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import TypeAdapter

from depveridian.schemas import Ecosystem, RegistryMetadata, VulnerabilityAdvisory

_ADVISORY_LIST_ADAPTER = TypeAdapter(list[VulnerabilityAdvisory])


@dataclass(frozen=True, slots=True)
class CacheStatus:
    """Summary statistics for the local SQLite metadata cache."""

    db_path: Path
    exists: bool
    size_bytes: int
    registry_entries: int
    advisory_entries: int
    stale_entries: int


class SQLiteCache:
    """Local SQLite cache storing normalized metadata and OSV advisories with TTLs."""

    def __init__(self, cache_dir: Path, *, default_ttl_seconds: int = 3600) -> None:
        self._cache_dir = cache_dir
        self._db_path = cache_dir / "cache.sqlite3"
        self._default_ttl = max(0, default_ttl_seconds)
        self._initialized = False

    @property
    def db_path(self) -> Path:
        """Return path to the SQLite database file."""
        return self._db_path

    def get_registry_metadata(
        self,
        ecosystem: Ecosystem,
        normalized_name: str,
        requested_version: str | None = None,
        *,
        allow_stale: bool = False,
        now: datetime | None = None,
    ) -> RegistryMetadata | None:
        """Retrieve cached RegistryMetadata, respecting TTL unless allow_stale is True."""
        self._ensure_schema()
        current = now or datetime.now(tz=UTC)
        ver_key = requested_version or ""

        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT payload_json, expires_at
                FROM registry_cache
                WHERE ecosystem = ? AND normalized_name = ? AND requested_version = ?
                """,
                (ecosystem.value, normalized_name, ver_key),
            ).fetchone()

        if row is None:
            return None

        payload_json, expires_raw = row
        is_stale = _is_expired(expires_raw, current)
        if is_stale and not allow_stale:
            return None

        meta = RegistryMetadata.model_validate_json(payload_json)
        return meta.model_copy(update={"from_cache": True, "is_stale": is_stale})

    def put_registry_metadata(
        self,
        metadata: RegistryMetadata,
        *,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> None:
        """Persist normalized RegistryMetadata in SQLite with explicit expiry timestamp."""
        self._ensure_schema()
        current = now or datetime.now(tz=UTC)
        ttl = self._default_ttl if ttl_seconds is None else max(0, ttl_seconds)
        expires_at = current + timedelta(seconds=ttl)
        ver_key = metadata.requested_version or ""

        sanitized = metadata.model_copy(update={"from_cache": False, "is_stale": False})
        payload_json = sanitized.model_dump_json()

        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO registry_cache (
                    ecosystem, normalized_name, requested_version,
                    payload_json, fetched_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(ecosystem, normalized_name, requested_version) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at
                """,
                (
                    metadata.ecosystem.value,
                    metadata.normalized_name,
                    ver_key,
                    payload_json,
                    current.isoformat(),
                    expires_at.isoformat(),
                ),
            )
            conn.commit()

    def get_advisories(
        self,
        ecosystem: Ecosystem,
        normalized_name: str,
        resolved_version: str,
        *,
        allow_stale: bool = False,
        now: datetime | None = None,
    ) -> tuple[list[VulnerabilityAdvisory], bool] | None:
        """Retrieve cached OSV advisories as (advisories, is_stale) or None on miss/expired."""
        self._ensure_schema()
        current = now or datetime.now(tz=UTC)

        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT payload_json, expires_at
                FROM advisory_cache
                WHERE ecosystem = ? AND normalized_name = ? AND resolved_version = ?
                """,
                (ecosystem.value, normalized_name, resolved_version),
            ).fetchone()

        if row is None:
            return None

        payload_json, expires_raw = row
        is_stale = _is_expired(expires_raw, current)
        if is_stale and not allow_stale:
            return None

        advisories = _ADVISORY_LIST_ADAPTER.validate_json(payload_json)
        return advisories, is_stale

    def put_advisories(
        self,
        ecosystem: Ecosystem,
        normalized_name: str,
        resolved_version: str,
        advisories: list[VulnerabilityAdvisory],
        *,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> None:
        """Persist OSV advisories for a resolved package version."""
        self._ensure_schema()
        current = now or datetime.now(tz=UTC)
        ttl = self._default_ttl if ttl_seconds is None else max(0, ttl_seconds)
        expires_at = current + timedelta(seconds=ttl)
        payload_json = json.dumps(
            [adv.model_dump(mode="json") for adv in advisories],
            separators=(",", ":"),
        )

        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO advisory_cache (
                    ecosystem, normalized_name, resolved_version,
                    payload_json, fetched_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(ecosystem, normalized_name, resolved_version) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at
                """,
                (
                    ecosystem.value,
                    normalized_name,
                    resolved_version,
                    payload_json,
                    current.isoformat(),
                    expires_at.isoformat(),
                ),
            )
            conn.commit()

    def status(self, *, now: datetime | None = None) -> CacheStatus:
        """Return cache counts and file size without mutating entries."""
        if not self._db_path.exists():
            return CacheStatus(
                db_path=self._db_path,
                exists=False,
                size_bytes=0,
                registry_entries=0,
                advisory_entries=0,
                stale_entries=0,
            )

        self._ensure_schema()
        current = now or datetime.now(tz=UTC)
        with closing(self._connect()) as conn:
            reg_rows = conn.execute("SELECT expires_at FROM registry_cache").fetchall()
            adv_rows = conn.execute("SELECT expires_at FROM advisory_cache").fetchall()

        stale = sum(1 for (exp,) in [*reg_rows, *adv_rows] if _is_expired(exp, current))
        return CacheStatus(
            db_path=self._db_path,
            exists=True,
            size_bytes=self._db_path.stat().st_size,
            registry_entries=len(reg_rows),
            advisory_entries=len(adv_rows),
            stale_entries=stale,
        )

    def clear(self) -> int:
        """Delete all cached registry and advisory entries and return removed count."""
        if not self._db_path.exists():
            return 0
        self._ensure_schema()
        with closing(self._connect()) as conn:
            reg_deleted = conn.execute("DELETE FROM registry_cache").rowcount
            adv_deleted = conn.execute("DELETE FROM advisory_cache").rowcount
            conn.commit()
        return max(0, reg_deleted) + max(0, adv_deleted)

    def _ensure_schema(self) -> None:
        if self._initialized and self._db_path.exists():
            return
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS registry_cache (
                    ecosystem TEXT NOT NULL,
                    normalized_name TEXT NOT NULL,
                    requested_version TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    fetched_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (ecosystem, normalized_name, requested_version)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS advisory_cache (
                    ecosystem TEXT NOT NULL,
                    normalized_name TEXT NOT NULL,
                    resolved_version TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    fetched_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (ecosystem, normalized_name, resolved_version)
                )
                """
            )
            conn.commit()
        self._initialized = True

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._db_path)


def _is_expired(expires_raw: str, current: datetime) -> bool:
    expires_at = datetime.fromisoformat(expires_raw)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    return current >= expires_at
