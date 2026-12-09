"""Extensible registry adapter protocol and abstract base class."""

from __future__ import annotations

from abc import ABC, abstractmethod

from depveridian.schemas import Ecosystem, RegistryMetadata


class RegistryAdapter(ABC):
    """Base interface implemented by all ecosystem package registry adapters."""

    ecosystem: Ecosystem

    @abstractmethod
    async def verify_package(
        self,
        name: str,
        version: str | None = None,
    ) -> RegistryMetadata:
        """Verify package existence and optional version metadata without executing code."""
