"""Minimal typed contract for reviewed SENTINEL R16 read-only adapters.

Implementations are documentation/contracts only in DEV1 and are never dynamically loaded.
"""
from __future__ import annotations
from typing import Protocol, TypedDict, Any

class AdapterContext(TypedDict):
    project_id: int
    authorization_document_id: int
    scope: list[str]
    operator_id: int
    permissions: list[str]

class AdapterResult(TypedDict):
    status: str
    summary: str
    evidence: list[dict[str, Any]]

class SentinelAdapter(Protocol):
    plugin_id: str
    version: str
    api_version: str
    required_permissions: tuple[str, ...]
    def health(self) -> dict[str, Any]: ...
    async def assess(self, context: AdapterContext, options: dict[str, Any]) -> AdapterResult: ...
