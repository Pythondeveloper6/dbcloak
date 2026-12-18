"""Shared protocols, types, and immutable data structures for dbcloak."""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

SourceKey = Hashable
UnmappedBehavior = Literal["error", "drop"]
FieldClass = Literal["echo_only", "reason_over", "never_send", "nested", "scrubbed"]
AuditEventType = Literal["mask", "unmask", "unmask_args"]


@dataclass(frozen=True, slots=True)
class TokenRecord:
    """Stored bidirectional mapping record inside a vault."""

    token: str
    namespace: str
    raw_value: Any
    value_type: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __repr__(self) -> str:
        # Never include raw_value or metadata: both may hold sensitive values.
        return (
            f"TokenRecord(token={self.token!r}, namespace={self.namespace!r}, "
            f"value_type={self.value_type!r})"
        )

    __str__ = __repr__


# Re-evaluated fresh on every restore call (never cached across tokens or calls). If it raises
# any exception, the caller must fail closed: never resolve the raw value for that token.
CanUnmaskCallback = Callable[[str, Mapping[str, Any]], bool]


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """Structured audit record emitted by Masker without any raw sensitive values."""

    event_type: AuditEventType
    session_id: str
    tenant_id: str | None
    actor_id: str | None
    source: str | None = None
    row_count: int = 0
    field_classes: Mapping[str, str] = field(default_factory=dict)
    dropped_fields: tuple[str, ...] = ()
    leak_guard_hits: int = 0
    denied_tokens: int = 0
    subject_tokens: tuple[str, ...] = ()
    unresolved_tokens: int = 0
    repaired_tokens: int = 0
    request_id: str | None = None
    latency_ms: float | None = None


@dataclass(frozen=True, slots=True)
class ScanFinding:
    """Position of a known sensitive value in scanned text. Never holds the value itself."""

    namespace: str
    token: str
    start: int
    end: int


AuditHook = Callable[[AuditEvent], None]


@runtime_checkable
class Cipher(Protocol):
    """AEAD / envelope-encryption interface for durable encrypted vaults."""

    def encrypt(self, plaintext: bytes, *, associated_data: bytes = b"") -> bytes: ...

    def decrypt(self, ciphertext: bytes, *, associated_data: bytes = b"") -> bytes: ...


@runtime_checkable
class Vault(Protocol):
    """Session- and tenant-scoped bidirectional token mapping store."""

    def get_or_create_nonce(
        self,
        *,
        session_id: str,
        tenant_id: str | None,
        nonce_factory: Callable[[], str],
    ) -> str: ...

    def get_or_create_token(
        self,
        *,
        session_id: str,
        tenant_id: str | None,
        namespace: str,
        canonical_key: str,
        raw_value: Any,
        value_type: str,
        token_factory: Callable[[], str],
        metadata: Mapping[str, Any] | None = None,
    ) -> str: ...

    def resolve_token(
        self,
        *,
        session_id: str,
        tenant_id: str | None,
        token: str,
    ) -> TokenRecord | None: ...

    def list_records(
        self,
        *,
        session_id: str,
        tenant_id: str | None,
    ) -> list[TokenRecord]: ...

    def clear_session(
        self,
        *,
        session_id: str,
        tenant_id: str | None,
    ) -> None: ...


@runtime_checkable
class SourceAdapter(Protocol):
    """Policy-driven adapter protocol for extracting rows from ORMs, cursors, or mappings."""

    def can_handle(self, data: Any) -> bool: ...

    def source(self, data: Any) -> SourceKey | None: ...

    def rows(
        self,
        data: Any,
        fields: Sequence[str] | None,
        limit: int,
        *,
        nested_fields: Mapping[str, Sequence[str]] | None = None,
    ) -> Iterator[Mapping[str, Any]]: ...
