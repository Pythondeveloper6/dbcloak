"""Masker: the long-lived entry point holding policy, vault, adapters and audit hook."""

from __future__ import annotations

import secrets
import string
import uuid
from collections.abc import Callable, Mapping, Sequence

from dbcloak.adapters import default_adapters
from dbcloak.policy import Policy
from dbcloak.session import MaskedBatch, MaskSession
from dbcloak.tools import ToolOutput, ToolRegistry, ToolSpec
from dbcloak.types import AuditEvent, AuditHook, CanUnmaskCallback, SourceAdapter, SourceKey, Vault
from dbcloak.vault import MemoryVault

__all__ = ["MaskSession", "MaskedBatch", "Masker"]

_NONCE_ALPHABET = string.ascii_lowercase + string.digits


class Masker:
    def __init__(
        self,
        policy: Policy,
        *,
        vault: Vault | None = None,
        adapters: Sequence[SourceAdapter] | None = None,
        leak_guard: bool | None = None,
        on_event: AuditHook | None = None,
        strict: bool = False,
        tag_metadata: Callable[[str, str], Mapping[str, object]] | None = None,
    ) -> None:
        """``strict=True`` hardens defaults for every session this masker creates.

        It turns on ``leak_guard`` (unless the caller explicitly passed ``leak_guard=False``),
        and makes sessions default to ``unresolved="raise"`` and ``block_urls=True`` on
        ``unmask*`` calls, unless a call explicitly overrides them.
        """
        self.policy = policy
        self.vault: Vault = vault if vault is not None else MemoryVault()
        self.leak_guard = strict if leak_guard is None else leak_guard
        self.on_event = on_event
        self.strict = strict
        self.tag_metadata = tag_metadata
        self._adapters: list[SourceAdapter] = list(
            default_adapters() if adapters is None else adapters
        )
        self.tools = ToolRegistry()

    def register_adapter(self, adapter: SourceAdapter, *, prepend: bool = True) -> None:
        if prepend:
            self._adapters.insert(0, adapter)
        else:
            self._adapters.append(adapter)

    def register_tool(
        self,
        name: str,
        *,
        source: SourceKey | None = None,
        allow: Mapping[str, str] | None = None,
        max_rows: int = 1000,
        output: ToolOutput = "dicts",
        can_unmask: CanUnmaskCallback | None = None,
        sanitize_errors: bool = False,
        error_code: str = "TOOL_ERROR",
    ) -> ToolSpec:
        """Register a named agent/MCP tool for centralized unmask_tool_call/mask_tool_result."""
        return self.tools.register(
            name,
            source=source,
            allow=allow,
            max_rows=max_rows,
            output=output,
            can_unmask=can_unmask,
            sanitize_errors=sanitize_errors,
            error_code=error_code,
        )

    def session(
        self,
        *,
        session_id: str | None = None,
        tenant_id: str | None = None,
        actor_id: str | None = None,
        clear_on_exit: bool | None = None,
        request_id: str | None = None,
    ) -> MaskSession:
        """Open a session. Generated ids are ephemeral; explicit ids are kept for replay."""
        if session_id is not None and not session_id:
            raise ValueError("session_id must be a non-empty string")
        return MaskSession(
            self,
            session_id=session_id if session_id is not None else uuid.uuid4().hex,
            tenant_id=tenant_id,
            actor_id=actor_id,
            clear_on_exit=session_id is None if clear_on_exit is None else clear_on_exit,
            request_id=request_id,
        )

    @staticmethod
    def _new_nonce() -> str:
        return "".join(secrets.choice(_NONCE_ALPHABET) for _ in range(4))

    def _emit(self, event: AuditEvent) -> None:
        if self.on_event is not None:
            self.on_event(event)
