"""Masker: the long-lived entry point holding policy, vault, adapters and audit hook."""

from __future__ import annotations

import secrets
import string
import uuid
from collections.abc import Sequence

from dbcloak.adapters import default_adapters
from dbcloak.policy import Policy
from dbcloak.session import MaskedBatch, MaskSession
from dbcloak.types import AuditEvent, AuditHook, SourceAdapter, Vault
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
        leak_guard: bool = False,
        on_event: AuditHook | None = None,
    ) -> None:
        self.policy = policy
        self.vault: Vault = vault if vault is not None else MemoryVault()
        self.leak_guard = leak_guard
        self.on_event = on_event
        self._adapters: list[SourceAdapter] = list(
            default_adapters() if adapters is None else adapters
        )

    def register_adapter(self, adapter: SourceAdapter, *, prepend: bool = True) -> None:
        if prepend:
            self._adapters.insert(0, adapter)
        else:
            self._adapters.append(adapter)

    def session(
        self,
        *,
        session_id: str | None = None,
        tenant_id: str | None = None,
        actor_id: str | None = None,
        clear_on_exit: bool | None = None,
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
        )

    @staticmethod
    def _new_nonce() -> str:
        return "".join(secrets.choice(_NONCE_ALPHABET) for _ in range(4))

    def _emit(self, event: AuditEvent) -> None:
        if self.on_event is not None:
            self.on_event(event)
