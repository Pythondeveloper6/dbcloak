"""Authorize and mask retrieved documents, RAG chunks and emails before they reach an LLM.

Items fetched from a retriever, vector store or mailbox are untrusted: they may belong to
another tenant or an unauthorized owner. ``RetrievalGuard`` enforces authorization BEFORE any
masking happens, so unauthorized content never reaches ``MaskSession.mask_text`` (or the model).

``RetrievalGuard`` only filters and masks objects that have already been fetched into the
process. It is a last line of defense for what reaches the model's context, not a substitute for
source-level access control: the retriever, vector store or mailbox should still enforce its own
tenant/owner ACLs or row-level security so unauthorized items are never fetched in the first
place.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from dbcloak.exceptions import PolicyError, UnauthorizedUnmaskError
from dbcloak.recognizers import Recognizer

if TYPE_CHECKING:
    from dbcloak.session import MaskSession

__all__ = [
    "DEFAULT_METADATA_TEXT_FIELDS",
    "RetrievalAuthorizer",
    "RetrievalContext",
    "RetrievalGuard",
    "RetrievedItem",
]

DEFAULT_METADATA_TEXT_FIELDS: frozenset[str] = frozenset(
    {
        "subject",
        "sender",
        "from",
        "to",
        "cc",
        "bcc",
        "recipients",
        "snippet",
        "title",
        "filename",
        "attachment_name",
        "attachments",
        "author",
        "email",
    }
)


@dataclass(frozen=True, slots=True)
class RetrievalContext:
    tenant_id: str
    actor_id: str
    roles: tuple[str, ...] = ()
    scopes: tuple[str, ...] = ()
    purpose: str | None = None


@dataclass(frozen=True, slots=True)
class RetrievedItem:
    item_id: str
    content: str
    tenant_id: str | None = None
    owner_id: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)


RetrievalAuthorizer = Callable[[RetrievalContext, RetrievedItem], bool]


class RetrievalGuard:
    """Authorize retrieved items before masking, so unauthorized content is dropped first."""

    def __init__(
        self,
        *,
        authorizer: RetrievalAuthorizer | None = None,
        require_tenant_match: bool = True,
        recognizers: Sequence[Recognizer] = (),
        scrub_patterns: Sequence[re.Pattern[str] | str] = (),
        metadata_text_fields: Collection[str] = DEFAULT_METADATA_TEXT_FIELDS,
        drop_metadata_fields: Collection[str] = (),
        allowed_metadata_fields: Collection[str] = (),
        on_unauthorized: Literal["drop", "raise"] = "drop",
        strict: bool = False,
        mask_item_id: bool = False,
        require_owner_match: bool = False,
        max_depth: int = 16,
    ) -> None:
        self.authorizer = authorizer
        self.require_tenant_match = require_tenant_match
        self.recognizers = recognizers
        self.scrub_patterns = scrub_patterns
        self.metadata_text_fields = frozenset(f.casefold() for f in metadata_text_fields)
        self.drop_metadata_fields = frozenset(f.casefold() for f in drop_metadata_fields)
        self.allowed_metadata_fields = frozenset(f.casefold() for f in allowed_metadata_fields)
        self.on_unauthorized = on_unauthorized
        self.strict = strict
        self.mask_item_id = mask_item_id
        self.require_owner_match = require_owner_match
        self.max_depth = max_depth

    def authorize_item(self, ctx: RetrievalContext, item: RetrievedItem) -> bool:
        """Return True only if ``item`` may be retrieved for ``ctx``. Fails closed on any doubt."""
        if not ctx.tenant_id or not ctx.actor_id:
            return False
        if self.require_tenant_match and (
            item.tenant_id is None or item.tenant_id != ctx.tenant_id
        ):
            return False
        if self.authorizer is not None:
            try:
                if not self.authorizer(ctx, item):
                    return False
            except Exception:
                return False
        elif self.strict or self.require_owner_match:
            # No custom authorizer: an owner-private document (owner_id set) may only be
            # retrieved by its own owner. A tenant-public document (owner_id is None) is left
            # to the tenant check above.
            if item.owner_id is not None and item.owner_id != ctx.actor_id:
                return False
        return True

    def filter_authorized(
        self, ctx: RetrievalContext, items: Sequence[RetrievedItem]
    ) -> list[RetrievedItem]:
        """Drop (or raise on) unauthorized items before any fetching or masking happens."""
        authorized: list[RetrievedItem] = []
        for item in items:
            if self.authorize_item(ctx, item):
                authorized.append(item)
            elif self.on_unauthorized == "raise":
                raise UnauthorizedUnmaskError("retrieved item is not authorized for this context")
        return authorized

    def _mask_text(
        self,
        session: MaskSession,
        text: str,
        recognizers: Sequence[Recognizer],
        scrub_patterns: Sequence[re.Pattern[str] | str],
    ) -> str:
        masked = session.mask_text(text, recognizers=recognizers)
        for pattern in scrub_patterns:
            masked = re.sub(pattern, "[REDACTED]", masked)
        return masked

    def _clean_text(
        self,
        session: MaskSession,
        text: str,
        recognizers: Sequence[Recognizer],
        scrub_patterns: Sequence[re.Pattern[str] | str],
    ) -> str:
        """Mask/scrub a single opaque string (an item_id or a metadata key) the same way as text."""
        return self._mask_text(session, text, recognizers, scrub_patterns)

    def _sanitize_metadata_value(
        self,
        session: MaskSession,
        value: Any,
        field_name: str | None,
        recognizers: Sequence[Recognizer],
        scrub_patterns: Sequence[re.Pattern[str] | str],
        depth: int,
    ) -> Any:
        if depth > self.max_depth:
            raise PolicyError("retrieval metadata exceeds maximum depth")
        if isinstance(value, str):
            if field_name is not None and field_name in self.metadata_text_fields:
                return self._mask_text(session, value, recognizers, scrub_patterns)
            return value
        if isinstance(value, (bool, int, float)) or value is None:
            return value
        if isinstance(value, Mapping):
            out: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    if self.strict:
                        raise PolicyError("retrieval metadata keys must be strings")
                    continue
                lower = key.casefold()
                if lower in self.drop_metadata_fields:
                    continue
                if (
                    self.strict
                    and lower not in self.metadata_text_fields
                    and lower not in self.allowed_metadata_fields
                ):
                    continue
                clean_key = self._clean_text(session, key, recognizers, scrub_patterns)
                out[clean_key] = self._sanitize_metadata_value(
                    session, item, lower, recognizers, scrub_patterns, depth + 1
                )
            return out
        if isinstance(value, (list, tuple)):
            return [
                self._sanitize_metadata_value(
                    session, v, field_name, recognizers, scrub_patterns, depth + 1
                )
                for v in value
            ]
        if isinstance(value, (bytes, bytearray)):
            if self.strict:
                raise PolicyError("unsupported retrieval metadata type")
            return "[REDACTED]"
        if self.strict:
            raise PolicyError("unsupported retrieval metadata type")
        return "[REDACTED]"

    def _mask_metadata(
        self,
        session: MaskSession,
        metadata: Mapping[str, Any],
        recognizers: Sequence[Recognizer],
        scrub_patterns: Sequence[re.Pattern[str] | str],
    ) -> dict[str, Any]:
        sanitized = self._sanitize_metadata_value(
            session, metadata, None, recognizers, scrub_patterns, 0
        )
        return sanitized if isinstance(sanitized, dict) else {}

    def protect_documents(
        self,
        session: MaskSession,
        ctx: RetrievalContext,
        items: Sequence[RetrievedItem],
        *,
        recognizers: Sequence[Recognizer] = (),
        scrub_patterns: Sequence[re.Pattern[str] | str] = (),
    ) -> list[dict[str, Any]]:
        """Authorize, then mask, retrieved documents/chunks. Never reorders policy by content.

        This filters and masks items already fetched into the process; it is not a substitute
        for tenant/owner access control at the retriever or database layer.
        """
        if session.tenant_id is not None and ctx.tenant_id != session.tenant_id:
            raise UnauthorizedUnmaskError("retrieval context tenant does not match session")
        if session.actor_id is not None and ctx.actor_id != session.actor_id:
            raise UnauthorizedUnmaskError("retrieval context actor does not match session")
        authorized = self.filter_authorized(ctx, items)
        combined_recognizers = (*self.recognizers, *recognizers)
        combined_scrub = (*self.scrub_patterns, *scrub_patterns)
        results: list[dict[str, Any]] = []
        for item in authorized:
            item_id = item.item_id
            if self.strict or self.mask_item_id:
                item_id = self._clean_text(session, item_id, combined_recognizers, combined_scrub)
            results.append(
                {
                    "item_id": item_id,
                    "content": self._mask_text(
                        session, item.content, combined_recognizers, combined_scrub
                    ),
                    "metadata": self._mask_metadata(
                        session, item.metadata, combined_recognizers, combined_scrub
                    ),
                }
            )
        return results

    def protect_emails(
        self,
        session: MaskSession,
        ctx: RetrievalContext,
        emails: Sequence[Mapping[str, Any] | Any],
        *,
        recognizers: Sequence[Recognizer] = (),
        scrub_patterns: Sequence[re.Pattern[str] | str] = (),
    ) -> list[dict[str, Any]]:
        """Convenience wrapper: authorize then mask subject/sender/recipients/body/attachments."""

        def get(email: Mapping[str, Any] | Any, *keys: str) -> Any:
            for key in keys:
                if isinstance(email, Mapping):
                    if key in email:
                        return email[key]
                elif hasattr(email, key):
                    return getattr(email, key)
            return None

        def as_item(email: Mapping[str, Any] | Any) -> RetrievedItem:
            metadata = dict(get(email, "metadata") or {})
            fields = ("subject", "sender", "from", "to", "cc", "bcc", "recipients", "attachments")
            for key in fields:
                value = get(email, key)
                if value is not None:
                    metadata[key] = value
            return RetrievedItem(
                item_id=str(get(email, "id", "item_id")),
                content=str(get(email, "body", "content") or ""),
                tenant_id=get(email, "tenant_id"),
                owner_id=get(email, "owner_id"),
                metadata=metadata,
            )

        items = [as_item(email) for email in emails]
        return self.protect_documents(
            session, ctx, items, recognizers=recognizers, scrub_patterns=scrub_patterns
        )
