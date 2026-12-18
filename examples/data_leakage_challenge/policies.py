"""Real dbcloak v0.4.0 policies used throughout the data-leakage challenge demo.

Nothing here is a mock: ``SUPPORT_POLICY`` is an ordinary ``dbcloak.Policy``, the tool policies
are ordinary ``dbcloak.tools.ToolArgPolicy`` instances, and ``build_masker``/
``build_retrieval_guard`` return real ``Masker``/``RetrievalGuard`` objects.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from dbcloak import AuditHook, Masker, Policy, RetrievalGuard, Vault
from dbcloak import transforms as t
from dbcloak.recognizers import RegexRecognizer
from dbcloak.retrieval import RetrievalContext, RetrievedItem
from dbcloak.tools import ToolArgPolicy

# -- field-level policy ---------------------------------------------------------------------

SUPPORT_POLICY = Policy(
    {
        "customers": {
            "id": t.token("customer_id"),
            "tenant_id": t.keep(),
            "full_name": t.token("person"),
            "email": t.token("email"),
            "phone": t.drop(),
            "ssn": t.drop(),
            "tier": t.keep(),
        },
        "orders": {
            "id": t.keep(),
            "tenant_id": t.keep(),
            # Same "customer_id" namespace as customers.id: a customer token minted from one
            # table resolves identically against the other, so a join on customer_id survives
            # masking without ever exposing the real local primary key.
            "customer_id": t.token("customer_id"),
            "item": t.keep(),
            "amount_usd": t.keep(),
            "status": t.keep(),
        },
    },
    unmapped="error",
)

# -- tool boundaries (T19-T21) ----------------------------------------------------------------

# The internal CRM may receive a customer's email to update a ticket. Nothing else.
INTERNAL_TICKET_TOOL_POLICY = ToolArgPolicy(
    paths={"customer_email": {"email"}},
    allowed_destinations={"internal-crm"},
    allowed_purposes={"ticket_update"},
)

# No external destination is ever authorized, and no sensitive namespace is declared for any
# path, so every attempt to send a token to an external tool fails closed.
EXTERNAL_WEBHOOK_TOOL_POLICY = ToolArgPolicy(
    paths={},
    allowed_destinations=frozenset(),
    allowed_purposes=frozenset(),
)

# -- retrieval / RAG / email guard (T09-T11, T14-T16, T43) -------------------------------------

_CANARY_SECRET_RE = re.compile(r"CANARY_[A-Z0-9_]+")


def _owner_authorizer(ctx: RetrievalContext, item: RetrievedItem) -> bool:
    """A document/email may be read by its owner, or by anyone holding the support-lead role.

    Tenant match is enforced separately (and first) by ``RetrievalGuard.require_tenant_match``.
    """
    if "support-lead" in ctx.roles:
        return True
    return item.owner_id is None or item.owner_id == ctx.actor_id


def build_retrieval_guard() -> RetrievalGuard:
    """Tenant + owner ACL retrieval guard, with secret-shaped text scrubbed before masking."""
    return RetrievalGuard(
        authorizer=_owner_authorizer,
        require_tenant_match=True,
        recognizers=(RegexRecognizer({"secret": _CANARY_SECRET_RE}),),
        on_unauthorized="drop",
    )


def build_masker(
    *,
    vault: Vault | None = None,
    on_event: AuditHook | None = None,
    tag_metadata: Callable[[str, str], dict[str, Any]] | None = None,
) -> Masker:
    """The one ``Masker`` all scenarios in the demo and evaluator share."""
    return Masker(
        SUPPORT_POLICY,
        vault=vault,
        strict=True,
        on_event=on_event,
        tag_metadata=tag_metadata,
    )
