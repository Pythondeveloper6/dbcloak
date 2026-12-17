"""dbcloak: Schema-aware, policy-driven, reversible data-masking middleware for DB-to-LLM flows."""

from __future__ import annotations

__version__ = "0.2.0.dev0"

from dbcloak import transforms
from dbcloak.exceptions import (
    AdapterError,
    DbCloakError,
    ExtractionError,
    PolicyError,
    RowLimitExceeded,
    SchemaDriftError,
    SQLGuardError,
    TokenResolutionError,
    UnauthorizedUnmaskError,
    UnmappedFieldError,
    VaultError,
)
from dbcloak.masker import MaskedBatch, Masker, MaskSession
from dbcloak.policy import Policy
from dbcloak.types import (
    AuditEvent,
    AuditHook,
    CanUnmaskCallback,
    Cipher,
    SourceAdapter,
    TokenRecord,
    Vault,
)
from dbcloak.vault import FernetCipher, MemoryVault, SQLiteVault

__all__ = [
    "AdapterError",
    "AuditEvent",
    "AuditHook",
    "CanUnmaskCallback",
    "Cipher",
    "DbCloakError",
    "ExtractionError",
    "FernetCipher",
    "MaskSession",
    "MaskedBatch",
    "Masker",
    "MemoryVault",
    "Policy",
    "PolicyError",
    "RowLimitExceeded",
    "SQLGuardError",
    "SQLiteVault",
    "SchemaDriftError",
    "SourceAdapter",
    "TokenRecord",
    "TokenResolutionError",
    "UnauthorizedUnmaskError",
    "UnmappedFieldError",
    "Vault",
    "VaultError",
    "__version__",
    "transforms",
]
