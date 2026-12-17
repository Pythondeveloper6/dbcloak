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
from dbcloak.vault import AESGCMCipher, FernetCipher, MemoryVault, SQLiteVault, vault_ddl
from dbcloak.vault_redis import RedisVault
from dbcloak.vault_sql import DBAPIVault, SQLAlchemyVault

__all__ = [
    "AESGCMCipher",
    "AdapterError",
    "AuditEvent",
    "AuditHook",
    "CanUnmaskCallback",
    "Cipher",
    "DBAPIVault",
    "DbCloakError",
    "ExtractionError",
    "FernetCipher",
    "MaskSession",
    "MaskedBatch",
    "Masker",
    "MemoryVault",
    "Policy",
    "PolicyError",
    "RedisVault",
    "RowLimitExceeded",
    "SQLAlchemyVault",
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
    "vault_ddl",
]
