"""dbcloak: Schema-aware, policy-driven, reversible data-masking middleware for DB-to-LLM flows."""

from __future__ import annotations

__version__ = "0.5.0"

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
from dbcloak.logging_guard import (
    DEFAULT_SENSITIVE_KEYS,
    HashChainedAuditSink,
    RedactingFilter,
    safe_repr,
    sanitize_exception,
    sanitize_telemetry,
)
from dbcloak.masker import MaskedBatch, Masker, MaskSession
from dbcloak.metadata import ColumnInfo, MetadataReader, SQLAlchemyMetadataReader
from dbcloak.policy import Policy
from dbcloak.recognizers import (
    KnownValuesRecognizer,
    Recognizer,
    RegexRecognizer,
    known_values,
    locale_pack,
)
from dbcloak.retrieval import (
    DEFAULT_METADATA_TEXT_FIELDS,
    RetrievalAuthorizer,
    RetrievalContext,
    RetrievalGuard,
    RetrievedItem,
)
from dbcloak.testing import FidelityReport, fidelity_check
from dbcloak.tools import (
    SanitizedToolError,
    ToolArgPolicy,
    ToolContext,
    ToolRegistry,
    ToolSpec,
    cloak_tool,
    guard_tool_args,
    guard_tool_result,
)
from dbcloak.types import (
    AuditEvent,
    AuditHook,
    CanUnmaskCallback,
    Cipher,
    ScanFinding,
    SourceAdapter,
    TokenRecord,
    Vault,
)
from dbcloak.vault import AESGCMCipher, FernetCipher, MemoryVault, SQLiteVault, vault_ddl
from dbcloak.vault_redis import RedisVault
from dbcloak.vault_sql import DBAPIVault, SQLAlchemyVault

__all__ = [
    "DEFAULT_METADATA_TEXT_FIELDS",
    "DEFAULT_SENSITIVE_KEYS",
    "AESGCMCipher",
    "AdapterError",
    "AuditEvent",
    "AuditHook",
    "CanUnmaskCallback",
    "Cipher",
    "ColumnInfo",
    "DBAPIVault",
    "DbCloakError",
    "ExtractionError",
    "FernetCipher",
    "FidelityReport",
    "HashChainedAuditSink",
    "KnownValuesRecognizer",
    "MaskSession",
    "MaskedBatch",
    "Masker",
    "MemoryVault",
    "MetadataReader",
    "Policy",
    "PolicyError",
    "Recognizer",
    "RedactingFilter",
    "RedisVault",
    "RegexRecognizer",
    "RetrievalAuthorizer",
    "RetrievalContext",
    "RetrievalGuard",
    "RetrievedItem",
    "RowLimitExceeded",
    "SQLAlchemyMetadataReader",
    "SQLAlchemyVault",
    "SQLGuardError",
    "SQLiteVault",
    "SanitizedToolError",
    "ScanFinding",
    "SchemaDriftError",
    "SourceAdapter",
    "TokenRecord",
    "TokenResolutionError",
    "ToolArgPolicy",
    "ToolContext",
    "ToolRegistry",
    "ToolSpec",
    "UnauthorizedUnmaskError",
    "UnmappedFieldError",
    "Vault",
    "VaultError",
    "__version__",
    "cloak_tool",
    "fidelity_check",
    "guard_tool_args",
    "guard_tool_result",
    "known_values",
    "locale_pack",
    "safe_repr",
    "sanitize_exception",
    "sanitize_telemetry",
    "transforms",
    "vault_ddl",
]
