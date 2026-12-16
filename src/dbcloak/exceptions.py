"""Exception hierarchy for dbcloak."""

from __future__ import annotations


class DbCloakError(Exception):
    """Base exception for all dbcloak errors."""


class PolicyError(DbCloakError):
    """Raised when a policy definition or lookup is invalid."""


class UnmappedFieldError(PolicyError):
    """Raised when an unclassified column or nested key is encountered under unmapped='error'."""


class SchemaDriftError(PolicyError):
    """Raised by policy.validate() / policy.validate_keys() when schema and policy diverge."""


class SQLGuardError(PolicyError):
    """Raised by policy.check_sql() when a SQL query violates the masking policy."""


class RowLimitExceeded(DbCloakError):
    """Raised when input data exceeds the configured max_rows limit."""


class AdapterError(DbCloakError):
    """Raised when no adapter can handle an input or adapter configuration is invalid."""


class ExtractionError(AdapterError):
    """Raised when safe policy-driven extraction fails (e.g., deferred/unloaded ORM fields)."""


class VaultError(DbCloakError):
    """Raised when a vault backend fails or rejects an unauthorized access."""


class TokenResolutionError(DbCloakError):
    """Raised when strict token resolution (e.g., unmask_args) fails or namespace mismatches."""


class UnauthorizedUnmaskError(DbCloakError):
    """Raised when unmasking is denied in strict authorization contexts."""
