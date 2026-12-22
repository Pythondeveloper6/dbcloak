"""Field transforms used as policy rules. They are pure configuration; MaskSession applies them."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import ClassVar

from dbcloak.exceptions import PolicyError
from dbcloak.recognizers import (
    KnownValuesRecognizer,
    Recognizer,
    RegexRecognizer,
    as_recognizers,
    known_values,
    locale_pack,
)
from dbcloak.types import FieldClass, SourceKey

__all__ = [
    "DEFAULT_PATTERNS",
    "DropTransform",
    "KeepTransform",
    "KnownValuesRecognizer",
    "NestedTransform",
    "Recognizer",
    "RegexRecognizer",
    "ScrubTextTransform",
    "TokenTransform",
    "Transform",
    "drop",
    "keep",
    "known_values",
    "locale_pack",
    "nested",
    "scrub_text",
    "token",
]

_NAMESPACE_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")

# Order matters: patterns are applied in sequence, and phone is the greediest.
DEFAULT_PATTERNS: Mapping[str, re.Pattern[str]] = MappingProxyType(
    {
        "email": re.compile(
            r"(?<![\w.%+-])[\w.%+-]{1,64}@(?:[\w-]{1,63}\.){1,8}[^\W\d_]{2,63}(?![\w-])"
        ),
        "ssn": re.compile(r"(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])"),
        "credit_card": re.compile(r"(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])"),
        "phone": re.compile(
            r"(?<![\w+])(?!\d{4}-\d{2}-\d{2}(?!\d))"  # not an ISO date
            r"\+?(?:\(\d{1,4}\)[ .-]?)?\d(?:[ .()-]{0,2}\d){6,14}(?!\w)"
        ),
    }
)


def _check_namespace(namespace: str) -> None:
    if not isinstance(namespace, str) or not _NAMESPACE_RE.fullmatch(namespace):
        raise PolicyError(
            f"invalid token namespace {namespace!r}: must match ^[a-z][a-z0-9_]{{0,31}}$"
        )


@dataclass(frozen=True)
class Transform:
    """Base class for all policy transforms."""

    field_class: ClassVar[FieldClass]


@dataclass(frozen=True)
class TokenTransform(Transform):
    field_class: ClassVar[FieldClass] = "echo_only"
    namespace: str
    leak_guard: bool | None = None

    def __post_init__(self) -> None:
        _check_namespace(self.namespace)


@dataclass(frozen=True)
class KeepTransform(Transform):
    field_class: ClassVar[FieldClass] = "reason_over"


@dataclass(frozen=True)
class DropTransform(Transform):
    field_class: ClassVar[FieldClass] = "never_send"


@dataclass(frozen=True)
class NestedTransform(Transform):
    field_class: ClassVar[FieldClass] = "nested"
    source: SourceKey


@dataclass(frozen=True)
class ScrubTextTransform(Transform):
    field_class: ClassVar[FieldClass] = "scrubbed"
    # (namespace, compiled pattern), in application order; a tuple keeps the transform hashable.
    patterns: tuple[tuple[str, re.Pattern[str]], ...]
    recognizers: tuple[Recognizer, ...] = ()


def token(namespace: str, *, leak_guard: bool | None = None) -> TokenTransform:
    """Replace the value with a reversible token in ``namespace``.

    ``leak_guard=None`` makes string values of 4+ characters eligible for the leak guard;
    ``True`` also opts in non-string values; ``False`` opts out.
    """
    return TokenTransform(namespace, leak_guard)


def keep() -> KeepTransform:
    """Send the value as is."""
    return KeepTransform()


def drop() -> DropTransform:
    """Never read and never send the value."""
    return DropTransform()


def nested(source: SourceKey) -> NestedTransform:
    """Mask a related row (or list of rows) with the rules of ``source``."""
    return NestedTransform(source)


def scrub_text(
    patterns: Mapping[str, str | re.Pattern[str]] | None = None,
    *,
    namespace_prefix: str = "pii",
    recognizers: Recognizer | Sequence[Recognizer] = (),
) -> ScrubTextTransform:
    """Send free text with regex and recognizer matches replaced by reversible tokens.

    Passing ``patterns`` replaces the built-ins; merge with ``DEFAULT_PATTERNS`` to extend them.
    """
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for name, pattern in (DEFAULT_PATTERNS if patterns is None else patterns).items():
        namespace = f"{namespace_prefix}_{name}"
        _check_namespace(namespace)
        regex = re.compile(pattern)
        if regex.match(""):
            raise PolicyError(f"scrub_text pattern {name!r} matches the empty string")
        compiled.append((namespace, regex))
    return ScrubTextTransform(tuple(compiled), tuple(as_recognizers(recognizers)))
