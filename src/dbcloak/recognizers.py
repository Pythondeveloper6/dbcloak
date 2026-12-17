"""Recognize sensitive values in free text without changing the text."""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Mapping, Sequence
from functools import lru_cache
from threading import Lock
from typing import Protocol, runtime_checkable

__all__ = [
    "KnownValuesRecognizer",
    "Recognizer",
    "RegexRecognizer",
    "known_values",
    "locale_pack",
    "merge_spans",
]

Span = tuple[int, int, str]
_NAMESPACE = re.compile(r"[a-z][a-z0-9_]{0,31}")


def _validate_namespace(namespace: str) -> None:
    if not _NAMESPACE.fullmatch(namespace):
        raise ValueError(f"invalid namespace {namespace!r}: must match ^[a-z][a-z0-9_]{{0,31}}$")


@runtime_checkable
class Recognizer(Protocol):
    def find(self, text: str) -> list[Span]:
        """Return non-overlapping (start, end, namespace) spans in text."""
        ...


def merge_spans(spans: Sequence[Span]) -> list[Span]:
    """Keep the longest overlapping spans, breaking ties by earliest start."""
    starts: list[int] = []
    merged: list[Span] = []
    for span in sorted(spans, key=lambda span: (span[0] - span[1], span[0], span[2])):
        start, end, _ = span
        if end <= start:
            continue
        index = bisect_left(starts, start)
        if index and merged[index - 1][1] > start:
            continue
        if index < len(starts) and starts[index] < end:
            continue
        starts.insert(index, start)
        merged.insert(index, span)
    return merged


class RegexRecognizer:
    """Find matches from named regular expressions."""

    def __init__(
        self, patterns: Mapping[str, str | re.Pattern[str]], *, namespace_prefix: str = ""
    ) -> None:
        self._patterns: list[tuple[str, re.Pattern[str]]] = []
        for name, pattern in patterns.items():
            _validate_namespace(name)
            namespace = f"{namespace_prefix}_{name}" if namespace_prefix else name
            _validate_namespace(namespace)
            self._patterns.append((namespace, re.compile(pattern)))

    def find(self, text: str) -> list[Span]:
        return merge_spans(
            [
                (match.start(), match.end(), namespace)
                for namespace, pattern in self._patterns
                for match in pattern.finditer(text)
            ]
        )


class KnownValuesRecognizer:
    """Find literal values delimited by the edges of the text or non-word characters."""

    def __init__(
        self,
        values: Iterable[str] | Callable[[], Iterable[str]],
        *,
        namespace: str = "person",
        min_length: int = 3,
        case_sensitive: bool = False,
    ) -> None:
        _validate_namespace(namespace)
        self._namespace = namespace
        self._min_length = min_length
        self._flags = 0 if case_sensitive else re.IGNORECASE
        self._loader = values if callable(values) else None
        self._lock = Lock()
        self._patterns = None if callable(values) else self._compile(values)

    def _compile(self, values: Iterable[str]) -> tuple[re.Pattern[str], ...]:
        return tuple(
            re.compile(rf"(?<!\w){re.escape(value)}(?!\w)", self._flags)
            for value in set(values)
            if value and len(value) >= self._min_length
        )

    def find(self, text: str) -> list[Span]:
        with self._lock:
            if self._loader is not None:
                self._patterns = self._compile(self._loader())
                self._loader = None
            patterns = self._patterns
        assert patterns is not None
        return merge_spans(
            [
                (match.start(), match.end(), self._namespace)
                for pattern in patterns
                for match in pattern.finditer(text)
            ]
        )


def known_values(
    values: Iterable[str] | Callable[[], Iterable[str]],
    *,
    namespace: str = "person",
    min_length: int = 3,
    case_sensitive: bool = False,
) -> KnownValuesRecognizer:
    """Build a recognizer from literal values or a lazy loader."""
    return KnownValuesRecognizer(
        values, namespace=namespace, min_length=min_length, case_sensitive=case_sensitive
    )


_IBAN = r"\b[A-Z]{2}[0-9]{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7} [A-Z0-9]{1,4})\b"
_INTERNATIONAL_PHONE = r"(?<![\w+])\+[1-9][0-9]{6,14}(?!\w)"


@lru_cache(maxsize=1)
def _locales() -> Mapping[str, Mapping[str, str | re.Pattern[str]]]:
    from dbcloak.transforms import DEFAULT_PATTERNS

    return {
        "us": {
            "ssn": DEFAULT_PATTERNS["ssn"],
            "phone": (
                r"(?<![\w+])(?:\+?1[ .-]?)?(?:\([0-9]{3}\)|[0-9]{3})"
                r"[ .-]?[0-9]{3}[ .-]?[0-9]{4}(?!\w)"
            ),
            "zip_plus_4": r"(?<![\w-])[0-9]{5}-[0-9]{4}(?![\w-])",
        },
        "uk": {
            "nin": r"(?i)\b[A-Z]{2} ?[0-9]{2} ?[0-9]{2} ?[0-9]{2} ?[A-D]\b",
            "phone": r"(?<![\w+])(?:\+44[ .-]?|0|\(0)(?:[0-9][ .)-]?){9}[0-9](?!\w)",
            "postcode": r"(?i)\b(?:GIR ?0AA|[A-Z]{1,2}[0-9][0-9A-Z]? ?[0-9][A-Z]{2})\b",
        },
        "eu": {"iban": _IBAN, "phone": _INTERNATIONAL_PHONE},
        "global": {
            "email": DEFAULT_PATTERNS["email"],
            "iban": _IBAN,
            "credit_card": DEFAULT_PATTERNS["credit_card"],
            "phone": _INTERNATIONAL_PHONE,
        },
    }


def locale_pack(locale: str) -> RegexRecognizer:
    """Build a recognizer for common sensitive text formats in a supported locale."""
    locales = _locales()
    try:
        patterns = locales[locale]
    except KeyError:
        raise ValueError(
            f"unknown locale {locale!r}; supported locales: {', '.join(locales)}"
        ) from None
    return RegexRecognizer(patterns)
