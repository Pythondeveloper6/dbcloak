"""Recognize sensitive values in free text without changing the text."""

from __future__ import annotations

import re
import time
from bisect import bisect_left
from collections.abc import Callable, Iterable, Mapping, Sequence
from functools import lru_cache
from itertools import chain
from threading import Lock
from typing import Any, Protocol, runtime_checkable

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
# Equivalences used by IGNORECASE that need a single-character canonical key.
_REGEX_CASE_EQUIVALENTS = str.maketrans("İıΐΰﬅ", "iiΐΰﬆ")


# Arabic letters that are routinely written for one another, and marks that are routinely omitted:
# vowel signs, tatweel and invisible direction/joiner characters.
_LETTER_VARIANTS = str.maketrans("أإآٱىةؤئیک", "اااايهوييك")
_MARKS = re.compile("[ؐ-ًؚ-ٰٟۖ-ۭـ​-‏]+")


def _fold(text: str) -> tuple[str, list[int] | None]:
    """Fold spelling variants; also return each folded character's index in ``text`` if it moved."""
    if text.isascii():
        return text, None
    if not _MARKS.search(text):
        return text.translate(_LETTER_VARIANTS), None
    positions = [i for i, char in enumerate(text) if not _MARKS.match(char)]
    return "".join(text[i] for i in positions).translate(_LETTER_VARIANTS), positions


def _validate_namespace(namespace: str) -> None:
    if not _NAMESPACE.fullmatch(namespace):
        raise ValueError(f"invalid namespace {namespace!r}: must match ^[a-z][a-z0-9_]{{0,31}}$")


def _trie_regex(terms: Sequence[str], *, ignore_case: bool = False) -> str:
    """Compile terms into a prefix-factored, longest-first regex alternation."""
    root: dict[str, Any] = {}
    for term in terms:
        node = root
        for raw_ch in term:
            ch = raw_ch.lower() if (ignore_case and raw_ch.isascii()) else raw_ch
            node = node.setdefault(ch, {})
        node[""] = None

    def render(node: dict[str, Any]) -> str:
        # Collapse single-child non-terminal chains iteratively to keep regex shallow.
        prefix: list[str] = []
        while len(node) == 1 and "" not in node:
            ch, nxt = next(iter(node.items()))
            prefix.append(re.escape(ch))
            node = nxt
        optional = "" in node
        children = [(k, v) for k, v in node.items() if k != ""]
        if not children:
            return "".join(prefix)
        if len(children) == 1:
            ch, nxt = children[0]
            body = re.escape(ch) + render(nxt)
            if optional:
                is_single = len(body) == 1 or (body.startswith("\\") and len(body) == 2)
                body = f"{body}?" if is_single else f"(?:{body})?"
        else:
            parts = [re.escape(ch) + render(nxt) for ch, nxt in children]
            parts.sort(key=lambda p: (-len(p), p))
            body = f"(?:{'|'.join(parts)})" + ("?" if optional else "")
        return "".join(prefix) + body

    return render(root)


@runtime_checkable
class Recognizer(Protocol):
    def find(self, text: str) -> list[Span]:
        """Return non-overlapping (start, end, namespace) spans in text."""
        ...


def as_recognizers(value: Recognizer | Sequence[Recognizer]) -> Sequence[Recognizer]:
    """Accept one recognizer wherever a sequence of them is expected."""
    return (value,) if isinstance(value, Recognizer) else value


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
        self,
        patterns: Mapping[str, str | re.Pattern[str]],
        *,
        namespace_prefix: str = "",
        name: str | None = None,
    ) -> None:
        self._name = name
        self._locale: str | None = None
        self._patterns: list[tuple[str, re.Pattern[str]]] = []
        for name, pattern in patterns.items():
            _validate_namespace(name)
            namespace = f"{namespace_prefix}_{name}" if namespace_prefix else name
            _validate_namespace(namespace)
            self._patterns.append((namespace, re.compile(pattern)))

    def describe(self) -> dict[str, Any]:
        if self._locale is not None:
            return {"kind": "locale", "locale": self._locale}
        return {
            "kind": "regex",
            "namespaces": [namespace for namespace, _ in self._patterns],
            "name": self._name,
        }

    def find(self, text: str) -> list[Span]:
        return merge_spans(
            [
                (match.start(), match.end(), namespace)
                for namespace, pattern in self._patterns
                for match in pattern.finditer(text)
            ]
        )


class KnownValuesRecognizer:
    """Find literal values delimited by the edges of the text or non-word characters.

    Arabic spelling variants (hamza forms, ta marbuta, alef maksura, vowel marks, tatweel) match
    each other. ``parts=True`` also matches each word of a value on its own, with its own token.
    """

    def __init__(
        self,
        values: Iterable[str] | Callable[[], Iterable[str]],
        *,
        namespace: str = "person",
        min_length: int = 3,
        case_sensitive: bool = False,
        aliases: Mapping[str, str] | None = None,
        ttl: float | None = None,
        name: str | None = None,
        parts: bool = False,
    ) -> None:
        _validate_namespace(namespace)
        self._parts = parts
        self._namespace = namespace
        self._min_length = min_length
        self._flags = 0 if case_sensitive else re.IGNORECASE
        self._name = name
        self._aliases = dict(aliases or {})
        self._ttl = ttl
        self._loader = values if callable(values) else None
        self._values = () if callable(values) else tuple(values)
        self._lock = Lock()
        self._compiled: tuple[re.Pattern[str] | None, dict[str, str]] | None = None
        self._loaded_at = 0.0

    def describe(self) -> dict[str, Any]:
        described = {"kind": "known_values", "namespace": self._namespace, "name": self._name}
        return {**described, "parts": True} if self._parts else described

    def _key(self, text: str) -> str:
        if not self._flags or text.isascii():
            return text.lower() if self._flags else text
        return "".join(
            folded if len(folded) == 1 else char.lower()
            for char in text.translate(_REGEX_CASE_EQUIVALENTS)
            for folded in (char.casefold(),)
        )

    def _refresh(self) -> None:
        values = tuple(self._loader() if self._loader is not None else self._values)
        # After the full values, so a whole value wins over a word of another one.
        words = [word for value in values for word in value.split()] if self._parts else []
        canonical: dict[str, str] = {}
        terms: list[str] = []
        entries = ((value, value) for value in chain(values, words))
        for raw, value in chain(self._aliases.items(), entries):
            term = _fold(raw)[0]
            if term and (len(term) >= self._min_length or raw in self._aliases):
                key = self._key(term)
                if key not in canonical:
                    canonical[key] = value
                    terms.append(term)
        pattern = None
        if terms:
            alternation = _trie_regex(terms, ignore_case=bool(self._flags))
            pattern = re.compile(rf"(?<!\w)(?=({alternation})(?!\w))", self._flags)
        self._compiled = pattern, canonical
        self._loaded_at = time.monotonic()

    def reload(self) -> None:
        """Refresh values immediately, including those supplied by a callable loader."""
        with self._lock:
            self._refresh()

    def find_canonical(self, text: str) -> list[tuple[int, int, str, str]]:
        """Return match spans with their namespace and canonical spelling."""
        with self._lock:
            if self._compiled is None or (
                self._loader is not None
                and self._ttl is not None
                and time.monotonic() - self._loaded_at >= self._ttl
            ):
                self._refresh()
            assert self._compiled is not None
            pattern, canonical = self._compiled
        if pattern is None:
            return []
        folded, positions = _fold(text)
        spans = [(m.start(1), m.end(1), self._namespace) for m in pattern.finditer(folded)]
        found = []
        for start, end, namespace in merge_spans(spans):
            value = canonical[self._key(folded[start:end])]
            if positions is not None:
                start, end = positions[start], positions[end - 1] + 1
                if marks := _MARKS.match(text, end):
                    end = marks.end()  # marks on the last letter belong to the match
            found.append((start, end, namespace, value))
        return found

    def find(self, text: str) -> list[Span]:
        return [(s, e, ns) for s, e, ns, _ in self.find_canonical(text)]


def known_values(
    values: Iterable[str] | Callable[[], Iterable[str]],
    *,
    namespace: str = "person",
    min_length: int = 3,
    case_sensitive: bool = False,
    aliases: Mapping[str, str] | None = None,
    ttl: float | None = None,
    name: str | None = None,
    parts: bool = False,
) -> KnownValuesRecognizer:
    """Build a recognizer from literal values or a lazy loader."""
    return KnownValuesRecognizer(
        values,
        namespace=namespace,
        min_length=min_length,
        case_sensitive=case_sensitive,
        aliases=aliases,
        ttl=ttl,
        name=name,
        parts=parts,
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
    recognizer = RegexRecognizer(patterns)
    recognizer._locale = locale
    return recognizer
