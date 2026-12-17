"""Bounded, linear-time token parser shared by sync, streaming and async unmasking."""

from __future__ import annotations

import re
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable, Iterator

MAX_TOKEN_LENGTH = 64

TOKEN_RE = re.compile(r"\[\[([a-z][a-z0-9_]{0,31})-([a-z0-9]{4})-([1-9][0-9]{0,9})\]\]")

# Every proper prefix of a valid token. A token contains "[" only in its first two characters.
_PREFIX_RE = re.compile(
    r"\[(?:\[(?:[a-z][a-z0-9_]{0,31}(?:-(?:[a-z0-9]{0,3}"
    r"|[a-z0-9]{4}(?:-(?:[1-9][0-9]{0,9}\]?)?)?))?)?)?"
)

_BODY = r"([a-z][a-z0-9_]{0,31}-[a-z0-9]{4}-[1-9][0-9]{0,9})"

# Spaces or tabs inside the brackets, or one missing closing bracket. Never both.
NEAR_MISS_RE = re.compile(
    rf"\[\[(?:(?:[ \t]{{1,8}}{_BODY}[ \t]{{0,8}}|{_BODY}[ \t]{{1,8}})\]\]|{_BODY}\](?!\]))"
)

Resolver = Callable[[str, str], str | None]
"""Called with ``(token, namespace)``; returns the replacement, or ``None`` to keep the token."""


def near_miss_body(match: re.Match[str]) -> str:
    """The ``namespace-nonce-seq`` part of a ``NEAR_MISS_RE`` match."""
    return str(match[1] or match[2] or match[3])


def find_tokens(text: str) -> list[str]:
    """All token-shaped strings in ``text``, in order, whether or not they resolve."""
    return [match[0] for match in TOKEN_RE.finditer(text)]


def repair_near_miss_tokens(text: str, resolver: Resolver) -> tuple[str, int]:
    """Rewrite near-miss tokens to their exact form, only where ``resolver`` knows the token.

    Returns ``(repaired_text, repair_count)``. Values are not substituted.
    """
    count = 0

    def repair(match: re.Match[str]) -> str:
        nonlocal count
        body = near_miss_body(match)
        token = f"[[{body}]]"
        if resolver(token, body.partition("-")[0]) is None:
            return match[0]
        count += 1
        return token

    return NEAR_MISS_RE.sub(repair, text), count


# A scheme-qualified or protocol-relative URL, or a Markdown reference-link definition.
_URL_RE = re.compile(r"(?:https?:)?//\S*|^ {0,3}\[[^\]\n]+\]:[ \t]*\S*", re.I | re.M)


def url_spans(text: str) -> list[tuple[int, int]]:
    """Sorted, non-overlapping spans of ``text`` covering URLs and Markdown link/image targets.

    shortcut: lexical, on the masked text; HTML attributes without ``//`` and URLs assembled from
    restored values are not seen. Use a real renderer-side allowlist if those matter.
    """
    spans = [match.span() for match in _URL_RE.finditer(text)]
    pos = 0
    while (start := text.find("](", pos)) >= 0:
        pos, depth = start + 2, 1
        # An unclosed target runs to the end of the paragraph, to fail closed.
        while pos < len(text) and depth and not text.startswith("\n\n", pos):
            depth += {"(": 1, ")": -1}.get(text[pos], 0)
            pos += 1
        spans.append((start + 2, pos))
    merged: list[tuple[int, int]] = []
    for begin, end in sorted(spans):
        if merged and begin <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((begin, end))
    return merged


class TokenStreamParser:
    """Incremental scanner. Its only state is a pending tail shorter than MAX_TOKEN_LENGTH.

    Resolved output is emitted and never looked at again, so restored values are not re-scanned.
    """

    __slots__ = ("_pending", "_resolver")

    def __init__(self, resolver: Resolver) -> None:
        self._resolver = resolver
        self._pending = ""

    def feed(self, chunk: str) -> str:
        text = self._pending + chunk
        out: list[str] = []
        pos = 0
        for match in TOKEN_RE.finditer(text):
            out.append(text[pos : match.start()])
            replacement = self._resolver(match[0], match[1])
            out.append(match[0] if replacement is None else replacement)
            pos = match.end()
        hold = _holdback_start(text, pos)
        out.append(text[pos:hold])
        self._pending = text[hold:]
        return "".join(out)

    def finish(self) -> str:
        tail, self._pending = self._pending, ""
        return tail


def _holdback_start(text: str, pos: int) -> int:
    """Index where the longest suffix that could still grow into a token begins."""
    end = len(text)
    last = text.rfind("[", max(pos, end - MAX_TOKEN_LENGTH))
    if last < 0:
        return end
    for start in (last - 1, last):
        if start >= pos and _PREFIX_RE.fullmatch(text, start):
            return start
    return end


def parse_text(text: str, resolver: Resolver) -> str:
    parser = TokenStreamParser(resolver)
    return parser.feed(text) + parser.finish()


def parse_stream(chunks: Iterable[str], resolver: Resolver) -> Iterator[str]:
    parser = TokenStreamParser(resolver)
    for chunk in chunks:
        if out := parser.feed(chunk):
            yield out
    if tail := parser.finish():
        yield tail


async def aparse_stream(chunks: AsyncIterable[str], resolver: Resolver) -> AsyncIterator[str]:
    parser = TokenStreamParser(resolver)
    async for chunk in chunks:
        if out := parser.feed(chunk):
            yield out
    if tail := parser.finish():
        yield tail
