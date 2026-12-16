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

Resolver = Callable[[str, str], str | None]
"""Called with ``(token, namespace)``; returns the replacement, or ``None`` to keep the token."""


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
