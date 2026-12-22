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
# A bracket as a model may write it: plain, backslash-escaped, or an HTML entity.
_OPEN = r"(?:\\?\[|&#91;|&lbrack;)"
_CLOSE = r"(?:\\?\]|&#93;|&rbrack;)"
_WS = r"[ \t]{0,8}"
_NOT_AFTER_OPEN = r"(?<!\[)(?<!&#91;)(?<!&lbrack;)"

# Every shape repair_near_miss_tokens may rewrite. Sessions also defang these in masked data, so
# the defanged form "[ [body] ]" must never match: hence the guards on the short forms.
NEAR_MISS_RE = re.compile(
    r"(?!(?-i:\[\[[a-z][a-z0-9_]{0,31}-[a-z0-9]{4}-[1-9][0-9]{0,9}\]\]))(?:"
    # both brackets on both sides; the only shape that may also have spaces or tabs inside
    rf"{_OPEN}{_OPEN}{_WS}{_BODY}{_WS}{_CLOSE}{_CLOSE}"
    # one closing bracket missing
    rf"|{_OPEN}{_OPEN}{_BODY}{_CLOSE}(?!{_CLOSE})"
    # one opening bracket missing
    rf"|{_NOT_AFTER_OPEN}(?<!\[ )(?<!\[\t)(?<!\[  ){_OPEN}{_BODY}{_CLOSE}{_CLOSE}"
    # single brackets, but not Markdown link text
    rf"|{_NOT_AFTER_OPEN}{_OPEN}{_BODY}{_CLOSE}(?!{_WS}{_CLOSE})(?!\()"
    # no brackets at all, standing alone: anything next to a bracket belongs to the shapes above
    rf"|(?<![\w\[-]){_BODY}(?![\w\](-])(?!\\\])"
    r")",
    re.IGNORECASE | re.ASCII,
)

Resolver = Callable[[str, str], str | None]
"""Called with ``(token, namespace)``; returns the replacement, or ``None`` to keep the token."""


def near_miss_body(match: re.Match[str]) -> str:
    """The lowercased ``namespace-nonce-seq`` part of a ``NEAR_MISS_RE`` match."""
    return next(group for group in match.groups() if group).lower()


def find_tokens(text: str) -> list[str]:
    """All token-shaped strings in ``text``, in order, whether or not they resolve."""
    return [match[0] for match in TOKEN_RE.finditer(text)]


def repair_near_miss_tokens(text: str, resolver: Resolver) -> tuple[str, int]:
    """Rewrite near-miss tokens to their exact form, only where ``resolver`` knows the token.

    Handles spaces inside the brackets, upper or mixed case, one missing bracket, single
    brackets, backslash- or HTML-escaped brackets, and no brackets at all.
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


# Longest raw text held back for a possible near-miss, and for a possible URL or link target.
MAX_NEAR_MISS_HOLD = 96
MAX_URL_HOLD = 2048

# Anything that may still grow into a near-miss, or that still needs its lookahead.
_PARTIAL_NEAR_MISS_RE = re.compile(
    rf"(?:{_OPEN}{_WS})+[a-z0-9_-]{{0,48}}{_WS}(?:{_CLOSE}{_WS}){{0,2}}(?:\\|&[#a-z0-9]{{0,6}})?"
    r"|\\|&[#a-z0-9]{0,6}",
    re.IGNORECASE | re.ASCII,
)
_OPENER_START_RE = re.compile(r"[\[\\&]")
# A trailing word may still grow into a bracket-less token, or decide whether one stands alone.
_WORD_TAIL_RE = re.compile(r"(?<![a-z0-9_-])[a-z0-9_-]{1,48}\Z", re.IGNORECASE | re.ASCII)
_WORD_PAIR_RE = re.compile(r"[a-z0-9_-]{2}", re.IGNORECASE | re.ASCII)
_BEFORE_CLOSE_RE = re.compile(r"[0-9](?=\]|\\|\()")
_GLUE_RE = re.compile(r"[a-z0-9_\[-]\Z", re.IGNORECASE | re.ASCII)
# Cutting right after an opener would hide it from the lookbehinds in NEAR_MISS_RE.
_AFTER_OPEN_RE = re.compile(r"(?:\[|&#91;|&lbrack;)[ \t]{0,2}\Z", re.IGNORECASE)
# Cutting here would hide a following closing bracket from the single-bracket lookahead.
_AFTER_CLOSE_RE = re.compile(r"(?:\]|&#93;|&rbrack;)[ \t]{1,8}\Z", re.IGNORECASE)
# "](" as it looks before or after repair.
_TARGET_RE = re.compile(r"(?:\]|&#93;|&rbrack;)\(", re.IGNORECASE)
_PARTIAL_REFERENCE_RE = re.compile(r" {0,3}(?:\[[^\]\n]*(?:\](?::[ \t]*)?)?)?")


def _near_miss_hold(text: str) -> int:
    """Index where the longest suffix that could still grow into a near-miss begins."""
    for match in _OPENER_START_RE.finditer(text, max(0, len(text) - MAX_NEAR_MISS_HOLD)):
        if _PARTIAL_NEAR_MISS_RE.fullmatch(text, match.start()):
            return match.start()
    word = _WORD_TAIL_RE.search(text, max(0, len(text) - MAX_TOKEN_LENGTH))
    return word.start() if word else len(text)


def _raw_targets(text: str) -> list[tuple[int, float]]:
    """Link-target spans of raw ``text``; an unclosed one ends at infinity."""
    spans: list[tuple[int, float]] = []
    pos = 0
    while opener := _TARGET_RE.search(text, pos):
        pos, depth = opener.end(), 1
        while pos < len(text) and depth and not text.startswith("\n\n", pos):
            depth += {"(": 1, ")": -1}.get(text[pos], 0)
            pos += 1
        closed = not depth or pos < len(text)
        spans.append((opener.end() - 1, pos if closed else float("inf")))
    return spans


class _AdvancedStreamParser:
    """Bounded streaming form of near-miss repair followed by URL-aware token resolution.

    Only raw input is buffered. A segment is cut off where no token, near-miss, URL or link
    target can straddle the cut, then repaired, resolved and emitted exactly once.

    shortcut: with a blocker, text is released at whitespace (or after MAX_URL_HOLD), and a URL
    or target longer than MAX_URL_HOLD blocks up to its end. Use an incremental Markdown parser
    if word-level latency or that over-blocking matters.
    """

    def __init__(
        self, resolver: Resolver, blocker: Resolver | None, repair_resolver: Resolver | None
    ) -> None:
        self._resolver = resolver
        self._blocker = blocker
        self._repair = repair_resolver
        self._pending = ""
        self._line_start = True
        # The last emitted character would stop a bracket-less token from standing alone.
        self._glued = False
        # None: normal. 0: inside an overlong URL. >0: paren depth of an overlong link target.
        self._depth: int | None = None

    def _emit(self, end: int, *, blocked: bool = False) -> str:
        segment, self._pending = self._pending[:end], self._pending[end:]
        if not segment:
            return ""
        line_start, self._line_start = self._line_start, segment.endswith("\n")
        glued, self._glued = self._glued, bool(_GLUE_RE.search(segment))
        if self._repair is not None:
            # "_" stands in for the character already emitted, so lookbehinds still see it.
            pad = "_" if glued else ""
            segment = repair_near_miss_tokens(pad + segment, self._repair)[0][len(pad) :]
        if self._blocker is None:
            return parse_text(segment, self._resolver)
        if blocked:
            return parse_text(segment, self._blocker)
        # The pad stops "^" from seeing a reference definition in the middle of a line.
        pad = "" if line_start else "x"
        out: list[str] = []
        pos = 0
        for begin, stop in url_spans(pad + segment):
            begin, stop = begin - len(pad), stop - len(pad)
            out.append(parse_text(segment[pos:begin], self._resolver))
            out.append(parse_text(segment[begin:stop], self._blocker))
            pos = stop
        out.append(parse_text(segment[pos:], self._resolver))
        return "".join(out)

    def _cut(self, limit: int) -> int:
        """The last safe place to split the pending text, at or before ``limit``."""
        text = self._pending
        matches = [m.span() for m in NEAR_MISS_RE.finditer(text)]
        targets = _raw_targets(text) if self._blocker is not None else []
        for i in range(limit, 0, -1):
            if any(a < i < b for a, b in matches) or any(a < i < b for a, b in targets):
                continue
            if _WORD_PAIR_RE.fullmatch(text[i - 1 : i + 1]) or _BEFORE_CLOSE_RE.match(text, i - 1):
                continue
            if _AFTER_OPEN_RE.search(text, max(0, i - 10), i):
                continue
            if _AFTER_CLOSE_RE.search(text, max(0, i - 15), i):
                continue
            if self._blocker is not None:
                if not text[i - 1].isspace():
                    continue
                newline = text.rfind("\n", 0, i)
                line = text[newline + 1 : i]
                at_line_start = newline >= 0 or self._line_start
                if line and at_line_start and _PARTIAL_REFERENCE_RE.fullmatch(line):
                    continue
            return i
        return 0

    def _overflow(self) -> str:
        text = self._pending
        if self._blocker is not None:
            starts = [m.start() for m in [_URL_RE.search(text)] if m]
            starts += [m.end() - 1 for m in [_TARGET_RE.search(text)] if m]
            if starts:
                out = self._emit(min(starts))
                self._depth = 0
                if self._pending.startswith("("):
                    self._depth = 1
                    out += parse_text(self._pending[:1], self._blocker)
                    self._pending = self._pending[1:]
                return out + self._drain_blocked(final=False)
        end = len(text) - MAX_NEAR_MISS_HOLD
        matches = [m.span() for m in NEAR_MISS_RE.finditer(text)]
        while end > 1 and (text[end] == "(" or any(a < end < b for a, b in matches)):
            end -= 1
        return self._emit(end)

    def _drain_blocked(self, *, final: bool) -> str:
        text = self._pending
        safe = len(text) if final else min(_near_miss_hold(text), max(0, len(text) - 8))
        for pattern in (TOKEN_RE, NEAR_MISS_RE):
            for match in pattern.finditer(text):
                if match.start() < safe < match.end():
                    safe = match.start()
        pos, depth = 0, self._depth or 0
        while pos < safe:
            if depth == 0:
                if text[pos].isspace():
                    break
                if (opener := _TARGET_RE.match(text, pos)) is not None:
                    pos, depth = opener.end(), 1
                    continue
            elif text.startswith("\n\n", pos):
                depth = 0
                break
            else:
                depth += {"(": 1, ")": -1}.get(text[pos], 0)
            pos += 1
        ended = pos < safe
        self._depth = None if ended or final else depth
        return self._emit(pos, blocked=True)

    def feed(self, chunk: str) -> str:
        self._pending += chunk
        out = ""
        if self._depth is not None:
            out = self._drain_blocked(final=False)
            if self._depth is not None:
                return out
        overlong = len(self._pending) > MAX_URL_HOLD
        if self._blocker is None or overlong or any(c.isspace() for c in chunk):
            out += self._emit(self._cut(_near_miss_hold(self._pending)))
            if len(self._pending) > MAX_URL_HOLD:
                out += self._overflow()
        return out

    def finish(self) -> str:
        out = self._drain_blocked(final=True) if self._depth is not None else ""
        return out + self._emit(len(self._pending))


def _stream_parser(
    resolver: Resolver, blocker: Resolver | None, repair_resolver: Resolver | None
) -> TokenStreamParser | _AdvancedStreamParser:
    if blocker is None and repair_resolver is None:
        return TokenStreamParser(resolver)
    return _AdvancedStreamParser(resolver, blocker, repair_resolver)


def parse_stream(
    chunks: Iterable[str],
    resolver: Resolver,
    *,
    blocker: Resolver | None = None,
    repair_resolver: Resolver | None = None,
) -> Iterator[str]:
    """Resolve tokens in a chunked text.

    ``blocker`` resolves tokens inside URLs and link targets instead of ``resolver``.
    ``repair_resolver`` enables :func:`repair_near_miss_tokens` ahead of resolution.
    """
    parser = _stream_parser(resolver, blocker, repair_resolver)
    for chunk in chunks:
        if out := parser.feed(chunk):
            yield out
    if tail := parser.finish():
        yield tail


async def aparse_stream(
    chunks: AsyncIterable[str],
    resolver: Resolver,
    *,
    blocker: Resolver | None = None,
    repair_resolver: Resolver | None = None,
) -> AsyncIterator[str]:
    """Async form of :func:`parse_stream`."""
    parser = _stream_parser(resolver, blocker, repair_resolver)
    async for chunk in chunks:
        if out := parser.feed(chunk):
            yield out
    if tail := parser.finish():
        yield tail
