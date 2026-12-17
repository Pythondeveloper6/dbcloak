"""Streamed repair and URL blocking must match the whole-text result, however text is chunked."""

from __future__ import annotations

import asyncio
import random

import pytest

from dbcloak.parser import (
    MAX_NEAR_MISS_HOLD,
    MAX_URL_HOLD,
    _AdvancedStreamParser,
    aparse_stream,
    parse_stream,
    parse_text,
    repair_near_miss_tokens,
    url_spans,
)

TOKEN = "[[user-abcd-1]]"
VALUE = "Sample Person"


def resolve(token: str, _namespace: str) -> str | None:
    return VALUE if token == TOKEN else None


def block(token: str, _namespace: str) -> str | None:
    return "[blocked]" if token == TOKEN else None


def known(token: str, _namespace: str) -> str | None:
    return token if token == TOKEN else None


def stream(chunks: list[str], **kwargs: object) -> str:
    sync = "".join(parse_stream(chunks, resolve, **kwargs))  # type: ignore[arg-type]

    async def source():
        for chunk in chunks:
            yield chunk

    async def collect() -> str:
        return "".join([out async for out in aparse_stream(source(), resolve, **kwargs)])  # type: ignore[arg-type]

    assert asyncio.run(collect()) == sync
    return sync


def whole(text: str, *, repair: bool, urls: bool) -> str:
    if repair:
        text, _ = repair_near_miss_tokens(text, known)
    out, pos = [], 0
    for start, end in url_spans(text) if urls else ():
        out += [parse_text(text[pos:start], resolve), parse_text(text[start:end], block)]
        pos = end
    return "".join([*out, parse_text(text[pos:], resolve)])


@pytest.mark.parametrize(
    "damaged",
    [
        "[[ user-abcd-1 ]]",
        "[[USER-ABCD-1]]",
        "[user-abcd-1]",
        r"\[\[user-abcd-1\]\]",
        "&#91;&#91;user-abcd-1&#93;&#93;",
    ],
)
@pytest.mark.parametrize("urls", [False, True])
def test_repair_one_character_chunks(damaged: str, urls: bool) -> None:
    text = f"Hello {damaged}, bye."
    kwargs = {"repair_resolver": known, "blocker": block if urls else None}
    assert stream(list(text), **kwargs) == f"Hello {VALUE}, bye."


def test_blocked_url_then_prose_one_character_chunks() -> None:
    text = f"![img](https://evil.example/?q={TOKEN}) and {TOKEN}"
    assert stream(list(text), blocker=block) == (
        f"![img](https://evil.example/?q=[blocked]) and {VALUE}"
    )


@pytest.mark.parametrize("urls, repair", [(True, False), (False, True), (True, True)])
def test_matches_whole_text_for_random_chunking(urls: bool, repair: bool) -> None:
    pieces = [
        TOKEN, "[[ user-abcd-1 ]]", "[user-abcd-1]", "[ [user-abcd-1] ]", "[[user-abcd-1]",
        "[user-abcd-1]]", "&#91;&#91;user-abcd-1&#93;&#93;", r"\[\[user-abcd-1\]\]", "[[x-abcd-9]]",
        "https://e.example/?q=", "//e.example/", "[a](", "![i](", "[l]: ", "   [r r]:", ")", "(",
        " ", "\n", "\n\n", "word", "[", "]", ":", "http:", "&", "\\", "&#91;", "&#93;(",
    ]  # fmt: skip
    rng = random.Random(7)
    for _ in range(1500):
        text = "".join(rng.choices(pieces, k=rng.randint(1, 14)))
        cuts = sorted(rng.sample(range(len(text) + 1), k=rng.randint(0, min(8, len(text)))))
        chunks = [text[a:b] for a, b in zip([0, *cuts], [*cuts, len(text)], strict=True)]
        kwargs = {"blocker": block if urls else None, "repair_resolver": known if repair else None}
        expected = whole(text, repair=repair, urls=urls)
        assert stream(chunks, **kwargs) == expected, text
        assert stream(list(text), **kwargs) == expected, text


@pytest.mark.parametrize(
    "head, filler", [("see [x](", "a "), ("see https://evil.example/", "a"), ("see //h/", "a")]
)
def test_long_url_is_bounded_and_fails_closed(head: str, filler: str) -> None:
    parser = _AdvancedStreamParser(resolve, block, known)
    text = head + filler * (2 * MAX_URL_HOLD) + TOKEN
    out, longest = [], 0
    for char in text:
        out.append(parser.feed(char))
        longest = max(longest, len(parser._pending))
    assert longest <= MAX_URL_HOLD
    out.append(parser.finish())
    assert "".join(out) == text.replace(TOKEN, "[blocked]")


def test_overlong_target_releases_after_it_closes() -> None:
    body = "a" * (MAX_URL_HOLD + 500)
    text = f"[x]({body}{TOKEN}) then {TOKEN}"
    assert stream(list(text), blocker=block) == f"[x]({body}[blocked]) then {VALUE}"


@pytest.mark.parametrize("urls", [False, True])
def test_false_start_does_not_stall_and_flushes_at_eof(urls: bool) -> None:
    parser = _AdvancedStreamParser(resolve, block if urls else None, known)
    bound = MAX_URL_HOLD if urls else MAX_NEAR_MISS_HOLD
    text = "[" + "z" * (2 * MAX_URL_HOLD)
    out, longest = [], 0
    for char in text:
        out.append(parser.feed(char))
        longest = max(longest, len(parser._pending))
    assert longest <= bound
    assert any(out)
    out.append(parser.finish())
    assert "".join(out) == text
    assert stream(["tail [[user-ab"], blocker=block, repair_resolver=known) == "tail [[user-ab"
