import re

import pytest

from dbcloak.recognizers import (
    KnownValuesRecognizer,
    Recognizer,
    RegexRecognizer,
    known_values,
    locale_pack,
    merge_spans,
)


def test_regex_recognizer() -> None:
    recognizer = RegexRecognizer(
        {"first": "Alex", "full": re.compile("alex smith", re.IGNORECASE), "empty": r"\b"},
        namespace_prefix="pii",
    )
    assert isinstance(recognizer, Recognizer)
    assert recognizer.find("Alex Smith met Alex") == [(0, 10, "pii_full"), (15, 19, "pii_first")]


@pytest.mark.parametrize("namespace", ["", "Invalid", "two-words", "x" * 33])
def test_invalid_namespace(namespace: str) -> None:
    with pytest.raises(ValueError, match="invalid namespace"):
        RegexRecognizer({namespace: "example"})
    with pytest.raises(ValueError, match="invalid namespace"):
        known_values([], namespace=namespace)


def test_known_values_boundaries_and_longest_match() -> None:
    recognizer = KnownValuesRecognizer(["", "Al", "Alex", "Alex Smith"], min_length=2)
    assert recognizer.find("Alice, AL, alex smith, Alex") == [
        (7, 9, "person"),
        (11, 21, "person"),
        (23, 27, "person"),
    ]


def test_known_values_lazy_loader() -> None:
    calls = 0

    def load_names() -> list[str]:
        nonlocal calls
        calls += 1
        return ["Al", "Alex", "Alex."]

    recognizer = known_values(load_names, namespace="name", case_sensitive=True)
    assert calls == 0
    assert recognizer.find("Al ALEX Alex.") == [(8, 13, "name")]
    assert recognizer.find("Alex") == [(0, 4, "name")]
    assert calls == 1


@pytest.mark.parametrize(
    ("locale", "samples"),
    [
        ("us", [("123-45-6789", "ssn"), ("(202) 555-0123", "phone"), ("12345-6789", "zip_plus_4")]),
        ("uk", [("AB 12 34 56 C", "nin"), ("+44 20 7946 0958", "phone"), ("SW1A 1AA", "postcode")]),
        ("eu", [("DE89 3704 0044 0532 0130 00", "iban"), ("+442079460958", "phone")]),
        (
            "global",
            [
                ("person@example.test", "email"),
                ("GB82WEST12345698765432", "iban"),
                ("4111 1111 1111 1111", "credit_card"),
                ("+12025550123", "phone"),
            ],
        ),
    ],
)
def test_locale_packs(locale: str, samples: list[tuple[str, str]]) -> None:
    recognizer = locale_pack(locale)
    text = "; ".join(value for value, _ in samples)
    assert [
        (text[start:end], namespace) for start, end, namespace in recognizer.find(text)
    ] == samples


def test_unknown_locale_lists_supported_locales() -> None:
    with pytest.raises(ValueError, match=r"unknown locale .*us, uk, eu, global"):
        locale_pack("unknown")


def test_merge_spans_resolves_overlaps_and_preserves_adjacency() -> None:
    assert merge_spans(
        [
            (2, 8, "later"),
            (6, 10, "shorter"),
            (1, 7, "earlier"),
            (0, 3, "shorter"),
            (7, 11, "adjacent"),
            (12, 12, "empty"),
        ]
    ) == [(1, 7, "earlier"), (7, 11, "adjacent")]


def test_scrub_text_with_known_values_and_locale_pack() -> None:
    from dbcloak import Masker, Policy
    from dbcloak import transforms as t

    policy = Policy(
        {
            "notes": {
                "id": t.keep(),
                "body": t.scrub_text(
                    recognizers=[
                        t.known_values(["Alex Smith", "Maya Lin"], namespace="person"),
                        t.locale_pack("uk"),
                    ]
                ),
            }
        }
    )
    masker = Masker(policy)
    with masker.session() as s:
        batch = s.mask(
            [{"id": 1, "body": "Spoke with Alex Smith at SW1A 1AA (NI QQ123456C)."}],
            source="notes",
        )
        masked_body = batch.to_dicts()[0]["body"]
        assert "Alex Smith" not in masked_body
        assert "SW1A 1AA" not in masked_body
        assert "QQ123456C" not in masked_body
        assert s.unmask(masked_body) == "Spoke with Alex Smith at SW1A 1AA (NI QQ123456C)."


def test_mask_text_user_prompt_roundtrip_with_tool_args() -> None:
    from dbcloak import Masker, Policy
    from dbcloak import transforms as t

    policy = Policy({"contacts": {"name": t.token("person"), "email": t.token("email")}})
    masker = Masker(policy)
    names = t.known_values(["Alex Smith", "Grace Hopper"], namespace="person")

    with masker.session() as s:
        masked_prompt = s.mask_text("How is Alex Smith doing?", recognizers=[names])
        assert "Alex Smith" not in masked_prompt
        tokens = s.find_tokens(masked_prompt)
        assert len(tokens) == 1
        assert tokens[0].startswith("[[person-")

        # Tool call receives the real name via unmask_args!
        real_args = s.unmask_args({"name": tokens[0]}, allow={"name": "person"})
        assert real_args == {"name": "Alex Smith"}

        # And unmask restores the final answer
        assert s.unmask(f"{tokens[0]} is on track.") == "Alex Smith is on track."
