from __future__ import annotations

import pytest

from dbcloak import Masker, Policy, known_values
from dbcloak import transforms as t


@pytest.mark.parametrize(
    "written",
    [
        "احمد ابراهيم",
        "أَحْمَد إِبْرَاهِيمُ",
        "أحمـــد إبراهيم",
        "أحمد‏ إبراهيم",
    ],
)
def test_arabic_spelling_variants_match_with_exact_spans(written: str) -> None:
    text = f"اتصل {written} اليوم"
    [(start, end, _)] = known_values(["أحمد إبراهيم"]).find(text)
    assert text[start:end] == written


def test_variants_share_one_token_and_restore_the_listed_spelling() -> None:
    names = known_values(["فاطمة"])
    session = Masker(Policy({"r": {"note": t.scrub_text(recognizers=names)}})).session()
    [row] = session.mask([{"note": "فاطمه ثم فاطمة"}], source="r").to_dicts()
    first, _, second = row["note"].partition(" ثم ")
    assert first == second
    assert session.unmask(first) == "فاطمة"


def test_parts_are_opt_in_and_keep_their_own_value() -> None:
    assert known_values(["Alex Smith"]).find("call Alex") == []
    names = known_values(["Alex Smith", "محمد علي"], parts=True)
    found = names.find_canonical("Alex, محمد and Alex Smith")
    assert [value for *_, value in found] == ["Alex", "محمد", "Alex Smith"]


def test_parts_change_the_descriptor() -> None:
    assert "parts" not in known_values(["Alex"]).describe()
    assert known_values(["Alex"], parts=True).describe()["parts"] is True
