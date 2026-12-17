"""Measure whether model replies preserve masked tokens."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from dbcloak.parser import NEAR_MISS_RE, find_tokens, near_miss_body, repair_near_miss_tokens

if TYPE_CHECKING:
    from dbcloak.session import MaskSession
    from dbcloak.types import SourceKey


@dataclass(frozen=True, slots=True)
class FidelityReport:
    total_tokens: int
    intact: int
    altered: int
    dropped: int
    invented: int
    runs: int
    per_prompt: Mapping[str, Mapping[str, int]]
    altered_details: tuple[tuple[str, str], ...] = ()

    @property
    def fidelity_rate(self) -> float:
        return self.intact / self.total_tokens if self.total_tokens else 1.0


def fidelity_check(
    session: MaskSession,
    rows: Any,
    *,
    source: SourceKey | None = None,
    call_model: Callable[[str, str], str],
    prompts: Sequence[str],
    runs: int = 1,
    max_rows: int = 1000,
    input_format: Literal["markdown", "json"] = "markdown",
) -> FidelityReport:
    """Score distinct tokens per reply and aggregate repeated trials by prompt."""
    batch = session.mask(rows, source=source, max_rows=max_rows)
    payload = batch.to_json() if input_format == "json" else batch.to_markdown()
    expected = set(find_tokens(payload))
    totals = dict.fromkeys(("total_tokens", "intact", "altered", "dropped", "invented"), 0)
    per_prompt: dict[str, dict[str, int]] = {}

    altered_details: list[tuple[str, str]] = []

    for prompt in prompts:
        counts = per_prompt.setdefault(prompt, dict.fromkeys(totals, 0))
        for _ in range(runs):
            reply = call_model(session.prompt_hint(), f"{prompt}\n\n{payload}")
            found = set(find_tokens(reply))
            intact = len(expected & found)
            repaired, repair_count = repair_near_miss_tokens(
                reply, lambda token, _: token if token in expected else None
            )
            altered_tokens = expected.intersection(find_tokens(repaired)) - found
            if repair_count:
                for match in NEAR_MISS_RE.finditer(reply):
                    token = f"[[{near_miss_body(match)}]]"
                    if token in altered_tokens:
                        altered_details.append((token, match[0]))
            altered = len(altered_tokens)
            trial = {
                "total_tokens": len(expected),
                "intact": intact,
                "altered": altered,
                "dropped": len(expected) - intact - altered,
                "invented": sum(session._lookup(token) is None for token in found - expected),
            }
            for key, count in trial.items():
                counts[key] += count
                totals[key] += count

    return FidelityReport(
        total_tokens=totals["total_tokens"],
        intact=totals["intact"],
        altered=totals["altered"],
        dropped=totals["dropped"],
        invented=totals["invented"],
        runs=runs,
        per_prompt=per_prompt,
        altered_details=tuple(altered_details),
    )
