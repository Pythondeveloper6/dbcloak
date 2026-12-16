"""Render masked rows and local previews."""

import json
from collections.abc import Mapping, Sequence
from html import escape
from typing import Any


def to_json(rows: Sequence[Mapping[str, Any]], *, compact: bool = False) -> str:
    return json.dumps(
        [dict(row) for row in rows],
        default=str,
        ensure_ascii=False,
        indent=None if compact else 2,
        separators=(",", ":") if compact else None,
    )


def _cell(value: Any) -> str:
    text = escape(str(value), quote=False)
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r\n", "<br>")
        .replace("\r", "<br>")
        .replace("\n", "<br>")
    )


def to_markdown(
    rows: Sequence[Mapping[str, Any]],
    *,
    max_rows: int | None = None,
    max_chars: int | None = None,
) -> str:
    if max_rows is not None and max_rows < 0:
        raise ValueError("max_rows must be nonnegative")
    if max_chars is not None and max_chars < 0:
        raise ValueError("max_chars must be nonnegative")

    visible = rows[:max_rows]
    columns = dict.fromkeys(key for row in visible for key in row)
    lines: list[str] = []
    if columns:
        lines = [
            "| " + " | ".join(_cell(key) for key in columns) + " |",
            "| " + " | ".join("---" for _ in columns) + " |",
        ]
        lines.extend(
            "| " + " | ".join(_cell(row.get(key, "")) for key in columns) + " |" for row in visible
        )
    if len(visible) < len(rows):
        lines.extend(["", f"Showing {len(visible)} of {len(rows)} rows."])
    output = "\n".join(lines).strip()
    if max_chars is None or len(output) <= max_chars:
        return output

    note = "… truncated"
    if max_chars < len(note):
        return "…"[:max_chars]
    table = output[: max(0, max_chars - len(note) - 2)].rpartition("\n")[0]
    return f"{table}\n\n{note}" if table.count("\n") >= 1 else note


def format_preview(
    raw_rows: Sequence[Mapping[str, Any]],
    masked_rows: Sequence[Mapping[str, Any]],
    *,
    unmasked_sample: str | None = None,
) -> str:
    lines: list[str] = []
    for index in range(max(len(raw_rows), len(masked_rows))):
        raw = raw_rows[index] if index < len(raw_rows) else {}
        masked = masked_rows[index] if index < len(masked_rows) else {}
        lines.append(f"Row {index + 1}")
        for field in dict.fromkeys((*raw, *masked)):
            before = repr(raw[field]) if field in raw else "<MISSING>"
            after = repr(masked[field]) if field in masked else "<DROPPED>"
            lines.append(f"  {field}: {before} → {after}")
    if unmasked_sample is not None:
        lines.extend(["", "Unmasked sample", unmasked_sample])
    return "\n".join(lines).lstrip("\n")
