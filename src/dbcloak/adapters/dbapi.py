"""Extraction for PEP 249 cursors."""

from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from dbcloak.adapters.mapping import bounded
from dbcloak.adapters.sqlalchemy import is_result
from dbcloak.exceptions import ExtractionError


class DBAPIAdapter:
    def can_handle(self, data: Any) -> bool:
        return hasattr(data, "fetchmany") and hasattr(data, "description") and not is_result(data)

    def source(self, data: Any) -> None:
        return None

    def rows(
        self,
        data: Any,
        fields: Sequence[str] | None,
        limit: int,
        *,
        nested_fields: Mapping[str, Sequence[str]] | None = None,
    ) -> Iterator[Mapping[str, Any]]:
        description = data.description
        if description is None:
            raise ExtractionError(
                "Cursor has no result description. Execute a row-returning query."
            )
        names = [column[0] for column in description]
        if len(set(names)) != len(names):
            raise ExtractionError("Duplicate cursor column names. Use unique aliases.")
        for row in bounded(data.fetchmany(limit + 1), limit):
            try:
                yield dict(zip(names, row, strict=True))
            except ValueError as exc:
                raise ExtractionError("Cursor row does not match its column description") from exc
