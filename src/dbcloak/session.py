"""Masking sessions: apply a policy to rows, and reverse tokens on the way back."""

from __future__ import annotations

import dataclasses
import json
import re
import time
from collections.abc import (
    AsyncIterable,
    AsyncIterator,
    Callable,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from itertools import islice
from secrets import token_hex
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal

from dbcloak import formatters, tools
from dbcloak.exceptions import (
    AdapterError,
    ExtractionError,
    PolicyError,
    RowLimitExceeded,
    TokenResolutionError,
    UnauthorizedUnmaskError,
    UnmappedFieldError,
    VaultError,
)
from dbcloak.parser import (
    NEAR_MISS_RE,
    TOKEN_RE,
    Resolver,
    aparse_stream,
    find_tokens,
    near_miss_body,
    parse_stream,
    parse_text,
    repair_near_miss_tokens,
    url_spans,
)
from dbcloak.policy import source_name
from dbcloak.recognizers import Recognizer, Span, as_recognizers, merge_spans
from dbcloak.transforms import (
    DropTransform,
    KeepTransform,
    NestedTransform,
    ScrubTextTransform,
    TokenTransform,
)
from dbcloak.types import (
    AuditEvent,
    AuditEventType,
    CanUnmaskCallback,
    ScanFinding,
    SourceAdapter,
    SourceKey,
    TokenRecord,
)
from dbcloak.vault import _Item, decode_value, encode_value

if TYPE_CHECKING:
    from dbcloak.masker import Masker

_DEFAULT_MAX_ROWS = 1000
_MAX_DEPTH = 32
_LEAK_GUARD_MIN_LENGTH = 4

UnresolvedBehavior = Literal["keep", "placeholder", "raise"]


def _bounded(text: str) -> str:
    left = r"(?<!\w)" if text[0].isalnum() else ""
    right = r"(?!\w)" if text[-1].isalnum() else ""
    return f"{left}{re.escape(text)}{right}"


def _neutralize(text: str, nonce: str | None = None) -> str:
    # Token-shaped text coming from the database must never resolve when the model echoes it.
    # Near-misses too, or unmask(repair_near_miss=True) would resolve them.
    text = TOKEN_RE.sub(r"[ [\1-\2-\3] ]", text)
    # Bracket-less matches are skipped here: "gpt-2024-1" is ordinary data.
    text = NEAR_MISS_RE.sub(
        lambda m: f"[ [{near_miss_body(m)}] ]" if m[0][0] in "[\\&" else m[0], text
    )
    if nonce is None:
        return text
    # A bracket-less token is only real if it carries this session's nonce, so ordinary
    # hyphenated data is left alone.
    return re.sub(rf"-({nonce})-(?=[1-9])", r"- \1-", text, flags=re.IGNORECASE)


def _clean(value: Any, nonce: str | None, depth: int = 0) -> Any:
    """Copy a kept value, neutralizing token-shaped text in its strings and keys."""
    if depth > _MAX_DEPTH:
        raise ExtractionError("value is nested too deeply to mask safely")
    if isinstance(value, str):
        return _neutralize(value, nonce)
    if isinstance(value, Mapping):
        return {
            _neutralize(k, nonce) if isinstance(k, str) else k: _clean(v, nonce, depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_clean(v, nonce, depth + 1) for v in value]
    return value


def _sub_outside_tokens(
    pattern: re.Pattern[str],
    replace: Callable[[re.Match[str]], str],
    text: str,
    protected: re.Pattern[str] = TOKEN_RE,
) -> str:
    """``pattern.sub`` that leaves tokens already present in ``text`` untouched."""
    out: list[str] = []
    pos = 0
    for token in protected.finditer(text):
        out.append(pattern.sub(replace, text[pos : token.start()]))
        out.append(token[0])
        pos = token.end()
    out.append(pattern.sub(replace, text[pos:]))
    return "".join(out)


class _MaskSubjects(dict[str, None]):
    def __init__(self, *, batch: bool = False) -> None:
        self.pending: dict[tuple[str, str], _Item] = {}
        self.markers: dict[tuple[str, str], str] = {}
        self.prefix = f"\x00dbc:{token_hex(16)}:" if batch else ""
        self.protected = (
            re.compile(rf"{TOKEN_RE.pattern}|{re.escape(self.prefix)}[0-9]+\x00")
            if batch
            else TOKEN_RE
        )

    def stage(self, key: tuple[str, str], item: _Item) -> str:
        if key not in self.pending:
            self.markers[key] = f"{self.prefix}{len(self.pending)}\x00"
            self.pending[key] = item
        return self.markers[key]


def _dropped_paths(rules: Mapping[str, Any], prefix: str = "") -> Iterator[str]:
    for key, rule in rules.items():
        if isinstance(rule, DropTransform):
            yield f"{prefix}{key}"
        elif isinstance(rule, dict):
            yield from _dropped_paths(rule, f"{prefix}{key}.")


class MaskedBatch:
    """Masked rows plus the audit summary of the ``mask()`` call that produced them."""

    def __init__(self, rows: list[dict[str, Any]], audit: AuditEvent) -> None:
        self._rows = rows
        self.audit = audit
        self.source = audit.source

    def __len__(self) -> int:
        return len(self._rows)

    def __repr__(self) -> str:
        return f"MaskedBatch(source={self.source!r}, rows={len(self._rows)})"

    def to_dicts(self) -> list[dict[str, Any]]:
        copied: list[dict[str, Any]] = _clean_copy(self._rows)
        return copied

    def to_json(self, compact: bool = False) -> str:
        return formatters.to_json(self.to_dicts(), compact=compact)

    def to_markdown(self, max_rows: int | None = None, max_chars: int | None = None) -> str:
        return formatters.to_markdown(self.to_dicts(), max_rows=max_rows, max_chars=max_chars)


def _clean_copy(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _clean_copy(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_copy(v) for v in value]
    return value


class MaskSession:
    """One conversation's masking scope, bound to ``(tenant_id, session_id)`` in the vault.

    A ``MaskSession`` instance is single-task / single-request scoped: it caches per-call state
    (nonce, sequence counters, leak-guard values) that is not safe to share across concurrent
    threads or asyncio tasks without external synchronization. Open one session per request/task.
    """

    def __init__(
        self,
        masker: Masker,
        *,
        session_id: str,
        tenant_id: str | None,
        actor_id: str | None,
        clear_on_exit: bool,
        request_id: str | None = None,
    ) -> None:
        self._masker = masker
        self._policy = masker.policy
        self._vault = masker.vault
        self._strict = getattr(masker, "strict", False)
        self.session_id = session_id
        self.tenant_id = tenant_id
        self.actor_id = actor_id
        self.request_id = request_id
        self.clear_on_exit = clear_on_exit
        self._nonce: str | None = None
        self._next_seq: dict[str, int] = {}
        self._seq_seeded = False
        self._key_tokens: dict[tuple[str, str], str] = {}
        # Leak-guard values -> token, seeded from the vault on first use, then kept up to date.
        # shortcut: values added by another MaskSession object on the same session_id after
        # seeding are not seen; add a vault revision counter if sessions are shared live.
        self._eligible: dict[str, str] | None = None
        self._pattern: re.Pattern[str] | None = None

    def __enter__(self) -> MaskSession:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self.clear_on_exit:
            self._vault.clear_session(session_id=self.session_id, tenant_id=self.tenant_id)
            self._eligible = self._pattern = None
            self._nonce = None
            self._seq_seeded = False
            self._next_seq.clear()
            self._key_tokens.clear()

    def _default_unresolved(self, value: UnresolvedBehavior | None) -> UnresolvedBehavior:
        if value is not None:
            return value
        return "raise" if self._strict else "keep"

    def _default_block_urls(self, value: bool | None) -> bool:
        if value is not None:
            return value
        return self._strict

    def forget(self, namespace: str, value: Any) -> int:
        """Erase every vault record for ``value`` in ``namespace`` across this tenant's sessions.

        Also purges matching entries from this session's local caches. Raises ``VaultError`` if
        the vault does not implement ``forget_value`` (e.g. a custom ``Vault``); a vault that
        cannot support cross-session erasure, such as ``RedisVault``, raises
        ``NotImplementedError``.
        """
        forget_value = getattr(self._vault, "forget_value", None)
        if forget_value is None:
            raise VaultError(f"{type(self._vault).__name__} does not support forget_value")
        count: int = forget_value(tenant_id=self.tenant_id, namespace=namespace, raw_value=value)
        value_type, encoded = encode_value(value)
        self._key_tokens.pop((namespace, f"{value_type}:{encoded}"), None)
        if self._eligible is not None:
            text = str(value)
            if text in self._eligible:
                del self._eligible[text]
                self._pattern = None
        return count

    # -- masking -----------------------------------------------------------------------------

    def mask(
        self,
        data: Any,
        *,
        source: SourceKey | None = None,
        max_rows: int = _DEFAULT_MAX_ROWS,
    ) -> MaskedBatch:
        self._ensure_nonce()
        resolved, rows = self._extract(data, source, max_rows)
        return self._mask_rows(rows, resolved)

    def preview(self, data: Any, *, source: SourceKey | None = None, max_rows: int = 5) -> str:
        resolved, rows = self._extract(data, source, _DEFAULT_MAX_ROWS)
        rules = self._policy.rules_for(resolved)
        shown = [
            {k: v for k, v in row.items() if not isinstance(rules.get(k), DropTransform)}
            for row in rows[:max_rows]
        ]
        self._ensure_nonce()
        return formatters.format_preview(shown, self._mask_rows(shown, resolved).to_dicts())

    def _adapter_for(self, data: Any) -> SourceAdapter:
        for adapter in self._masker._adapters:
            if adapter.can_handle(data):
                return adapter
        raise AdapterError(f"no adapter can handle data of type {type(data).__name__}")

    def _extract(
        self, data: Any, source: SourceKey | None, max_rows: int
    ) -> tuple[SourceKey, Sequence[Mapping[str, Any]]]:
        if max_rows < 0:
            raise ValueError("max_rows must be >= 0")
        if isinstance(data, Iterator) and not hasattr(data, "fetchmany"):
            # One-shot iterables are buffered (bounded) so their keys can be checked first.
            data = list(islice(data, max_rows + 1))
            self._check_limit(len(data), max_rows)
        adapter = self._adapter_for(data)
        if source is None:
            source = adapter.source(data)
            if source is None:
                raise PolicyError("cannot infer the source of this data; pass source=...")
        resolved = self._policy.resolve_source(source)
        if self._policy.unmapped == "error":
            self._check_keys(data, resolved, adapter)
        fields, nested_fields = self._policy.fields_for(resolved)
        rows = list(
            islice(adapter.rows(data, fields, max_rows, nested_fields=nested_fields), max_rows + 1)
        )
        self._check_limit(len(rows), max_rows)
        return resolved, rows

    @staticmethod
    def _check_limit(count: int, max_rows: int) -> None:
        if count > max_rows:
            raise RowLimitExceeded(f"input has more than max_rows={max_rows} rows")

    def _check_keys(self, data: Any, source: SourceKey, adapter: SourceAdapter) -> None:
        # Adapters only read policy fields, so unclassified input keys must be caught up front,
        # for every input shape that exposes its keys without loading anything.
        items = list(data) if isinstance(data, (list, tuple)) else [data]
        unknown: dict[str, None] = {}
        for item in items:
            row: Mapping[str, Any]
            if isinstance(item, Mapping):
                row = item
            elif dataclasses.is_dataclass(item) and not isinstance(item, type):
                row = dict.fromkeys(f.name for f in dataclasses.fields(item))
            elif isinstance(getattr(type(item), "model_fields", None), Mapping):
                row = dict.fromkeys(type(item).model_fields)
            else:
                continue
            unknown.update(dict.fromkeys(self._policy.unknown_keys(source, row)))
        names: list[str] = []
        description = getattr(data, "description", None)
        keys = getattr(data, "keys", None)
        if hasattr(data, "fetchmany") and isinstance(description, (list, tuple)):
            names = [str(column[0]) for column in description]
        elif hasattr(data, "fetchmany") and callable(keys) and adapter.source(data) is None:
            names = [str(key) for key in keys()]
        rules = self._policy.rules_for(source)
        unknown.update(dict.fromkeys(name for name in names if name not in rules))
        if unknown:
            raise UnmappedFieldError(
                f"unclassified fields for source {source_name(source)!r}: {', '.join(unknown)}"
            )

    def _mask_rows(self, rows: Sequence[Mapping[str, Any]], source: SourceKey) -> MaskedBatch:
        start = time.monotonic()
        classes: dict[str, str] = {}
        subjects = _MaskSubjects(batch=hasattr(self._vault, "get_or_create_tokens"))
        masked = [self._mask_row(row, source, "", classes, subjects, 0) for row in rows]
        if subjects.pending:
            masked, subjects = self._finish_batch(masked, subjects)
        hits = self._leak_guard(masked, subjects) if self._masker.leak_guard else 0
        event = AuditEvent(
            event_type="mask",
            session_id=self.session_id,
            tenant_id=self.tenant_id,
            actor_id=self.actor_id,
            source=source_name(source),
            row_count=len(masked),
            field_classes=classes,
            dropped_fields=tuple(_dropped_paths(self._policy.rules_for(source))),
            leak_guard_hits=hits,
            subject_tokens=tuple(subjects),
            request_id=self.request_id,
            latency_ms=(time.monotonic() - start) * 1000,
        )
        self._masker._emit(event)
        return MaskedBatch(masked, event)

    def _finish_batch(
        self, masked: list[dict[str, Any]], subjects: _MaskSubjects
    ) -> tuple[list[dict[str, Any]], _MaskSubjects]:
        assert hasattr(self._vault, "get_or_create_tokens")
        created: dict[tuple[str, str], str] = self._vault.get_or_create_tokens(
            session_id=self.session_id,
            tenant_id=self.tenant_id,
            items=list(subjects.pending.values()),
            token_factory=self._new_token,
        )
        self._key_tokens.update(created)
        replacements: dict[str, str] = {}
        for key, (_, _, _, value_type, metadata) in subjects.pending.items():
            token = created[key]
            replacements[subjects.markers[key]] = token
            if self._eligible is not None and metadata and metadata.get("leak_guard"):
                value = decode_value(value_type, key[1].partition(":")[2])
                self._remember(self._eligible, value, token, short=metadata.get("leak_guard_short"))

        def walk(value: Any) -> Any:
            if isinstance(value, str):
                return subjects.protected.sub(lambda m: replacements.get(m[0], m[0]), value)
            if isinstance(value, dict):
                return {k: walk(v) for k, v in value.items()}
            if isinstance(value, list):
                return [walk(v) for v in value]
            return value

        ordered = _MaskSubjects()
        ordered.update(dict.fromkeys(replacements.get(token, token) for token in subjects))
        return [walk(row) for row in masked], ordered

    def _mask_row(
        self,
        row: Mapping[str, Any],
        source: SourceKey,
        path: str,
        classes: dict[str, str],
        subjects: _MaskSubjects,
        depth: int,
    ) -> dict[str, Any]:
        rules = self._policy.rules_for(source)
        return self._mask_mapping(row, rules, source_name(source), path, classes, subjects, depth)

    def _mask_mapping(
        self,
        row: Mapping[str, Any],
        rules: Mapping[str, Any],
        source: str,
        path: str,
        classes: dict[str, str],
        subjects: _MaskSubjects,
        depth: int,
    ) -> dict[str, Any]:
        if depth > _MAX_DEPTH:
            raise ExtractionError("row is nested too deeply to mask safely")
        out: dict[str, Any] = {}
        for key, value in row.items():
            rule = rules.get(key)
            where = f"{path}{key}"
            if rule is None:
                if self._policy.unmapped == "error":
                    raise UnmappedFieldError(f"unclassified field {where!r} in source {source!r}")
                continue
            if isinstance(rule, DropTransform):
                continue
            if isinstance(rule, dict):
                out[key] = self._mask_json(value, rule, source, where, classes, subjects, depth)
                continue
            classes[where] = rule.field_class
            if value is None:
                out[key] = None
            elif isinstance(rule, KeepTransform):
                out[key] = _clean(value, self._nonce)
            elif isinstance(rule, TokenTransform):
                out[key] = self._tokenize(
                    value, rule.namespace, rule.leak_guard, source, where, subjects
                )
            elif isinstance(rule, ScrubTextTransform):
                out[key] = self._scrub(value, rule, source, where, subjects)
            elif isinstance(rule, NestedTransform):
                out[key] = self._mask_nested(value, rule, where, classes, subjects, depth)
            else:
                raise PolicyError(f"unsupported transform {type(rule).__name__} for {where!r}")
        return out

    def _mask_json(
        self,
        value: Any,
        rules: Mapping[str, Any],
        source: str,
        where: str,
        classes: dict[str, str],
        subjects: _MaskSubjects,
        depth: int,
    ) -> Any:
        if isinstance(value, (str, bytes, bytearray)):
            try:
                value = json.loads(value)
            except ValueError:
                # `from None`: the decoder exception carries the raw document.
                raise ExtractionError(f"field {where!r} has key rules but is not JSON") from None
        if value is None:
            return None
        if isinstance(value, Mapping):
            return self._mask_mapping(
                value, rules, source, f"{where}.", classes, subjects, depth + 1
            )
        if isinstance(value, (list, tuple)):
            if depth > _MAX_DEPTH:
                raise ExtractionError("row is nested too deeply to mask safely")
            return [
                self._mask_json(v, rules, source, where, classes, subjects, depth + 1)
                for v in value
            ]
        raise ExtractionError(f"field {where!r} has key rules but holds a {type(value).__name__}")

    def _mask_nested(
        self,
        value: Any,
        rule: NestedTransform,
        where: str,
        classes: dict[str, str],
        subjects: _MaskSubjects,
        depth: int,
    ) -> Any:
        target = self._policy.resolve_source(rule.source)
        if isinstance(value, (list, tuple)):
            value = [self._as_row(v, target) for v in value]
        else:
            value = self._as_row(value, target)
        if isinstance(value, Mapping):
            return self._mask_row(value, target, f"{where}.", classes, subjects, depth + 1)
        if isinstance(value, (list, tuple)) and all(isinstance(v, Mapping) for v in value):
            return [
                self._mask_row(v, target, f"{where}.", classes, subjects, depth + 1) for v in value
            ]
        raise ExtractionError(
            f"nested field {where!r} must be a mapping or a list of mappings, "
            f"got {type(value).__name__}"
        )

    def _as_row(self, value: Any, source: SourceKey) -> Any:
        """Read a dataclass or Pydantic related object as a row, policy fields only."""
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            names = [f.name for f in dataclasses.fields(value)]
        elif isinstance(getattr(type(value), "model_fields", None), Mapping):
            names = list(type(value).model_fields)
        else:
            return value
        rules = self._policy.rules_for(source)
        unknown = [name for name in names if name not in rules]
        if unknown and self._policy.unmapped == "error":
            raise UnmappedFieldError(
                f"unclassified fields for source {source_name(source)!r}: {', '.join(unknown)}"
            )
        return {
            name: getattr(value, name)
            for name in names
            if name in rules and not isinstance(rules[name], DropTransform)
        }

    def _tokenize(
        self,
        value: Any,
        namespace: str,
        leak_guard: bool | None,
        source: str,
        where: str,
        subjects: _MaskSubjects,
    ) -> str:
        value_type, encoded = encode_value(value)
        key = (namespace, f"{value_type}:{encoded}")
        token = self._key_tokens.get(key)
        if token is None:
            eligible = leak_guard if leak_guard is not None else value_type == "str"
            metadata = {"source": source, "field": where, "leak_guard": eligible}
            if leak_guard is True and len(str(value)) < _LEAK_GUARD_MIN_LENGTH:
                metadata["leak_guard_short"] = True
            if self._masker.tag_metadata is not None:
                metadata.update(self._masker.tag_metadata(source, where))
            if subjects.prefix:
                token = subjects.stage(key, (namespace, key[1], value, value_type, metadata))
            else:
                token = self._vault.get_or_create_token(
                    session_id=self.session_id,
                    tenant_id=self.tenant_id,
                    namespace=namespace,
                    canonical_key=key[1],
                    raw_value=value,
                    value_type=value_type,
                    token_factory=lambda: self._new_token(namespace),
                    metadata=metadata,
                )
                self._key_tokens[key] = token
                if eligible and self._eligible is not None:
                    self._remember(
                        self._eligible, decode_value(value_type, encoded), token, short=leak_guard
                    )
        subjects[token] = None
        return token

    def _new_token(self, namespace: str) -> str:
        # Called by the vault under its lock, so it must not call back into the vault.
        seq = self._next_seq.get(namespace, 1)
        self._next_seq[namespace] = seq + 1
        return f"[[{namespace}-{self._nonce_value}-{seq}]]"

    @property
    def _nonce_value(self) -> str:
        assert self._nonce is not None
        return self._nonce

    def _ensure_nonce(self) -> None:
        if self._nonce is None:
            self._nonce = self._vault.get_or_create_nonce(
                session_id=self.session_id,
                tenant_id=self.tenant_id,
                nonce_factory=self._masker._new_nonce,
            )
        if not self._seq_seeded:
            if hasattr(self._vault, "max_sequences"):
                max_seqs: dict[str, int] = self._vault.max_sequences(
                    session_id=self.session_id, tenant_id=self.tenant_id
                )
                for namespace, seq in max_seqs.items():
                    self._next_seq[namespace] = max(self._next_seq.get(namespace, 1), seq + 1)
            self._seq_seeded = True

    def _scrub(
        self,
        value: Any,
        rule: ScrubTextTransform,
        source: str,
        where: str,
        subjects: _MaskSubjects,
        depth: int = 0,
    ) -> Any:
        if depth > _MAX_DEPTH:
            raise ExtractionError("value is nested too deeply to mask safely")
        if value is None:
            return None
        if isinstance(value, Mapping):
            return {
                (_neutralize(k, self._nonce) if isinstance(k, str) else k): self._scrub(
                    v, rule, source, where, subjects, depth + 1
                )
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self._scrub(v, rule, source, where, subjects, depth + 1) for v in value]
        text = _neutralize(str(value), self._nonce)
        for namespace, pattern in rule.patterns:

            def replace(match: re.Match[str], namespace: str = namespace) -> str:
                return self._tokenize(match[0], namespace, None, source, where, subjects)

            text = _sub_outside_tokens(pattern, replace, text, subjects.protected)
        if rule.recognizers:
            text = self._apply_recognizers(text, rule.recognizers, source, where, subjects)
        return text

    def _apply_recognizers(
        self,
        text: str,
        recognizers: Sequence[Recognizer],
        source: str,
        where: str,
        subjects: _MaskSubjects,
    ) -> str:
        # Apply recognizers only on segments outside existing tokens so we never split a token.
        parts: list[str] = []
        cursor = 0
        for match in subjects.protected.finditer(text):
            segment = text[cursor : match.start()]
            if segment:
                parts.append(self._replace_spans(segment, recognizers, source, where, subjects))
            parts.append(match[0])
            cursor = match.end()
        tail = text[cursor:]
        if tail:
            parts.append(self._replace_spans(tail, recognizers, source, where, subjects))
        return "".join(parts)

    def _replace_spans(
        self,
        segment: str,
        recognizers: Sequence[Recognizer],
        source: str,
        where: str,
        subjects: _MaskSubjects,
    ) -> str:
        spans: list[Span] = []
        canonical: dict[Span, str] = {}
        for rec in recognizers:
            if hasattr(rec, "find_canonical"):
                for start, end, namespace, value in rec.find_canonical(segment):
                    span = (start, end, namespace)
                    spans.append(span)
                    canonical.setdefault(span, value)
            else:
                spans.extend(rec.find(segment))
        out: list[str] = []
        pos = 0
        for start, end, namespace in merge_spans(spans):
            out.append(segment[pos:start])
            value = canonical.get((start, end, namespace), segment[start:end])
            out.append(self._tokenize(value, namespace, None, source, where, subjects))
            pos = end
        out.append(segment[pos:])
        return "".join(out)

    def mask_text(
        self,
        text: str,
        *,
        recognizers: Recognizer | Sequence[Recognizer] = (),
        use_session_values: bool = True,
        source: str = "<prompt>",
    ) -> str:
        """Mask a free-text prompt (such as a user message) using recognizers and session values."""
        recognizers = as_recognizers(recognizers)
        start = time.monotonic()
        self._ensure_nonce()
        subjects = _MaskSubjects()
        out = _neutralize(text, self._nonce)
        if recognizers:
            out = self._apply_recognizers(out, recognizers, source, "text", subjects)
        hits = 0
        if use_session_values:
            matcher = self._leak_matcher()
            if matcher is not None:
                pattern, values = matcher

                def replace(match: re.Match[str]) -> str:
                    nonlocal hits
                    tok = values[match[0]]
                    hits += 1
                    subjects[tok] = None
                    return tok

                out = _sub_outside_tokens(pattern, replace, out)
        self._masker._emit(
            AuditEvent(
                event_type="mask",
                session_id=self.session_id,
                tenant_id=self.tenant_id,
                actor_id=self.actor_id,
                source=source,
                row_count=1,
                field_classes={"text": "scrubbed"},
                leak_guard_hits=hits,
                subject_tokens=tuple(subjects),
                request_id=self.request_id,
                latency_ms=(time.monotonic() - start) * 1000,
            )
        )
        return out

    def _remember(
        self, values: dict[str, str], value: Any, token: str, *, short: bool | None = False
    ) -> None:
        text = str(value)
        if text and (short or len(text) >= _LEAK_GUARD_MIN_LENGTH) and text not in values:
            values[text] = token
            self._pattern = None

    def _leak_matcher(self) -> tuple[re.Pattern[str], dict[str, str]] | None:
        values = self._eligible
        if values is None:
            values = {}
            for record in self._records():
                if record.metadata.get("leak_guard"):
                    self._remember(
                        values,
                        record.raw_value,
                        record.token,
                        short=record.metadata.get("leak_guard_short"),
                    )
            self._eligible = values
        if not values:
            return None
        if self._pattern is None:
            # shortcut: one alternation over every eligible value in the session, O(values) per
            # character; switch to Aho-Corasick if sessions grow to many thousands of tokens.
            ordered = sorted(values, key=lambda t: (-len(t), t))
            self._pattern = re.compile("|".join(_bounded(t) for t in ordered))
        return self._pattern, values

    def _leak_guard(self, masked: list[dict[str, Any]], subjects: dict[str, None]) -> int:
        matcher = self._leak_matcher()
        if matcher is None:
            return 0
        pattern, tokens = matcher
        hits = 0

        def replace(match: re.Match[str]) -> str:
            nonlocal hits
            hits += 1
            token = tokens[match[0]]
            subjects[token] = None
            return token

        def walk(value: Any) -> Any:
            if isinstance(value, str):
                return _sub_outside_tokens(pattern, replace, value)
            if isinstance(value, dict):
                return {k: walk(v) for k, v in value.items()}
            if isinstance(value, list):
                return [walk(v) for v in value]
            return value

        masked[:] = [walk(row) for row in masked]
        return hits

    def _records(self) -> list[TokenRecord]:
        return self._vault.list_records(session_id=self.session_id, tenant_id=self.tenant_id)

    # -- unmasking ---------------------------------------------------------------------------

    def _lookup(self, token: str) -> TokenRecord | None:
        return self._vault.resolve_token(
            session_id=self.session_id, tenant_id=self.tenant_id, token=token
        )

    def _resolver(
        self,
        can_unmask: CanUnmaskCallback | None,
        denied_placeholder: str | None,
        unresolved: UnresolvedBehavior,
        unresolved_placeholder: str,
        resolved: dict[str, None],
        denied: list[str],
        unknown: list[str],
        *,
        blocked: bool = False,
        lookup: Callable[[str], TokenRecord | None] | None = None,
        convert: Callable[[Any], Any] = str,
    ) -> Callable[[str, str], Any]:
        find = lookup or self._lookup
        if unresolved not in ("keep", "placeholder", "raise"):
            raise ValueError("unresolved must be 'keep', 'placeholder' or 'raise'")

        def resolve(token: str, namespace: str) -> Any:
            record = find(token)
            if record is None:
                unknown.append(token)
                if unresolved == "raise":
                    raise TokenResolutionError(f"unknown token {token}")
                return unresolved_placeholder if unresolved == "placeholder" else None
            if blocked:
                denied.append(token)
                return denied_placeholder
            if can_unmask is not None:
                try:
                    allowed = can_unmask(record.namespace, record.metadata)
                except Exception:
                    # Fail closed: any exception from can_unmask must never resolve raw data.
                    raise UnauthorizedUnmaskError(
                        f"can_unmask callback failed for namespace {record.namespace!r}"
                    ) from None
                if not allowed:
                    denied.append(token)
                    return denied_placeholder
            resolved[token] = None
            return convert(record.raw_value)

        return resolve

    def _batch_lookup(self, tokens: Iterable[str]) -> Callable[[str], TokenRecord | None]:
        cache: dict[str, TokenRecord | None] = {}
        if hasattr(self._vault, "resolve_tokens"):
            cache = dict.fromkeys(tokens)
            if cache:
                cache.update(
                    self._vault.resolve_tokens(
                        session_id=self.session_id, tenant_id=self.tenant_id, tokens=list(cache)
                    )
                )

        def lookup(token: str) -> TokenRecord | None:
            if token not in cache:
                cache[token] = self._lookup(token)
            return cache[token]

        return lookup

    @staticmethod
    def _parse(text: str, resolver: Resolver, blocker: Resolver, block_urls: bool) -> str:
        out: list[str] = []
        pos = 0
        for start, end in url_spans(text) if block_urls else ():
            out.append(parse_text(text[pos:start], resolver))
            out.append(parse_text(text[start:end], blocker))
            pos = end
        out.append(parse_text(text[pos:], resolver))
        return "".join(out)

    def _emit_reversal(
        self,
        event_type: AuditEventType,
        resolved: Iterable[str],
        denied: list[str],
        unknown: Sequence[str] = (),
        repaired: int = 0,
        latency_ms: float | None = None,
    ) -> None:
        self._masker._emit(
            AuditEvent(
                event_type=event_type,
                session_id=self.session_id,
                tenant_id=self.tenant_id,
                actor_id=self.actor_id,
                denied_tokens=len(denied),
                subject_tokens=tuple(resolved),
                unresolved_tokens=len(unknown),
                repaired_tokens=repaired,
                request_id=self.request_id,
                latency_ms=latency_ms,
            )
        )

    def unmask(
        self,
        text: str,
        *,
        can_unmask: CanUnmaskCallback | None = None,
        denied_placeholder: str | None = None,
        unresolved: UnresolvedBehavior | None = None,
        unresolved_placeholder: str = "[UNRESOLVED]",
        repair_near_miss: bool = False,
        block_urls: bool | None = None,
    ) -> str:
        """Restore tokens in ``text``.

        ``repair_near_miss`` restores known tokens with spaces inside the brackets, upper or
        mixed case, one missing bracket, single brackets, backslash-escaped brackets,
        HTML-escaped brackets, or no brackets at all. ``block_urls`` denies tokens inside URLs
        and Markdown link or image targets, so a rendered answer cannot send values to another
        host.
        """
        return self.unmask_many(
            (text,),
            can_unmask=can_unmask,
            denied_placeholder=denied_placeholder,
            unresolved=unresolved,
            unresolved_placeholder=unresolved_placeholder,
            repair_near_miss=repair_near_miss,
            block_urls=block_urls,
        )[0]

    def unmask_many(
        self,
        texts: Sequence[str],
        *,
        can_unmask: CanUnmaskCallback | None = None,
        denied_placeholder: str | None = None,
        unresolved: UnresolvedBehavior | None = None,
        unresolved_placeholder: str = "[UNRESOLVED]",
        repair_near_miss: bool = False,
        block_urls: bool | None = None,
    ) -> list[str]:
        """:meth:`unmask` over several texts, with a shared batched vault lookup.

        Emits a single audit event for the whole batch.
        """
        if isinstance(texts, str):
            raise TypeError("texts must be a sequence of strings; use unmask() for one string")
        start = time.monotonic()
        unresolved = self._default_unresolved(unresolved)
        block_urls = self._default_block_urls(block_urls)
        resolved: dict[str, None] = {}
        denied: list[str] = []
        unknown: list[str] = []
        state = (
            can_unmask,
            denied_placeholder,
            unresolved,
            unresolved_placeholder,
            resolved,
            denied,
            unknown,
        )

        def candidates() -> Iterator[str]:
            for text in texts:
                yield from find_tokens(text)
                if repair_near_miss:
                    for match in NEAR_MISS_RE.finditer(text):
                        yield f"[[{near_miss_body(match)}]]"

        repaired = 0
        lookup = self._batch_lookup(candidates())
        resolver = self._resolver(*state, lookup=lookup)
        blocker = self._resolver(*state, lookup=lookup, blocked=True)
        try:
            out = []
            for text in texts:
                if repair_near_miss:
                    text, count = repair_near_miss_tokens(
                        text, lambda token, _: token if lookup(token) else None
                    )
                    repaired += count
                out.append(self._parse(text, resolver, blocker, block_urls))
            return out
        finally:
            self._emit_reversal(
                "unmask", resolved, denied, unknown, repaired, (time.monotonic() - start) * 1000
            )

    def unmask_data(
        self,
        obj: Any,
        *,
        can_unmask: CanUnmaskCallback | None = None,
        denied_placeholder: str | None = None,
        unresolved: UnresolvedBehavior | None = None,
        unresolved_placeholder: str = "[UNRESOLVED]",
    ) -> Any:
        """Restore tokens in the string values of nested mappings, lists and tuples.

        A value that is exactly one token is restored with its original type; tokens inside
        longer text are restored as text. Mapping keys are left as they are, mappings come back
        as dicts, and ``obj`` is not modified.
        """
        start = time.monotonic()
        unresolved = self._default_unresolved(unresolved)
        resolved: dict[str, None] = {}
        denied: list[str] = []
        unknown: list[str] = []
        state = (
            can_unmask,
            denied_placeholder,
            unresolved,
            unresolved_placeholder,
            resolved,
            denied,
            unknown,
        )

        def candidates(value: Any, depth: int) -> Iterator[str]:
            if depth > _MAX_DEPTH:
                raise TokenResolutionError("value is nested too deeply to unmask")
            if isinstance(value, str):
                yield from find_tokens(value)
            elif isinstance(value, (Mapping, list, tuple)):
                for child in value.values() if isinstance(value, Mapping) else value:
                    yield from candidates(child, depth + 1)

        def walk(value: Any, depth: int) -> Any:
            if depth > _MAX_DEPTH:
                raise TokenResolutionError("value is nested too deeply to unmask")
            if isinstance(value, str):
                whole = TOKEN_RE.fullmatch(value)
                if whole is None:
                    return parse_text(value, resolver)
                restored = typed(value, whole[1])
                return value if restored is None else restored
            if isinstance(value, Mapping):
                return {k: walk(v, depth + 1) for k, v in value.items()}
            if isinstance(value, list):
                return [walk(v, depth + 1) for v in value]
            if isinstance(value, tuple):
                items = [walk(v, depth + 1) for v in value]
                make = getattr(value, "_make", tuple)  # keeps namedtuples as namedtuples
                return make(items)
            return value

        try:
            lookup = self._batch_lookup(candidates(obj, 0))
            resolver = self._resolver(*state, lookup=lookup)
            typed = self._resolver(*state, lookup=lookup, convert=lambda raw: raw)
            return walk(obj, 0)
        finally:
            self._emit_reversal(
                "unmask", resolved, denied, unknown, latency_ms=(time.monotonic() - start) * 1000
            )

    def unmask_stream(
        self,
        chunks: Iterable[str],
        *,
        can_unmask: CanUnmaskCallback | None = None,
        denied_placeholder: str | None = None,
        unresolved: UnresolvedBehavior | None = None,
        unresolved_placeholder: str = "[UNRESOLVED]",
        repair_near_miss: bool = False,
        block_urls: bool | None = None,
    ) -> Iterator[str]:
        start = time.monotonic()
        unresolved = self._default_unresolved(unresolved)
        block_urls = self._default_block_urls(block_urls)
        resolved: dict[str, None] = {}
        denied: list[str] = []
        unknown: list[str] = []
        state = (
            can_unmask,
            denied_placeholder,
            unresolved,
            unresolved_placeholder,
            resolved,
            denied,
            unknown,
        )
        lookup = self._batch_lookup(())
        resolver = self._resolver(*state, lookup=lookup)
        blocker = self._resolver(*state, lookup=lookup, blocked=True) if block_urls else None
        repaired = 0

        def repair(token: str, _: str) -> str | None:
            nonlocal repaired
            if lookup(token) is None:
                return None
            repaired += 1
            return token

        try:
            yield from parse_stream(
                chunks,
                resolver,
                blocker=blocker,
                repair_resolver=repair if repair_near_miss else None,
            )
        finally:
            self._emit_reversal(
                "unmask", resolved, denied, unknown, repaired, (time.monotonic() - start) * 1000
            )

    async def aunmask_stream(
        self,
        chunks: AsyncIterable[str],
        *,
        can_unmask: CanUnmaskCallback | None = None,
        denied_placeholder: str | None = None,
        unresolved: UnresolvedBehavior | None = None,
        unresolved_placeholder: str = "[UNRESOLVED]",
        repair_near_miss: bool = False,
        block_urls: bool | None = None,
    ) -> AsyncIterator[str]:
        start = time.monotonic()
        unresolved = self._default_unresolved(unresolved)
        block_urls = self._default_block_urls(block_urls)
        resolved: dict[str, None] = {}
        denied: list[str] = []
        unknown: list[str] = []
        state = (
            can_unmask,
            denied_placeholder,
            unresolved,
            unresolved_placeholder,
            resolved,
            denied,
            unknown,
        )
        lookup = self._batch_lookup(())
        resolver = self._resolver(*state, lookup=lookup)
        blocker = self._resolver(*state, lookup=lookup, blocked=True) if block_urls else None
        repaired = 0

        def repair(token: str, _: str) -> str | None:
            nonlocal repaired
            if lookup(token) is None:
                return None
            repaired += 1
            return token

        try:
            async for out in aparse_stream(
                chunks,
                resolver,
                blocker=blocker,
                repair_resolver=repair if repair_near_miss else None,
            ):
                yield out
        finally:
            self._emit_reversal(
                "unmask", resolved, denied, unknown, repaired, (time.monotonic() - start) * 1000
            )

    def find_tokens(self, text: str) -> list[str]:
        """All token-shaped strings in ``text``, whether or not they resolve in this session."""
        return find_tokens(text)

    def scan(self, text: str) -> list[ScanFinding]:
        """Find leak-guard-eligible values of this session appearing raw in ``text``.

        By default, only string values of at least four characters are scanned. Set
        ``leak_guard=True`` on a token transform to include numbers or shorter values.
        Findings carry positions, namespace and token, never the value, so they are safe to log.
        """
        matcher = self._leak_matcher()
        if matcher is None:
            return []
        pattern, tokens = matcher
        findings: list[ScanFinding] = []
        pos = 0
        bounds = [match.span() for match in TOKEN_RE.finditer(text)]
        for start, end in [*bounds, (len(text), len(text))]:
            for match in pattern.finditer(text, pos, start):
                token = tokens[match[0]]
                namespace = token[2:].partition("-")[0]
                findings.append(ScanFinding(namespace, token, match.start(), match.end()))
            pos = end
        return findings

    def unmask_args(
        self,
        args: Mapping[str, Any],
        *,
        allow: Mapping[str, str],
        can_unmask: CanUnmaskCallback | None = None,
    ) -> dict[str, Any]:
        """Restore tokens in tool-call arguments, only under keys in ``allow`` (key -> namespace).

        A value that is exactly one token is restored with its original type. Nothing is returned
        unless every token in ``args`` passes.
        """
        start = time.monotonic()
        resolved: dict[str, None] = {}
        denied: list[str] = []

        def restore(token: str, namespace: str, key: str, expected: str | None) -> Any:
            if expected is None:
                raise TokenResolutionError(f"argument {key!r} is not allowed to contain tokens")
            if namespace != expected:
                raise TokenResolutionError(
                    f"argument {key!r} accepts {expected!r} tokens, got a {namespace!r} token"
                )
            record = self._lookup(token)
            if record is None or record.namespace != expected:
                raise TokenResolutionError(f"argument {key!r} contains an unknown token {token}")
            if can_unmask is not None:
                try:
                    allowed = can_unmask(record.namespace, record.metadata)
                except Exception:
                    # Fail closed: any exception from can_unmask must never resolve raw data.
                    denied.append(token)
                    raise UnauthorizedUnmaskError(
                        f"can_unmask callback failed for namespace {record.namespace!r}"
                    ) from None
                if not allowed:
                    denied.append(token)
                    raise UnauthorizedUnmaskError(
                        f"unmasking a {namespace!r} token is not permitted"
                    )
            resolved[token] = None
            return record.raw_value

        def walk(value: Any, key: str, expected: str | None, depth: int) -> Any:
            if depth > _MAX_DEPTH:
                raise TokenResolutionError(f"argument {key!r} is nested too deeply")
            if isinstance(value, str):
                whole = TOKEN_RE.fullmatch(value)
                if whole:
                    return restore(value, whole[1], key, expected)
                return parse_text(value, lambda tok, ns: str(restore(tok, ns, key, expected)))
            if isinstance(value, Mapping):
                for inner in value:
                    if isinstance(inner, str) and TOKEN_RE.search(inner):
                        raise TokenResolutionError(f"argument {key!r} has a token in an object key")
                return {k: walk(v, key, expected, depth + 1) for k, v in value.items()}
            if isinstance(value, (list, tuple)):
                return [walk(v, key, expected, depth + 1) for v in value]
            return value

        try:
            out: dict[str, Any] = {}
            for key, value in args.items():
                if TOKEN_RE.search(key):
                    raise TokenResolutionError("tokens are not allowed in argument names")
                out[key] = walk(value, key, allow.get(key), 0)
            return out
        finally:
            self._emit_reversal(
                "unmask_args", resolved, denied, latency_ms=(time.monotonic() - start) * 1000
            )

    def cloak_tool(
        self,
        *,
        source: SourceKey | None = None,
        allow: Mapping[str, str] | None = None,
        max_rows: int = _DEFAULT_MAX_ROWS,
        output: tools.ToolOutput = "dicts",
        can_unmask: CanUnmaskCallback | None = None,
        sanitize_errors: bool = False,
        error_code: str = "TOOL_ERROR",
    ) -> tools.ToolDecorator:
        """Decorator for agent/MCP tools: see :func:`dbcloak.tools.cloak_tool`."""
        return tools.cloak_tool(
            self,
            source=source,
            allow=allow,
            max_rows=max_rows,
            output=output,
            can_unmask=can_unmask,
            sanitize_errors=sanitize_errors,
            error_code=error_code,
        )

    def unmask_tool_call(self, name: str, args: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and detokenize tool arguments for a tool registered on ``Masker``."""
        return self._masker.tools.unmask_tool_call(self, name, args)

    def mask_tool_result(self, name: str, result: Any) -> Any:
        """Mask and format a tool return value for a tool registered on ``Masker``."""
        return self._masker.tools.mask_tool_result(self, name, result)

    # -- prompting ---------------------------------------------------------------------------

    def prompt_hint(self) -> str:
        """System-prompt text telling the model how to treat placeholders."""
        namespaces = sorted({record.namespace for record in self._records()})
        # No concrete example token on purpose: an echoed example could resolve to a real value.
        hint = (
            "Some values in the data are replaced by placeholders of the form "
            "[[type-code-number]], in double square brackets. Each placeholder stands for one "
            "real value, and the same placeholder always means the same value. When you refer "
            "to such a value, copy its placeholder exactly. Never alter, translate, split or "
            "invent placeholders, and do not guess the values behind them."
        )
        if namespaces:
            hint += f" Placeholder types in use: {', '.join(namespaces)}."
        return hint
