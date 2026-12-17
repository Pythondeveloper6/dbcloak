"""Masking sessions: apply a policy to rows, and reverse tokens on the way back."""

from __future__ import annotations

import dataclasses
import json
import re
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
from types import TracebackType
from typing import TYPE_CHECKING, Any

from dbcloak import formatters, tools
from dbcloak.exceptions import (
    AdapterError,
    ExtractionError,
    PolicyError,
    RowLimitExceeded,
    TokenResolutionError,
    UnauthorizedUnmaskError,
    UnmappedFieldError,
)
from dbcloak.parser import TOKEN_RE, Resolver, aparse_stream, parse_stream, parse_text
from dbcloak.policy import source_name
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
    SourceAdapter,
    SourceKey,
    TokenRecord,
)
from dbcloak.vault import encode_value

if TYPE_CHECKING:
    from dbcloak.masker import Masker

_DEFAULT_MAX_ROWS = 1000
_MAX_DEPTH = 32
_LEAK_GUARD_MIN_LENGTH = 4


def _neutralize(text: str) -> str:
    # Token-shaped text coming from the database must never resolve when the model echoes it.
    return TOKEN_RE.sub(r"[ [\1-\2-\3] ]", text)


def _clean(value: Any, depth: int = 0) -> Any:
    """Copy a kept value, neutralizing token-shaped text in its strings and keys."""
    if depth > _MAX_DEPTH:
        raise ExtractionError("value is nested too deeply to mask safely")
    if isinstance(value, str):
        return _neutralize(value)
    if isinstance(value, Mapping):
        return {
            _neutralize(k) if isinstance(k, str) else k: _clean(v, depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_clean(v, depth + 1) for v in value]
    return value


def _sub_outside_tokens(
    pattern: re.Pattern[str], replace: Callable[[re.Match[str]], str], text: str
) -> str:
    """``pattern.sub`` that leaves tokens already present in ``text`` untouched."""
    out: list[str] = []
    pos = 0
    for token in TOKEN_RE.finditer(text):
        out.append(pattern.sub(replace, text[pos : token.start()]))
        out.append(token[0])
        pos = token.end()
    out.append(pattern.sub(replace, text[pos:]))
    return "".join(out)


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
    """One conversation's masking scope, bound to ``(tenant_id, session_id)`` in the vault."""

    def __init__(
        self,
        masker: Masker,
        *,
        session_id: str,
        tenant_id: str | None,
        actor_id: str | None,
        clear_on_exit: bool,
    ) -> None:
        self._masker = masker
        self._policy = masker.policy
        self._vault = masker.vault
        self.session_id = session_id
        self.tenant_id = tenant_id
        self.actor_id = actor_id
        self.clear_on_exit = clear_on_exit
        self._nonce: str | None = None
        self._next_seq: dict[str, int] = {}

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
        classes: dict[str, str] = {}
        subjects: dict[str, None] = {}
        masked = [self._mask_row(row, source, "", classes, subjects, 0) for row in rows]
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
        )
        self._masker._emit(event)
        return MaskedBatch(masked, event)

    def _mask_row(
        self,
        row: Mapping[str, Any],
        source: SourceKey,
        path: str,
        classes: dict[str, str],
        subjects: dict[str, None],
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
        subjects: dict[str, None],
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
                out[key] = _clean(value)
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
        subjects: dict[str, None],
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
        subjects: dict[str, None],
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
        subjects: dict[str, None],
    ) -> str:
        value_type, encoded = encode_value(value)
        eligible = leak_guard if leak_guard is not None else value_type == "str"
        token: str = self._vault.get_or_create_token(
            session_id=self.session_id,
            tenant_id=self.tenant_id,
            namespace=namespace,
            canonical_key=f"{value_type}:{encoded}",
            raw_value=value,
            value_type=value_type,
            token_factory=lambda: self._new_token(namespace),
            metadata={"source": source, "field": where, "leak_guard": eligible},
        )
        subjects[token] = None
        return token

    def _new_token(self, namespace: str) -> str:
        # Called by the vault under its lock, so it must not call back into the vault.
        # A resumed session starts at 1 again and the vault skips the taken numbers.
        seq = self._next_seq.get(namespace, 1)
        self._next_seq[namespace] = seq + 1
        return f"[[{namespace}-{self._nonce_value}-{seq}]]"

    @property
    def _nonce_value(self) -> str:
        assert self._nonce is not None
        return self._nonce

    def _ensure_nonce(self) -> None:
        self._nonce = self._vault.get_or_create_nonce(
            session_id=self.session_id,
            tenant_id=self.tenant_id,
            nonce_factory=self._masker._new_nonce,
        )

    def _scrub(
        self,
        value: Any,
        rule: ScrubTextTransform,
        source: str,
        where: str,
        subjects: dict[str, None],
        depth: int = 0,
    ) -> Any:
        if depth > _MAX_DEPTH:
            raise ExtractionError("value is nested too deeply to mask safely")
        if value is None:
            return None
        if isinstance(value, Mapping):
            return {
                (_neutralize(k) if isinstance(k, str) else k): self._scrub(
                    v, rule, source, where, subjects, depth + 1
                )
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self._scrub(v, rule, source, where, subjects, depth + 1) for v in value]
        text = _neutralize(str(value))
        for namespace, pattern in rule.patterns:

            def replace(match: re.Match[str], namespace: str = namespace) -> str:
                return self._tokenize(match[0], namespace, None, source, where, subjects)

            text = _sub_outside_tokens(pattern, replace, text)
        return text

    def _leak_guard(self, masked: list[dict[str, Any]], subjects: dict[str, None]) -> int:
        tokens: dict[str, str] = {}
        for record in self._records():
            if not record.metadata.get("leak_guard"):
                continue
            text = str(record.raw_value)
            if len(text) >= _LEAK_GUARD_MIN_LENGTH:
                tokens.setdefault(text, record.token)
        if not tokens:
            return 0

        def bounded(text: str) -> str:
            left = r"(?<!\w)" if text[0].isalnum() else ""
            right = r"(?!\w)" if text[-1].isalnum() else ""
            return f"{left}{re.escape(text)}{right}"

        # shortcut: one alternation over every eligible value in the session, O(values) per
        # character; switch to Aho-Corasick if sessions grow to many thousands of tokens.
        ordered = sorted(tokens, key=lambda t: (-len(t), t))
        pattern = re.compile("|".join(bounded(t) for t in ordered))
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
        resolved: dict[str, None],
        denied: list[str],
    ) -> Resolver:
        def resolve(token: str, namespace: str) -> str | None:
            record = self._lookup(token)
            if record is None:
                return None
            if can_unmask is not None and not can_unmask(record.namespace, record.metadata):
                denied.append(token)
                return denied_placeholder
            resolved[token] = None
            return str(record.raw_value)

        return resolve

    def _emit_reversal(
        self, event_type: AuditEventType, resolved: Iterable[str], denied: list[str]
    ) -> None:
        self._masker._emit(
            AuditEvent(
                event_type=event_type,
                session_id=self.session_id,
                tenant_id=self.tenant_id,
                actor_id=self.actor_id,
                denied_tokens=len(denied),
                subject_tokens=tuple(resolved),
            )
        )

    def unmask(
        self,
        text: str,
        *,
        can_unmask: CanUnmaskCallback | None = None,
        denied_placeholder: str | None = None,
    ) -> str:
        resolved: dict[str, None] = {}
        denied: list[str] = []
        try:
            return parse_text(
                text, self._resolver(can_unmask, denied_placeholder, resolved, denied)
            )
        finally:
            self._emit_reversal("unmask", resolved, denied)

    def unmask_stream(
        self,
        chunks: Iterable[str],
        *,
        can_unmask: CanUnmaskCallback | None = None,
        denied_placeholder: str | None = None,
    ) -> Iterator[str]:
        resolved: dict[str, None] = {}
        denied: list[str] = []
        try:
            yield from parse_stream(
                chunks, self._resolver(can_unmask, denied_placeholder, resolved, denied)
            )
        finally:
            self._emit_reversal("unmask", resolved, denied)

    async def aunmask_stream(
        self,
        chunks: AsyncIterable[str],
        *,
        can_unmask: CanUnmaskCallback | None = None,
        denied_placeholder: str | None = None,
    ) -> AsyncIterator[str]:
        resolved: dict[str, None] = {}
        denied: list[str] = []
        resolver = self._resolver(can_unmask, denied_placeholder, resolved, denied)
        try:
            async for out in aparse_stream(chunks, resolver):
                yield out
        finally:
            self._emit_reversal("unmask", resolved, denied)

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
            if can_unmask is not None and not can_unmask(record.namespace, record.metadata):
                denied.append(token)
                raise UnauthorizedUnmaskError(f"unmasking a {namespace!r} token is not permitted")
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
            self._emit_reversal("unmask_args", resolved, denied)

    def cloak_tool(
        self,
        *,
        source: SourceKey | None = None,
        allow: Mapping[str, str] | None = None,
        max_rows: int = _DEFAULT_MAX_ROWS,
        output: tools.ToolOutput = "dicts",
        can_unmask: CanUnmaskCallback | None = None,
    ) -> tools.ToolDecorator:
        """Decorator for agent/MCP tools: see :func:`dbcloak.tools.cloak_tool`."""
        return tools.cloak_tool(
            self,
            source=source,
            allow=allow,
            max_rows=max_rows,
            output=output,
            can_unmask=can_unmask,
        )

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
