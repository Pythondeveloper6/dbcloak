"""Guard tool arguments and results at the boundary of a masking session."""

from __future__ import annotations

import functools
import inspect
import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, TypeAlias, cast

from dbcloak.exceptions import (
    DbCloakError,
    PolicyError,
    TokenResolutionError,
    UnauthorizedUnmaskError,
)
from dbcloak.logging_guard import sanitize_exception
from dbcloak.parser import TOKEN_RE

if TYPE_CHECKING:
    from dbcloak.session import MaskSession
    from dbcloak.types import CanUnmaskCallback, SourceKey

ToolOutput: TypeAlias = Literal["dicts", "json", "markdown", "batch"]
ToolDecorator: TypeAlias = Callable[[Callable[..., Any]], Callable[..., Any]]
OutputFormat: TypeAlias = ToolOutput


class SanitizedToolError(DbCloakError):
    """A tool failure safe to report to a caller."""

    def __init__(self, code: str, public_message: str) -> None:
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass(frozen=True, slots=True)
class ToolContext:
    tenant_id: str | None = None
    actor_id: str | None = None
    destination: str | None = None
    purpose: str | None = None
    session_id: str | None = None


@dataclass(frozen=True, slots=True)
class ToolArgPolicy:
    paths: Mapping[str, Collection[str]] = field(default_factory=dict)
    allowed_destinations: Collection[str] | None = None
    allowed_purposes: Collection[str] | None = None
    strict: bool = True
    can_send: Callable[..., bool] | None = None
    max_depth: int = 16
    require_session_id: bool = False
    raw_substring_min_length: int = 4

    def __post_init__(self) -> None:
        if self.raw_substring_min_length < 1:
            raise ValueError("raw_substring_min_length must be at least 1")


def guard_tool_args(
    session: MaskSession,
    args: Mapping[str, Any],
    *,
    policy: ToolArgPolicy,
    context: ToolContext | None = None,
) -> dict[str, Any]:
    """Restore only tokens authorized for a trusted destination, purpose and path."""
    if policy.strict and context is None:
        raise UnauthorizedUnmaskError("tool context is required")
    session_actor = getattr(session, "actor_id", None)
    if session_actor is not None and (context is None or context.actor_id != session_actor):
        raise UnauthorizedUnmaskError("tool context actor does not match session")
    if policy.require_session_id and (context is None or context.session_id != session.session_id):
        raise UnauthorizedUnmaskError("tool context does not match session")
    if context is not None:
        if context.tenant_id != session.tenant_id or (
            context.session_id is not None and context.session_id != session.session_id
        ):
            raise UnauthorizedUnmaskError("tool context does not match session")
        if (
            policy.allowed_destinations is not None
            and context.destination not in policy.allowed_destinations
        ):
            raise UnauthorizedUnmaskError("tool destination is not permitted")
        if policy.allowed_purposes is not None and context.purpose not in policy.allowed_purposes:
            raise UnauthorizedUnmaskError("tool purpose is not permitted")
    if not isinstance(args, Mapping):
        raise PolicyError("tool arguments must be a mapping")
    records = (
        tuple(
            session._vault.list_records(tenant_id=session.tenant_id, session_id=session.session_id)
        )
        if policy.strict
        else ()
    )

    def check_raw(segment: Any, path: str) -> None:
        for record in records:
            raw = record.raw_value
            if isinstance(segment, str):
                if isinstance(raw, str) and raw:
                    if segment == raw or (
                        len(raw) >= policy.raw_substring_min_length and raw in segment
                    ):
                        raise UnauthorizedUnmaskError(
                            "protected raw value is not permitted in tool argument"
                        )
                elif type(raw) in (int, float):
                    raw_text = str(raw)
                    if segment == raw_text or (
                        len(raw_text) >= policy.raw_substring_min_length and raw_text in segment
                    ):
                        raise UnauthorizedUnmaskError(
                            "protected raw value is not permitted in tool argument"
                        )
            elif type(segment) in (int, float) and (
                (type(raw) in (int, float) and segment == raw)
                or (isinstance(raw, str) and raw and str(segment) == raw)
            ):
                raise UnauthorizedUnmaskError(
                    "protected raw value is not permitted in tool argument"
                )

    def declared(path: str) -> bool:
        return path in policy.paths or any(
            p.startswith(f"{path}.") or p.startswith(f"{path}[]") for p in policy.paths
        )

    def walk(value: Any, path: str, depth: int) -> Any:
        if depth > policy.max_depth:
            raise PolicyError("tool arguments exceed maximum depth")
        if policy.strict and path and not declared(path):
            raise PolicyError("unknown tool argument path")
        if isinstance(value, str):
            matches = list(TOKEN_RE.finditer(value))
            if not matches:
                check_raw(value, path)
                return value
            allowed = policy.paths.get(path)
            pieces: list[str] = []
            pos = 0
            whole: Any = None
            for match in matches:
                check_raw(value[pos : match.start()], path)
                namespace = match[1]
                if allowed is None or namespace not in allowed:
                    raise UnauthorizedUnmaskError("token is not permitted at tool argument path")
                if context is None:
                    raise UnauthorizedUnmaskError("tool context is required for token restoration")
                record = session._lookup(match[0])
                if record is None or record.namespace != namespace:
                    raise TokenResolutionError("unknown tool argument token")
                if policy.can_send is not None:
                    try:
                        parameters = inspect.signature(policy.can_send).parameters.values()
                        accepts_metadata = (
                            any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in parameters)
                            or sum(
                                p.kind
                                in (
                                    inspect.Parameter.POSITIONAL_ONLY,
                                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                                )
                                for p in parameters
                            )
                            >= 4
                        )
                        permitted = (
                            policy.can_send(context, namespace, path, record.metadata)
                            if accepts_metadata
                            else policy.can_send(context, namespace, path)
                        )
                    except Exception:
                        permitted = False
                    if not permitted:
                        raise UnauthorizedUnmaskError("tool send is not permitted")
                whole = record.raw_value
                pieces.extend((value[pos : match.start()], str(whole)))
                pos = match.end()
            if len(matches) == 1 and matches[0].span() == (0, len(value)):
                return whole
            check_raw(value[pos:], path)
            pieces.append(value[pos:])
            return "".join(pieces)
        if isinstance(value, Mapping):
            out: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise PolicyError("tool argument keys must be strings")
                check_raw(key, path)
                if policy.strict and any(c in key for c in ".[ ]" if c != " "):
                    raise PolicyError("tool argument key contains reserved path syntax")
                if TOKEN_RE.search(key):
                    raise PolicyError("tool argument keys cannot contain tokens")
                child = f"{path}.{key}" if path else key
                out[key] = walk(item, child, depth + 1)
            return out
        if isinstance(value, (list, tuple)):
            return [walk(item, f"{path}[]", depth + 1) for item in value]
        if value is None or isinstance(value, (bool, int, float)):
            check_raw(value, path)
            return value
        raise PolicyError("unsupported tool argument type")

    return cast(dict[str, Any], walk(args, "", 0))


def guard_tool_result(
    session: MaskSession,
    result: Any,
    *,
    source: SourceKey | None = None,
    recognizers: Sequence[Any] = (),
    scrub_patterns: Sequence[re.Pattern[str] | str] = (),
    format: OutputFormat = "json",
    text_fields: Collection[str] | None = None,
    strict: bool = False,
    max_rows: int | None = None,
) -> Any:
    """Mask untrusted tool output before it enters model context."""
    if result is None:
        return None

    def clean(text: str) -> str:
        masked = session.mask_text(text, recognizers=recognizers)
        for pattern in scrub_patterns:
            masked = re.sub(pattern, "[REDACTED]", masked)
        return masked

    def walk(value: Any, depth: int, field_name: str | None = None) -> Any:
        if depth > 32:
            raise PolicyError("tool result exceeds maximum depth")
        if isinstance(value, str):
            return clean(value) if text_fields is None or field_name in text_fields else value
        if isinstance(value, (bytes, bytearray)):
            if strict:
                raise PolicyError("unsupported tool result type")
            return clean(value.decode("utf-8", errors="replace"))
        if isinstance(value, Mapping):
            if strict and any(not isinstance(k, str) for k in value):
                raise PolicyError("tool result keys must be strings")
            return {clean(str(k)): walk(v, depth + 1, str(k)) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            items = [walk(v, depth + 1, field_name) for v in value]
            return tuple(items) if isinstance(value, tuple) else items
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if strict:
            raise PolicyError("unsupported tool result type")
        return "[REDACTED]"

    if source is not None:
        if format == "batch" and (recognizers or scrub_patterns):
            raise PolicyError(
                "recognizers and scrub_patterns are not supported with format='batch'"
            )
        batch = (
            session.mask(result, source=source)
            if max_rows is None
            else session.mask(result, source=source, max_rows=max_rows)
        )
        # Batch objects retain their structured form; only rendered formats get extra scrubbing.
        if format == "batch":
            return batch
        rendered = (
            batch.to_markdown()
            if format == "markdown"
            else batch.to_dicts()
            if format == "dicts"
            else batch.to_json()
        )
        return walk(rendered, 0) if (recognizers or scrub_patterns or strict) else rendered
    return walk(result, 0)


@dataclass(frozen=True, slots=True)
class ToolSpec:
    source: SourceKey | None
    allow: Mapping[str, str]
    max_rows: int = 1000
    output: OutputFormat = "dicts"
    can_unmask: CanUnmaskCallback | None = None
    sanitize_errors: bool = False
    error_code: str = "TOOL_ERROR"
    arg_policy: ToolArgPolicy | None = None
    recognizers: Sequence[Any] = ()
    scrub_patterns: Sequence[re.Pattern[str] | str] = ()
    strict: bool = False

    def __post_init__(self) -> None:
        if self.output not in ("dicts", "json", "markdown", "batch"):
            raise ValueError(f"output must be dicts, json, markdown or batch, got {self.output!r}")
        object.__setattr__(self, "allow", MappingProxyType(dict(self.allow)))

    def _render(self, session: MaskSession, result: Any) -> Any:
        if result is None:
            return None
        if self.strict or self.recognizers or self.scrub_patterns:
            return guard_tool_result(
                session,
                result,
                source=self.source,
                recognizers=self.recognizers,
                scrub_patterns=self.scrub_patterns,
                format=self.output,
                strict=self.strict,
                max_rows=self.max_rows,
            )
        batch = session.mask(result, source=self.source, max_rows=self.max_rows)
        if self.output == "batch":
            return batch
        if self.output == "json":
            return batch.to_json()
        if self.output == "markdown":
            return batch.to_markdown()
        return batch.to_dicts()


class ToolRegistry:
    """Store masking policies by tool name for use across agent calls."""

    def __init__(self) -> None:
        self._specs: dict[str, ToolSpec] = {}

    def register(
        self,
        name: str,
        *,
        source: SourceKey | None = None,
        allow: Mapping[str, str] | None = None,
        max_rows: int = 1000,
        output: OutputFormat = "dicts",
        can_unmask: CanUnmaskCallback | None = None,
        sanitize_errors: bool = False,
        error_code: str = "TOOL_ERROR",
        arg_policy: ToolArgPolicy | None = None,
        recognizers: Sequence[Any] = (),
        scrub_patterns: Sequence[re.Pattern[str] | str] = (),
        strict: bool = False,
    ) -> ToolSpec:
        spec = ToolSpec(
            source,
            allow or {},
            max_rows,
            output,
            can_unmask,
            sanitize_errors,
            error_code,
            arg_policy,
            recognizers,
            scrub_patterns,
            strict,
        )
        self._specs[name] = spec
        return spec

    def get(self, name: str) -> ToolSpec:
        try:
            return self._specs[name]
        except KeyError:
            raise PolicyError(f"Unknown tool: {name!r}") from None

    def unmask_tool_call(
        self,
        session: MaskSession,
        name: str,
        args: Mapping[str, Any],
        *,
        context: ToolContext | None = None,
    ) -> dict[str, Any]:
        spec = self.get(name)
        if spec.arg_policy is not None:
            return guard_tool_args(session, args, policy=spec.arg_policy, context=context)
        return session.unmask_args(args, allow=spec.allow, can_unmask=spec.can_unmask)

    def mask_tool_result(self, session: MaskSession, name: str, result: Any) -> Any:
        return self.get(name)._render(session, result)


def _retyped(
    wrapper: Callable[..., Any], signature: inspect.Signature, output: ToolOutput
) -> Callable[..., Any]:
    """Advertise what the wrapper returns, not what the tool returned before masking.

    Frameworks build their output schema from this annotation.
    """
    returns: Any = str | None if output in ("json", "markdown") else Any
    wrapper.__annotations__ = {**wrapper.__annotations__, "return": returns}
    wrapper.__signature__ = signature.replace(return_annotation=returns)  # type: ignore[attr-defined]
    return wrapper


def cloak_tool(
    session: MaskSession | Callable[[], MaskSession],
    *,
    source: SourceKey | None = None,
    allow: Mapping[str, str] | None = None,
    max_rows: int = 1000,
    output: ToolOutput = "dicts",
    can_unmask: CanUnmaskCallback | None = None,
    sanitize_errors: bool | None = None,
    error_code: str = "TOOL_ERROR",
    arg_policy: ToolArgPolicy | None = None,
    context: ToolContext | Callable[[], ToolContext] | None = None,
    recognizers: Sequence[Any] = (),
    scrub_patterns: Sequence[re.Pattern[str] | str] = (),
    strict: bool = False,
) -> ToolDecorator:
    """Decorate a tool with guarded arguments, masked results, and safe errors.

    Pass a callable as ``session`` (and ``context``) when the tool is registered once but serves
    many requests, as with MCP servers and agent frameworks: it is called on every tool call.
    """
    spec = ToolSpec(
        source,
        allow or {},
        max_rows,
        output,
        can_unmask,
        bool(sanitize_errors),
        error_code,
        arg_policy,
        recognizers,
        scrub_patterns,
        strict,
    )

    def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
        signature = inspect.signature(fn)

        def start() -> tuple[MaskSession, ToolSpec]:
            try:
                current = session() if callable(session) else session
            except Exception as exc:
                # A provider may query a database, so its errors are as sensitive as the tool's.
                safe_error(spec, exc, "session")
                raise
            if sanitize_errors is None and getattr(current._masker, "strict", False):
                return current, replace(spec, sanitize_errors=True)
            return current, spec

        def restore(
            session: MaskSession, args: tuple[Any, ...], kwargs: dict[str, Any]
        ) -> inspect.BoundArguments:
            tool_context = context() if callable(context) else context
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            named = dict(bound.arguments)
            extra: dict[str, Any] = {}
            for param in signature.parameters.values():
                if param.kind is param.VAR_KEYWORD:
                    extra = named.pop(param.name)
            if spec.arg_policy is not None:
                clean = guard_tool_args(
                    session, named, policy=spec.arg_policy, context=tool_context
                )
                if extra:
                    extra = guard_tool_args(
                        session, extra, policy=spec.arg_policy, context=tool_context
                    )
            else:
                clean = session.unmask_args(named, allow=spec.allow, can_unmask=spec.can_unmask)
                if extra:
                    extra = session.unmask_args(extra, allow=spec.allow, can_unmask=spec.can_unmask)
            for param in signature.parameters.values():
                if param.kind is param.VAR_KEYWORD:
                    clean[param.name] = extra
                elif param.kind is param.VAR_POSITIONAL:
                    clean[param.name] = tuple(clean[param.name])
            bound.arguments.update(clean)
            return bound

        def safe_error(spec: ToolSpec, exc: Exception, stage: str) -> None:
            if (
                not spec.sanitize_errors
                or isinstance(exc, (UnauthorizedUnmaskError, PolicyError))
                or (stage not in ("render", "session") and isinstance(exc, DbCloakError))
            ):
                raise exc
            sanitize_exception(exc, code=spec.error_code)
            raise SanitizedToolError(
                spec.error_code, f"Tool execution failed ({spec.error_code})"
            ) from None

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                current, active = start()
                stage = "bind"
                try:
                    bound = restore(current, args, kwargs)
                    stage = "execute"
                    result = await fn(*bound.args, **bound.kwargs)
                    stage = "render"
                    return active._render(current, result)
                except Exception as exc:
                    safe_error(active, exc, stage)

            return _retyped(async_wrapper, signature, output)

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            current, active = start()
            stage = "bind"
            try:
                bound = restore(current, args, kwargs)
                stage = "execute"
                result = fn(*bound.args, **bound.kwargs)
                stage = "render"
                return active._render(current, result)
            except Exception as exc:
                safe_error(active, exc, stage)

        return _retyped(wrapper, signature, output)

    return decorate
