"""Wrap agent / MCP tool functions: restore allowed tokens going in, mask results coming out."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, TypeAlias

from dbcloak.exceptions import DbCloakError, PolicyError

if TYPE_CHECKING:
    from dbcloak.session import MaskSession
    from dbcloak.types import CanUnmaskCallback, SourceKey

ToolOutput: TypeAlias = Literal["dicts", "json", "markdown", "batch"]
ToolDecorator: TypeAlias = Callable[[Callable[..., Any]], Callable[..., Any]]


class SanitizedToolError(DbCloakError):
    """A tool execution failure safe to report to a caller."""

    def __init__(self, code: str, public_message: str) -> None:
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


OutputFormat: TypeAlias = ToolOutput


@dataclass(frozen=True, slots=True)
class ToolSpec:
    source: SourceKey | None
    allow: Mapping[str, str]
    max_rows: int = 1000
    output: OutputFormat = "dicts"
    can_unmask: CanUnmaskCallback | None = None
    sanitize_errors: bool = False
    error_code: str = "TOOL_ERROR"

    def __post_init__(self) -> None:
        if self.output not in ("dicts", "json", "markdown", "batch"):
            raise ValueError(f"output must be dicts, json, markdown or batch, got {self.output!r}")
        object.__setattr__(self, "allow", MappingProxyType(dict(self.allow)))

    def _render(self, session: MaskSession, result: Any) -> Any:
        if result is None:
            return None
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
    ) -> ToolSpec:
        spec = ToolSpec(
            source, allow or {}, max_rows, output, can_unmask, sanitize_errors, error_code
        )
        self._specs[name] = spec
        return spec

    def get(self, name: str) -> ToolSpec:
        try:
            return self._specs[name]
        except KeyError:
            raise PolicyError(f"Unknown tool: {name!r}") from None

    def unmask_tool_call(
        self, session: MaskSession, name: str, args: Mapping[str, Any]
    ) -> dict[str, Any]:
        spec = self.get(name)
        return session.unmask_args(args, allow=spec.allow, can_unmask=spec.can_unmask)

    def mask_tool_result(self, session: MaskSession, name: str, result: Any) -> Any:
        return self.get(name)._render(session, result)


def cloak_tool(
    session: MaskSession,
    *,
    source: SourceKey | None = None,
    allow: Mapping[str, str] | None = None,
    max_rows: int = 1000,
    output: ToolOutput = "dicts",
    can_unmask: CanUnmaskCallback | None = None,
    sanitize_errors: bool = False,
    error_code: str = "TOOL_ERROR",
) -> ToolDecorator:
    """Return a decorator for sync or async tool functions that return database rows.

    Tokens in the call's arguments are restored only for parameters listed in ``allow``
    (parameter name -> namespace); any other token raises before the function runs.
    Set ``sanitize_errors`` to replace unexpected tool exceptions with a public error.
    """
    spec = ToolSpec(source, allow or {}, max_rows, output, can_unmask, sanitize_errors, error_code)

    def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
        signature = inspect.signature(fn)

        def restore(args: tuple[Any, ...], kwargs: dict[str, Any]) -> inspect.BoundArguments:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            named = dict(bound.arguments)
            extra: dict[str, Any] = {}
            for param in signature.parameters.values():
                if param.kind is param.VAR_KEYWORD:
                    # Checked under their own names, or allowing "kwargs" would allow every key.
                    extra = named.pop(param.name)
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

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = restore(args, kwargs)
                try:
                    result = await fn(*bound.args, **bound.kwargs)
                except Exception as exc:
                    if not spec.sanitize_errors or isinstance(exc, DbCloakError):
                        raise
                else:
                    return spec._render(session, result)
                raise SanitizedToolError(
                    spec.error_code, f"Tool execution failed ({spec.error_code})"
                ) from None

            return async_wrapper

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            bound = restore(args, kwargs)
            try:
                result = fn(*bound.args, **bound.kwargs)
            except Exception as exc:
                if not spec.sanitize_errors or isinstance(exc, DbCloakError):
                    raise
            else:
                return spec._render(session, result)
            raise SanitizedToolError(
                spec.error_code, f"Tool execution failed ({spec.error_code})"
            ) from None

        return wrapper

    return decorate
