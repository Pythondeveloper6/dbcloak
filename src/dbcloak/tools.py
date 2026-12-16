"""Wrap agent / MCP tool functions: restore allowed tokens going in, mask results coming out."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, Literal, TypeAlias

if TYPE_CHECKING:
    from dbcloak.session import MaskSession
    from dbcloak.types import CanUnmaskCallback, SourceKey

ToolOutput: TypeAlias = Literal["dicts", "json", "markdown", "batch"]
ToolDecorator: TypeAlias = Callable[[Callable[..., Any]], Callable[..., Any]]


def cloak_tool(
    session: MaskSession,
    *,
    source: SourceKey | None = None,
    allow: Mapping[str, str] | None = None,
    max_rows: int = 1000,
    output: ToolOutput = "dicts",
    can_unmask: CanUnmaskCallback | None = None,
) -> ToolDecorator:
    """Return a decorator for sync or async tool functions that return database rows.

    Tokens in the call's arguments are restored only for parameters listed in ``allow``
    (parameter name -> namespace); any other token raises before the function runs.
    """
    if output not in ("dicts", "json", "markdown", "batch"):
        raise ValueError(f"output must be dicts, json, markdown or batch, got {output!r}")
    allowed = dict(allow or {})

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
            clean = session.unmask_args(named, allow=allowed, can_unmask=can_unmask)
            if extra:
                extra = session.unmask_args(extra, allow=allowed, can_unmask=can_unmask)
            for param in signature.parameters.values():
                if param.kind is param.VAR_KEYWORD:
                    clean[param.name] = extra
                elif param.kind is param.VAR_POSITIONAL:
                    clean[param.name] = tuple(clean[param.name])
            bound.arguments.update(clean)
            return bound

        def render(result: Any) -> Any:
            if result is None:
                return None
            batch = session.mask(result, source=source, max_rows=max_rows)
            if output == "batch":
                return batch
            if output == "json":
                return batch.to_json()
            if output == "markdown":
                return batch.to_markdown()
            return batch.to_dicts()

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = restore(args, kwargs)
                return render(await fn(*bound.args, **bound.kwargs))

            return async_wrapper

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            bound = restore(args, kwargs)
            return render(fn(*bound.args, **bound.kwargs))

        return wrapper

    return decorate
