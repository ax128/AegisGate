"""Shared bounded HTTP request-body reading helpers."""

from __future__ import annotations

import re
from typing import Final

from starlette.requests import Request


_CONTENT_LENGTH_RE: Final[re.Pattern[str]] = re.compile(r"[0-9]+")


class RequestBodyLimitError(ValueError):
    """A stable, bounded-request failure exposed by gateway entry points."""

    def __init__(self, code: str, *, total_size: int = 0) -> None:
        self.code = code
        self.total_size = max(0, int(total_size))
        super().__init__(code)


def declared_content_length(request: Request) -> int | None:
    """Return a validated Content-Length, or ``None`` when it is absent.

    Duplicate and conflicting raw headers are rejected by the security boundary.
    This helper still validates the value used by direct adapter calls so an
    endpoint cannot silently fall back to an unbounded ``request.body()``.
    """

    raw = (request.headers.get("content-length") or "").strip()
    if not raw:
        return None
    if not _CONTENT_LENGTH_RE.fullmatch(raw):
        raise RequestBodyLimitError("invalid_content_length")
    return int(raw)


async def read_request_body_limited(
    request: Request,
    *,
    max_bytes: int,
) -> tuple[bytes, int]:
    """Read at most *max_bytes* and stop at the first over-limit chunk.

    The returned body is cached on the Starlette request for downstream route
    handlers. A request that exceeds the cap raises before the rest of its body
    is consumed, avoiding a second unbounded buffer or an unnecessary drain.
    """

    declared = declared_content_length(request)
    if max_bytes > 0 and declared is not None and declared > max_bytes:
        raise RequestBodyLimitError(
            "request_body_too_large", total_size=declared
        )

    if max_bytes <= 0:
        body = await request.body()
        return body, len(body)

    total = 0
    collected = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise RequestBodyLimitError(
                "request_body_too_large", total_size=total
            )
        collected.extend(chunk)

    body = bytes(collected)
    request._body = body  # type: ignore[attr-defined]
    # A declared value is useful in audit records even for a synthetic or
    # truncated ASGI test receiver. The actual stream has already been bounded.
    return body, max(total, declared or 0)
