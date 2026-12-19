"""Bounded ASGI request-body readers shared by gateway entry points."""

from __future__ import annotations

from fastapi import Request


async def read_request_body_limited(
    request: Request,
    *,
    max_bytes: int,
) -> tuple[bytes, int, bool]:
    """Read at most ``max_bytes`` of a request body.

    Returns ``(body, total_size, exceeded_limit)``. The collected body is cached
    on the Starlette request so downstream handlers see exactly the bytes that
    were bounded here. A non-positive limit is treated as one byte rather than
    silently falling back to an unbounded read.
    """
    limit = max(1, int(max_bytes))
    total = 0
    collected = bytearray()

    async for chunk in request.stream():
        if not chunk:
            continue
        chunk_size = len(chunk)
        total += chunk_size
        if total <= limit:
            collected.extend(chunk)
            continue
        keep = limit - (total - chunk_size)
        if keep > 0:
            collected.extend(chunk[:keep])
        # Stop consuming immediately. The caller returns the 413 response and
        # the ASGI server owns the unread remainder instead of this coroutine
        # spending unbounded time draining a slow or malicious body.
        return b"", total, True

    body = bytes(collected)
    request._body = body  # type: ignore[attr-defined]
    return body, total, False
