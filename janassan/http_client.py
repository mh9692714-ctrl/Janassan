"""Small HTTP client built on the standard library."""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from janassan.exceptions import SourceError

LOGGER = logging.getLogger(__name__)
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
_RETRY_STATUS = {429, 500, 502, 503, 504}


def http_get(
    url: str,
    *,
    timeout: float,
    user_agent: str,
    headers: Mapping[str, str] | None = None,
    retries: int = 2,
    backoff: float = 2.0,
) -> bytes:
    """GET ``url`` and return the body.

    Retries on timeouts, connection errors and 429/5xx responses with
    exponential backoff. Proxy settings from the environment are honoured.

    Raises:
        SourceError: after the final failed attempt or on an oversized body.
    """
    request_headers = {"User-Agent": user_agent, "Accept": "application/json, text/plain"}
    request_headers.update(headers or {})
    last_error = "unknown error"
    for attempt in range(retries + 1):
        request = urllib.request.Request(url, headers=request_headers, method="GET")
        retryable = True
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise SourceError("response exceeded the maximum allowed size")
            return body
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code}"
            retryable = exc.code in _RETRY_STATUS
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            reason = getattr(exc, "reason", exc)
            last_error = f"{type(exc).__name__}: {reason}"
        LOGGER.debug("GET %s failed (attempt %d/%d): %s", url, attempt + 1, retries + 1, last_error)
        if not retryable or attempt == retries:
            break
        time.sleep(backoff * (2**attempt))
    raise SourceError(f"request failed: {last_error}")


def http_get_json(url: str, **kwargs: Any) -> Any:
    """GET ``url`` and decode the body as JSON."""
    body = http_get(url, **kwargs)
    try:
        return json.loads(body)
    except ValueError as exc:
        preview = body[:80].decode("utf-8", errors="replace").strip()
        raise SourceError(f"response was not valid JSON (starts with: {preview!r})") from exc
