"""Typed exception hierarchy for the Athena Omega Python SDK."""

from __future__ import annotations

from typing import Any


class AthenaError(Exception):
    """Base error raised by the Athena Python SDK."""


class AthenaHttpError(AthenaError):
    """Non-2xx HTTP error returned by an Athena gateway."""

    def __init__(
        self,
        status_code: int,
        message: str,
        *,
        code: str = "HTTP_ERROR",
        payload: Any = None,
    ) -> None:
        super().__init__(f"HTTP {status_code} ({code}): {message}")
        self.status_code = status_code
        self.code = code
        self.message = message
        self.payload = payload


class AthenaAuthError(AthenaHttpError):
    """Authentication or authorization error (HTTP 401 or 403)."""
