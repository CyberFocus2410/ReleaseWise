"""RFC 9457 application/problem+json error responses (FRD.md §12, architecture.md §6)."""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse


class ProblemDetailError(Exception):
    """Domain/HTTP error rendered as RFC 9457 application/problem+json."""

    def __init__(
        self,
        *,
        status_code: int,
        code: str,
        title: str,
        detail: str,
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.code = code
        self.title = title
        self.detail = detail


async def problem_detail_handler(_request: Request, exc: Exception) -> JSONResponse:
    """FastAPI exception handler returning RFC 9457 problem+json."""
    if not isinstance(exc, ProblemDetailError):
        raise exc
    return JSONResponse(
        status_code=exc.status_code,
        media_type="application/problem+json",
        content={
            "type": f"https://appready.invalid/problems/{exc.code}",
            "title": exc.title,
            "status": exc.status_code,
            "detail": exc.detail,
            "code": exc.code,
        },
    )
