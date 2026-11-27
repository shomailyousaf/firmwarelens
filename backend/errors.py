from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("firmwarelens")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, **extra):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra


def body(code: str, message: str, **extra) -> dict:
    return {"error": {"code": code, "message": message}, **extra}


DENIED = ("FL-AUTH-003", "You do not have permission to do that.")


def install(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def api_error(request: Request, exc: ApiError):
        return JSONResponse(body(exc.code, exc.message, **exc.extra), status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def bad_request(request: Request, exc: RequestValidationError):
        return JSONResponse(body("FL-REQ-001", "The request was not in the expected format."), status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if not request.url.path.startswith("/api/"):
            return PlainTextResponse("Not found" if exc.status_code == 404 else "Error", status_code=exc.status_code)
        if exc.status_code == 404:
            return JSONResponse(body("FL-RES-404", "Not found."), status_code=404)
        if exc.status_code == 405:
            return JSONResponse(body("FL-REQ-405", "That method is not allowed here."), status_code=405)
        return JSONResponse(body(f"FL-GEN-{exc.status_code}", "The request failed."), status_code=exc.status_code)

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception):
        log.exception("Unexpected error on %s %s", request.method, request.url.path)
        return JSONResponse(body("FL-GEN-500", "Something went wrong on the server. The error was logged."),
                            status_code=500)
