"""Client-visible request validation errors, without Pydantic's raw input or context."""

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


async def request_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
    # A missing field can attach the entire submitted object, not just the invalid field.
    # Validators must keep their human-readable messages free of submitted values.
    detail = [{key: error[key] for key in ("type", "loc", "msg")} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": detail})
