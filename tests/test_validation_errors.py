import json

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel

from app.middleware.validation_errors import request_validation_error
from tests.test_agent import asgi_request


def test_missing_field_error_does_not_echo_the_submitted_object():
    app = FastAPI(exception_handlers={RequestValidationError: request_validation_error})

    class Form(BaseModel):
        name: str
        note: str

    @app.post("/form")
    def save(form: Form):
        return form

    status, body = asgi_request(app, "POST", "/form", b'{"note":"test input that should stay private"}',
                                headers=[("Content-Type", "application/json")])
    assert status == 422
    assert json.loads(body) == {
        "detail": [{"type": "missing", "loc": ["body", "name"], "msg": "Field required"}]
    }


def test_production_api_uses_the_safe_validation_handler():
    from app.main import app

    assert app.exception_handlers[RequestValidationError] is request_validation_error
