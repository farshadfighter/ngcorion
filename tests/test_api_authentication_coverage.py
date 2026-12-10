"""Keep the API's trust boundaries explicit as new routes are registered."""

from fastapi.routing import APIRoute

from app.core.dependencies import get_current_user

# These paths either intentionally serve public data, use a different credential
# (sign-in, license bootstrap, agent identity), or defer to a protected redirect.
WITHOUT_USER_DEPENDENCY = {
    ("GET", "/"),
    ("GET", "/{full_path:path}"),
    ("GET", "/docs"),
    ("GET", "/health"),
    ("GET", "/api/info"),
    ("GET", "/auth/login-banner"),
    ("POST", "/auth/login"),
    ("POST", "/auth/login/mfa"),
    ("POST", "/auth/logout"),
    ("POST", "/auth/forgot-password"),
    ("POST", "/auth/reset-password"),
    ("GET", "/api/license/status"),
    ("POST", "/api/license/activate"),
    ("POST", "/api/license/offline/request"),
    ("POST", "/api/license/offline/install"),
    ("POST", "/api/agent/enroll/check"),
    ("POST", "/api/agent/enroll"),
    ("POST", "/api/agent/report"),
    ("GET", "/api/agent/ping"),
    ("POST", "/api/fortinet/audit/execute"),
    ("POST", "/api/fortinet/vdoms/discover"),
    ("GET", "/api/fortinet/audit/sessions"),
    ("GET", "/api/fortinet/audit/sessions/{session_id}"),
    ("GET", "/api/fortinet/audit/sessions/{session_id}/results"),
    ("DELETE", "/api/fortinet/audit/sessions/{session_id}"),
    ("POST", "/api/hardening/preview"),
    ("POST", "/api/hardening/execute"),
    ("GET", "/api/hardening/actions"),
    ("GET", "/api/hardening/actions/{action_id}"),
    ("DELETE", "/api/hardening/actions/{action_id}"),
    ("POST", "/api/hardening/auto-audit"),
    ("POST", "/api/hardening/auto-fix"),
}


def _routes(container, prefix=""):
    for route in container.routes:
        if isinstance(route, APIRoute):
            yield prefix + route.path, route
        elif type(route).__name__ == "_IncludedRouter":
            yield from _routes(route.original_router, prefix + route.include_context.prefix)


def _checks_user(dependant):
    return dependant.call is get_current_user or any(_checks_user(d) for d in dependant.dependencies)


def test_every_api_method_has_authentication_or_an_explicit_exception():
    from app.main import app

    routes = list(_routes(app))
    assert len(routes) > 500  # Do not silently lose coverage if the router representation changes.
    assert {
        (method, path)
        for path, route in routes
        if not _checks_user(route.dependant)
        for method in route.methods
    } == WITHOUT_USER_DEPENDENCY
