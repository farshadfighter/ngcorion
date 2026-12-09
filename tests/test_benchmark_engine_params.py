"""Benchmark engine parameters: what reaches the device is the validated,
canonical form of each value."""
import pytest

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, ParameterSecurityError, TemplateSet


def _set():
    ts = TemplateSet()
    ts.param(ParamMeta(name="LIMIT", input_type="number", label="Limit", description="", min_value=1,
                       max_value=100, default="5"))
    ts.param(ParamMeta(name="NAME", input_type="text", label="Name", description="", default="web"))
    ts.add(HardeningTemplate(check_id="X-1", description="d", statements=["set limit {LIMIT} name {NAME}"],
                             verify_statements=["check {LIMIT}"], parameters=["LIMIT", "NAME"]))
    return ts


@pytest.mark.parametrize("raw,expected", [("7", "7"), (" 8\n", "8"), ("۹", "9"), (10, "10")])
def test_numbers_reach_the_device_in_canonical_form(raw, expected):
    assert _set().statements("X-1", {"LIMIT": raw}) == [f"set limit {expected} name web"]


@pytest.mark.parametrize("bad", ["5; reboot", "5\nreboot", "0x10", "1e3"])
def test_non_numbers_are_refused(bad):
    with pytest.raises(ParameterSecurityError):
        _set().statements("X-1", {"LIMIT": bad})


def test_out_of_range_is_refused():
    with pytest.raises(ParameterSecurityError):
        _set().statements("X-1", {"LIMIT": "101"})


@pytest.mark.parametrize("bad", ["a;b", "a|b", "$(id)", "`id`", "a\nb", "{LIMIT}"])
def test_shell_characters_in_text_are_refused(bad):
    with pytest.raises(ParameterSecurityError):
        _set().statements("X-1", {"NAME": bad})


def test_windows_and_mssql_substitute_canonical_numbers():
    from app.modules.mssql.hardening.command_templates import _validated_parameters as mssql
    from app.modules.windows.hardening.command_templates import _validated_parameters as windows
    assert windows({"MAX_PASSWORD_AGE": " 60\n"}) == {"MAX_PASSWORD_AGE": "60"}
    assert mssql({"NUM_ERROR_LOGS": "۱۲"}) == {"NUM_ERROR_LOGS": "12"}


# ── names and passwords the operator supplies ─────────────────────────────

def _decision_set():
    ts = TemplateSet()
    ts.param(ParamMeta(name="GRANTEE", input_type="identifier", label="Account", description=""))
    ts.param(ParamMeta(name="NEW_PASSWORD", input_type="password", label="Password", description=""))
    ts.add(HardeningTemplate(check_id="X-2", description="d",
                             statements=['SQL:ALTER USER SYS IDENTIFIED BY "{NEW_PASSWORD}"',
                                         "SQL:REVOKE ALTER SYSTEM FROM {GRANTEE}"],
                             parameters=["GRANTEE", "NEW_PASSWORD"]))
    return ts


@pytest.mark.parametrize("name", ["APP_USER", "aud$user", "APP.USER", "A1#b"])
def test_an_identifier_is_a_name_the_target_holds(name):
    assert _decision_set().statements("X-2", {"GRANTEE": name, "NEW_PASSWORD": "Long enough 1"})[1] == \
        f"SQL:REVOKE ALTER SYSTEM FROM {name}"


@pytest.mark.parametrize("bad", ["APP USER", "APP;--", "'APP'", "APP\nREVOKE", "1APP"])
def test_an_identifier_cannot_leave_the_identifier_position(bad):
    with pytest.raises(ParameterSecurityError):
        _decision_set().statements("X-2", {"GRANTEE": bad, "NEW_PASSWORD": "Long enough 1"})


@pytest.mark.parametrize("secret", ["Pa$$w0rd-with 'quotes'!", "Ünïcodé-passphrase", "a;b|c&d;e|f"])
def test_a_password_may_contain_every_punctuation_mark(secret):
    rendered = _decision_set().statements("X-2", {"GRANTEE": "APP", "NEW_PASSWORD": secret})
    assert rendered[0] == f'SQL:ALTER USER SYS IDENTIFIED BY "{secret}"'


@pytest.mark.parametrize("bad", ['has"quote', "has\nnewline", "short"])
def test_a_password_that_would_end_the_literal_is_refused(bad):
    with pytest.raises(ParameterSecurityError):
        _decision_set().statements("X-2", {"GRANTEE": "APP", "NEW_PASSWORD": bad})


def test_a_password_is_never_kept_in_what_the_run_records():
    ts = _decision_set()
    secret = "S3cret-passphrase!"
    assert ts.secret_values("X-2", {"NEW_PASSWORD": secret}) == [secret]
    assert ts.redact("X-2", {"NEW_PASSWORD": secret}, f'ALTER USER SYS IDENTIFIED BY "{secret}"') == \
        'ALTER USER SYS IDENTIFIED BY "<REDACTED>"'
    assert ts.redact("X-2", {"NEW_PASSWORD": secret}, None) is None


# ── what a fix may claim it verified ──────────────────────────────────────

class _Rule:
    def __init__(self, manual, verdict=False):
        self.id, self.manual, self.title = "X-9", manual, "a control"
        self.check_fn = lambda dump: verdict


class _Spec:
    def __init__(self, rule, dump=""):
        from app.modules.benchmark.templates import TemplateSet
        self.key = "fake"
        self._rule, self._dump = rule, dump
        self.templates = TemplateSet()

    def collect(self, conn):
        return self._dump

    def rules_for(self, dump):
        return [self._rule]


class _Conn:
    def execute(self, statement):
        return "ok"


def _fix(spec, statement="service password-encryption"):
    from app.modules.benchmark.templates import HardeningTemplate
    spec.templates.add(HardeningTemplate(check_id="X-9", description="d", statements=[statement],
                                         verify_by_reaudit=True))
    return spec


def test_a_review_control_is_confirmed_only_when_the_device_shows_the_change():
    from app.modules.benchmark.hardening_service import run_template

    spec = _fix(_Spec(_Rule(manual=True, verdict=True), dump="line\nservice password-encryption\n"))
    result = run_template(spec, _Conn(), "X-9")
    assert result["success"] is True
    assert result["verification_result"].startswith("PASS")


def test_a_review_control_is_not_called_verified_when_the_device_does_not_show_it():
    from app.modules.benchmark.hardening_service import run_template

    spec = _fix(_Spec(_Rule(manual=True, verdict=True), dump="nothing here"))
    result = run_template(spec, _Conn(), "X-9")
    # The change ran, but the audit cannot vouch for it and the device does not show it.
    assert result["success"] is True
    assert result["verification_result"] is None
    assert "review" in result["note"]


def test_a_scored_control_that_still_fails_is_not_a_success():
    from app.modules.benchmark.hardening_service import run_template

    spec = _fix(_Spec(_Rule(manual=False, verdict=False), dump=""))
    result = run_template(spec, _Conn(), "X-9")
    assert result["success"] is False
    assert "still reads as not met" in result["error_message"]


def test_a_quoted_parameter_may_carry_a_backslash():
    ts = TemplateSet()
    ts.param(ParamMeta(name="ADMIN", input_type="text", label="Admin", description="",
                       validation=r"[A-Za-z0-9._\\@-]{1,128}", quoted=True))
    ts.add(HardeningTemplate(check_id="X-3", description="d",
                             statements=["Set-SPSite -SecondaryOwnerAlias '{ADMIN}'"],
                             parameters=["ADMIN"]))
    assert ts.statements("X-3", {"ADMIN": "DOMAIN\\sp-admin"}) == [
        "Set-SPSite -SecondaryOwnerAlias 'DOMAIN\\sp-admin'"]


def test_a_quoted_parameter_still_has_to_match_its_pattern():
    ts = TemplateSet()
    ts.param(ParamMeta(name="ADMIN", input_type="text", label="Admin", description="",
                       validation=r"[A-Za-z0-9._\\@-]{1,128}", quoted=True))
    ts.add(HardeningTemplate(check_id="X-3", description="d",
                             statements=["Set-SPSite -SecondaryOwnerAlias '{ADMIN}'"],
                             parameters=["ADMIN"]))
    with pytest.raises(ParameterSecurityError):
        ts.statements("X-3", {"ADMIN": "DOMAIN'; Remove-Item C:\\ -Recurse; '"})
