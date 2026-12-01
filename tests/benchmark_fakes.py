"""
A simulated host for benchmark-module tests: answers each collection
script with a prepared section, and applies fixes - a template's
statements mark its check fixed, its verification then prints PASS.
"""
import re
from contextlib import contextmanager

from app.modules.benchmark import connectors


class FakeHost:
    def __init__(self, commands, sections, templates, ip="10.0.0.1"):
        self.sections = dict(sections)
        self.by_script = {script: name for name, script in commands.items()}
        self.templates = templates
        self.applied = set()
        self.executed = []
        self.ip = ip

    def run(self, script):
        name = self.by_script.get(script)
        return self.sections.get(name, "(no output)") if name else "(no output)"

    _run_ps = run

    @staticmethod
    def _matches(template_text, script):
        """A rendered statement matches its template with any parameter values."""
        pattern = re.sub(r"\\\{[A-Z][A-Z0-9_]*\\\}", ".+?", re.escape(template_text))
        return re.fullmatch(pattern, script, re.S) is not None

    def execute(self, script):
        self.executed.append(script)
        for cid, t in self.templates.templates.items():
            if any(self._matches(s, script) for s in t.statements):
                self.applied.add(cid)
                return "(ok)"
            if any(self._matches(s, script) for s in t.verify_statements):
                return "PASS" if cid in self.applied else "FAIL"
        return "(ok)"


def install(monkeypatch, host, connector_key="winrm", password_field="windows_password", password="Corp-Pass-1"):
    base = type(connectors.CONNECTORS[connector_key])

    class _Connector(base):
        @contextmanager
        def open(self, ip, creds):
            if creds.get(password_field) != password:
                raise PermissionError("auth failed")
            yield host

    monkeypatch.setitem(connectors.CONNECTORS, connector_key, _Connector())

    # A simulated host has no way to roll anything back, and these tests are about what a
    # run records, not about arming a real device. The guard is simulated too; its own
    # behaviour is tested in test_hardening_runs.py.
    from app.modules.hardening_runs import guards

    real_make_guard = guards.make_guard

    class _SimulatedGuard(guards.BaseGuard):
        """Simulates the mechanism, not the decision: whether this family has a rollback at all is
        still the real factory's answer, so a family without one is still refused (IIS).
        """
        method = "simulated"

        def __init__(self, creds, run_id=0, family=""):
            super().__init__(creds, run_id)
            self.family = family
            self._real = real_make_guard(family, creds, run_id)

        def available(self, executor=None):
            return self._real.available()

        def arm(self, executor, minutes, **kw):
            pass

        def confirm(self):
            pass

        def revert_now(self):
            return True

        def probe_access(self):
            return True

    monkeypatch.setattr(guards, "make_guard",
                        lambda family, creds, run_id=0: _SimulatedGuard(creds, run_id, family))
    return host
