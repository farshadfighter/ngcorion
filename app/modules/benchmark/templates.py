"""
Remediation templates and their parameters.

A template is the list of statements that fixes one check, plus statements
that print PASS or FAIL afterwards. A fix only counts when verification
prints PASS (and no FAIL): a statement that ran without error is not proof
the setting took. {PARAM} placeholders are filled from user input that has
been validated against the parameter's metadata first.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from app.core.hardening_param_security import ParameterSecurityError

PLACEHOLDER_RE = re.compile(r"\{[A-Z][A-Z0-9_]*\}")

# A name the target holds: an account, a grantee, a table, a role. Deliberately narrow -
# it is what makes an "identifier" parameter safe to put into a statement unquoted.
IDENTIFIER_RE = re.compile(r"[A-Za-z][A-Za-z0-9_$#.]{0,127}")

# A password the operator typed. It is inserted inside a quoted literal, so the only
# characters that could end the literal early are refused; the rest is allowed.
PASSWORD_RE = re.compile(r"[^\x00-\x1f\"]{8,128}")

# Characters that would break out of the quoted contexts templates substitute
# into, or start a shell/PowerShell sub-expression.
UNSAFE_TEXT_CHARS = ("'", '"', "`", "$", ";", "|", "&", "<", ">", "\n", "\r", "{", "}", "\\")


@dataclass
class ParamMeta:
    """A typed hardening parameter: text (deny-listed characters, optional regex), number (range) or
    select (fixed options), with its label, help and default as the UI shows them.
    """
    name: str
    # text / number / select / identifier / password. An identifier is a name the
    # database or the directory holds (an account, a grantee, a table): it is checked
    # against a strict allowlist instead of the shell denylist, which would reject
    # ordinary Oracle names such as AUD$. A password is never echoed back: the run
    # redacts it from the statements, their output and the recorded history.
    input_type: str
    label: str
    description: str
    required: bool = True
    default: Optional[str] = None
    placeholder: Optional[str] = None
    validation: Optional[str] = None   # regex a text value must match in full
    # The value is always inserted inside a single-quoted literal, so the shell denylist
    # (which also refuses characters harmless there, such as a backslash) is skipped and
    # the regex above is the whole check.
    quoted: bool = False
    options: Optional[List[str]] = None
    min_value: Optional[int] = None
    max_value: Optional[int] = None


@dataclass
class HardeningTemplate:
    """The fix of one check: statements to run, statements that verify it (must print PASS), the
    parameters it takes, and flags (restarts a service, manual only, warning to accept first).
    """
    check_id: str
    description: str
    statements: List[str]
    verify_statements: List[str] = field(default_factory=list)
    requires_restart: bool = False
    manual_only: bool = False
    parameters: List[str] = field(default_factory=list)
    # Shown before the fix runs: side effects the operator must accept
    # ("cannot be undone", "restarts the service", ...).
    warning: Optional[str] = None
    # For a device whose CLI cannot print PASS/FAIL (a switch or firewall showing its running
    # configuration), the verification output is judged by what it must contain or must not.
    verify_expect: Optional[str] = None
    verify_absent: Optional[str] = None
    # Judge the fix by re-running the module's own audit rule against a fresh collection. This is
    # how a control whose remediation is a configuration block is verified: the rule that found it
    # is the rule that must now pass.
    verify_by_reaudit: bool = False
    # The change cannot be undone by the guard (a reset password, a one-way directory feature).
    # The run records it so a revert is never reported as complete when it is not.
    irreversible: bool = False


class TemplateSet:
    """The templates and parameters of one module."""

    def __init__(self):
        self.templates: Dict[str, HardeningTemplate] = {}
        self.params: Dict[str, ParamMeta] = {}
        # Every id that was registered more than once, as (id, whether the entry it
        # replaced was the manual one). The dict keeps the last registration, so a
        # second one silently replaces the first - which is how a fix disappears
        # behind a later ``manual()`` for the same control. The list makes that
        # visible to the test suite instead of leaving it to be spotted in the
        # report.
        self.replaced: List[Tuple[str, bool]] = []
        # The ids a module means to replace on purpose, because its own template is
        # the right one for that platform (the domain controller's registry path,
        # for instance). Everything else that replaces a fix is a mistake.
        self.declared_replacements: set = set()

    # ── registration ──
    def add(self, template: HardeningTemplate) -> HardeningTemplate:
        previous = self.templates.get(template.check_id)
        if previous is not None:
            entry = (template.check_id, previous.manual_only)
            if entry not in self.replaced:
                self.replaced.append(entry)
        self.templates[template.check_id] = template
        return template

    def manual(self, check_id: str, description: str) -> HardeningTemplate:
        return self.add(HardeningTemplate(check_id=check_id, description=description,
                                          statements=[], manual_only=True))

    def param(self, meta: ParamMeta) -> ParamMeta:
        self.params[meta.name] = meta
        return meta

    # ── lookup ──
    def get(self, check_id: str) -> Optional[HardeningTemplate]:
        return self.templates.get(check_id)

    def supported(self) -> List[str]:
        return sorted(self.templates)

    def params_for(self, check_id: str) -> List[ParamMeta]:
        """The parameter definitions a check's template uses."""
        t = self.get(check_id)
        if not t:
            return []
        return [self.params[n] for n in t.parameters if n in self.params]

    def has_fix(self, check_id: str) -> bool:
        t = self.get(check_id)
        return bool(t and not t.manual_only)

    def auto_fixable(self, check_id: str) -> bool:
        if not self.has_fix(check_id):
            return False
        return all(p.default is not None for p in self.params_for(check_id))

    def defaults(self, check_id: str) -> Dict[str, str]:
        return {p.name: p.default for p in self.params_for(check_id) if p.default is not None}

    def merged(self, check_id: str, parameters: Optional[Dict[str, Any]]) -> Dict[str, str]:
        """Defaults under the caller's values; empty strings do not override."""
        out = dict(self.defaults(check_id))
        for k, v in (parameters or {}).items():
            if v is not None and str(v).strip() != "":
                out[k] = str(v)
        return out

    def secret_values(self, check_id: str, parameters: Optional[Dict[str, Any]]) -> List[str]:
        """The password values of this check's run, for redacting everything the run keeps."""
        params = self.merged(check_id, parameters)
        return [str(params[p.name]) for p in self.params_for(check_id)
                if p.input_type == "password" and params.get(p.name)]

    def redact(self, check_id: str, parameters: Optional[Dict[str, Any]], text: Any) -> Any:
        """The same text with every password of this check replaced. Only for copies that are
        stored or displayed - never for a statement that is about to run."""
        if text is None:
            return text
        out = str(text)
        for value in self.secret_values(check_id, parameters):
            out = out.replace(value, "<REDACTED>")
        return out

    def categorize(self, check_ids: List[str]) -> Dict[str, List[str]]:
        """Sort checks for Harden All: fixable with defaults, needing parameters from the user, or
        without an automatic fix.
        """
        auto, needs, unsupported = [], [], []
        for cid in check_ids:
            if not self.has_fix(cid):
                unsupported.append(cid)
            elif self.auto_fixable(cid):
                auto.append(cid)
            else:
                needs.append(cid)
        return {"auto_fixable": auto, "needs_params": needs, "not_supported": unsupported}

    def aggregate(self, check_ids: List[str]) -> Dict[str, Any]:
        """The parameters of several checks merged into one form (each parameter once, with the checks
        that use it).
        """
        out: Dict[str, Any] = {}
        for cid in check_ids:
            for p in self.params_for(cid):
                if p.name not in out:
                    out[p.name] = {
                        "type": p.input_type, "label": p.label, "description": p.description,
                        "required": p.required and p.default is None, "default": p.default,
                        "placeholder": p.placeholder, "validation": p.validation,
                        "options": p.options, "min_value": p.min_value, "max_value": p.max_value,
                        "checks": [cid],
                    }
                elif cid not in out[p.name]["checks"]:
                    out[p.name]["checks"].append(cid)
        return out

    def missing(self, check_id: str, parameters: Optional[Dict[str, Any]]) -> List[str]:
        """Required parameters with no default that the caller left empty -
        including confirmation gates that never appear in a statement."""
        merged = self.merged(check_id, parameters)
        return [p.name for p in self.params_for(check_id)
                if p.required and p.default is None and not merged.get(p.name)]

    # ── validation + substitution ──
    def validate(self, check_id: str, parameters: Dict[str, str]) -> Optional[str]:
        """The first problem with the given parameter values, or None. Unknown names are ignored (never
        substituted); options must be one of the list; numbers must parse and be in range; text must
        avoid shell metacharacters and match the parameter's regex.
        """
        allowed = {p.name: p for p in self.params_for(check_id)}
        for name, value in parameters.items():
            meta = allowed.get(name)
            if meta is None:
                # Unknown names are never substituted; ignore them.
                continue
            value = str(value)
            if meta.options:
                if value not in meta.options:
                    return f"Parameter {name}: value '{value}' not in {meta.options}"
                continue
            if meta.input_type == "number":
                try:
                    number = int(value)
                except ValueError:
                    return f"Parameter {name}: '{value}' is not a number"
                if meta.min_value is not None and number < meta.min_value:
                    return f"Parameter {name}: {number} is below the minimum {meta.min_value}"
                if meta.max_value is not None and number > meta.max_value:
                    return f"Parameter {name}: {number} is above the maximum {meta.max_value}"
                continue
            if meta.input_type == "identifier":
                # A name the target already holds. The allowlist is the whole check: a
                # value that matches it cannot leave the identifier position of the SQL
                # statement, the registry path or the device command it is put in.
                if not IDENTIFIER_RE.fullmatch(value):
                    return f"Parameter {name}: '{value}' is not a valid name"
                continue
            if meta.input_type == "password":
                # The value is quoted, never unquoted, and a quote, a newline or a NUL
                # would end it early. Nothing else is refused: an operator's real
                # password may contain every other punctuation mark.
                if not PASSWORD_RE.fullmatch(value):
                    return (f"Parameter {name}: a password of 8 to 128 characters without "
                            f"quotes or line breaks is required")
                # A module whose quoting cannot carry every punctuation mark narrows it here.
                if meta.validation and not re.fullmatch(meta.validation, value):
                    return f"Parameter {name}: the password contains a character this target cannot take"
                continue
            if not meta.quoted:
                for bad in UNSAFE_TEXT_CHARS:
                    if bad in value:
                        return f"Parameter {name} contains unsupported character {bad!r}"
            if meta.validation and not re.fullmatch(meta.validation, value):
                return f"Parameter {name}: '{value}' is not in the expected format"
        return None

    def _render(self, statements: List[str], check_id: str, parameters: Optional[Dict[str, Any]]) -> List[str]:
        params = self.merged(check_id, parameters)
        error = self.validate(check_id, params)
        if error:
            raise ParameterSecurityError(error)
        metas = {p.name: p for p in self.params_for(check_id)}
        values = {}
        for name, meta in metas.items():
            if name not in params:
                continue
            value = str(params[name])
            if meta.input_type == "number" and not meta.options:
                # Validated by int(), which also accepts surrounding whitespace
                # (a newline would reach the shell) and Persian digits; the
                # device gets the canonical ASCII form only.
                value = str(int(value))
            values[name] = value
        out = []
        for stmt in statements:
            for name, value in values.items():
                stmt = stmt.replace("{" + name + "}", value)
            out.append(stmt)
        return out

    def statements(self, check_id: str, parameters: Optional[Dict[str, Any]] = None) -> List[str]:
        t = self.get(check_id)
        return self._render(t.statements, check_id, parameters) if t else []

    def verify_statements(self, check_id: str, parameters: Optional[Dict[str, Any]] = None) -> List[str]:
        t = self.get(check_id)
        return self._render(t.verify_statements, check_id, parameters) if t else []
