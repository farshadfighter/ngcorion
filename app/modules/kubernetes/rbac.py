"""Take one grant out of a role, or one subject out of a binding.

The audit reports a role because one of its rules allows something, so the fix
edits exactly that rule and leaves the rest of the role as it is. A wildcard
rule is refused rather than rewritten: removing a grant from
``resources: ["*"]`` would take away everything else the role allows, so the
operator is told to split the role instead of losing access by surprise.

A built-in role is refused too. ``system:*`` and the aggregated roles belong to
the cluster; a change there is undone by the next control-plane upgrade and can
break the components that depend on it.
"""

import re

from .collect import ADMIN_KUBECONFIG

# A template is built before the operator fills it in; a placeholder is not a name.
PLACEHOLDER = re.compile(r"^\{[A-Z][A-Z0-9_]*\}$")

KC = f"kubectl --kubeconfig {ADMIN_KUBECONFIG} --request-timeout=30s"

NEED_ADMIN = (
    "command -v kubectl >/dev/null 2>&1 || "
    "{ echo 'kubectl is not installed on this node' >&2; exit 1; }; "
    f"[ -f {ADMIN_KUBECONFIG} ] || "
    "{ echo 'no admin kubeconfig on this node; run the fix on a control-plane node' >&2; exit 1; }; "
    "command -v python3 >/dev/null 2>&1 || { echo 'python3 is needed to edit the role' >&2; exit 1; }; ")

# A name as the audit prints it: `name` for a cluster-wide object, `namespace/name`
# for a namespaced one. The operator copies it from the finding.
OBJECT_RE = re.compile(r"^[a-z0-9]([-a-z0-9.:]{0,251}[a-z0-9])?(/[a-z0-9]([-a-z0-9.:]{0,251}[a-z0-9])?)?$")

BUILTIN_PREFIX = "system:"
BUILTIN_ROLES = ("cluster-admin", "admin", "edit", "view")

EDIT_GRANTS = r'''
import json, sys
path = sys.argv[1]
triples = []
for spec in sys.argv[2:]:
    group, resources, verbs = spec.split("|")
    triples.append(([r for r in resources.split(",") if r], [v for v in verbs.split(",") if v], group))

def matches(rule, resources, verbs, group):
    groups = rule.get("apiGroups") or [""]
    res = rule.get("resources") or []
    vb = rule.get("verbs") or []
    return (("*" in groups or group in groups)
            and ("*" in res or any(r in res for r in resources))
            and ("*" in vb or any(v in vb for v in verbs)))

rules = json.load(open(path)).get("rules") or []
out, changed = [], 0
for rule in rules:
    hit = None
    for resources, verbs, group in triples:
        if matches(rule, resources, verbs, group):
            hit = (resources, verbs, group)
            break
    if hit is None:
        out.append(rule)
        continue
    resources, verbs, group = hit
    res, vb = rule.get("resources") or [], rule.get("verbs") or []
    if "*" in res or "*" in vb:
        sys.exit("the rule this role grants it with uses a wildcard (resources "
                 + str(res) + ", verbs " + str(vb) + "); narrowing it would take away everything else "
                 "the role allows. Split the role first, then run this again")
    kept_verbs = [v for v in vb if v not in verbs]
    changed += 1
    if kept_verbs:
        out.append({**rule, "verbs": kept_verbs})
        continue
    kept_resources = [r for r in res if r not in resources]
    if kept_resources:
        out.append({**rule, "resources": kept_resources})
if not changed:
    sys.exit("no rule of this role grants what the control reports")
json.dump({"rules": out}, open(path + ".rules", "w"))
'''

CHECK_GRANTS = r'''
import json, sys
data = json.load(open(sys.argv[1]))
triples = []
for spec in sys.argv[2:]:
    group, resources, verbs = spec.split("|")
    triples.append(([r for r in resources.split(",") if r], [v for v in verbs.split(",") if v], group))
bad = 0
for rule in data.get("rules") or []:
    groups = rule.get("apiGroups") or [""]
    res = rule.get("resources") or []
    vb = rule.get("verbs") or []
    for resources, verbs, group in triples:
        if (("*" in groups or group in groups)
                and ("*" in res or any(r in res for r in resources))
                and ("*" in vb or any(v in vb for v in verbs))):
            bad += 1
            break
sys.exit(1 if bad else 0)
'''

EDIT_SUBJECTS = r'''
import json, sys
path, kind, name = sys.argv[1:4]
data = json.load(open(path))
subjects = data.get("subjects") or []
kept = [s for s in subjects if not (s.get("kind") == kind and s.get("name") == name)]
if len(kept) == len(subjects):
    sys.exit("this binding has no subject " + kind + " " + name)
data["subjects"] = kept
json.dump(data, open(path + ".subjects", "w"))
'''

CHECK_SUBJECTS = r'''
import json, sys
data = json.load(open(sys.argv[1]))
kind, name = sys.argv[2:4]
bad = [s for s in data.get("subjects") or [] if s.get("kind") == kind and s.get("name") == name]
sys.exit(1 if bad else 0)
'''


def _name(value: str) -> str:
    if not OBJECT_RE.match(value) and not PLACEHOLDER.match(value):
        raise ValueError(f"invalid object name {value!r}")
    return value


def _kubectl(name: str, verb: str = "get") -> str:
    """`kubectl` for a cluster-wide or a namespaced object, chosen by the name's form."""
    if "/" in name:
        namespace, bare = name.split("/", 1)
        return f"{KC} -n {namespace} {verb} role {bare}"
    return f"{KC} {verb} clusterrole {name}"


def _binding(name: str, verb: str = "get") -> str:
    if "/" in name:
        namespace, bare = name.split("/", 1)
        return f"{KC} -n {namespace} {verb} rolebinding {bare}"
    return f"{KC} {verb} clusterrolebinding {name}"


def _refuse_builtin(name: str) -> str:
    """The cluster owns these; an edit is undone by the next upgrade, or breaks it."""
    bare = name.split("/")[-1]
    if PLACEHOLDER.match(bare):
        return ""
    if bare.startswith(BUILTIN_PREFIX) or bare in BUILTIN_ROLES:
        return (f"case {bare!r} in system:*|cluster-admin|admin|edit|view) echo 'this is a role the cluster "
                "manages: the next control-plane upgrade puts it back, and what depends on it breaks meanwhile' "
                ">&2; exit 1;; esac; ")
    return ""


def _triples(triples) -> str:
    return " ".join("'" + "|".join([g, ",".join(res), ",".join(vb)]) + "'" for res, vb, g in triples)


def remove_grants(role: str, triples) -> str:
    """Shell statement that takes the grants out of one role."""
    _name(role)
    return (NEED_ADMIN + _refuse_builtin(role) +
            f"f=$(mktemp) || exit 1; {_kubectl(role)} -o json > \"$f\" || "
            "{ rm -f \"$f\"; echo 'the role could not be read' >&2; exit 1; }; "
            f"python3 - \"$f\" {_triples(triples)} <<'PY' || {{ rm -f \"$f\" \"$f.rules\"; exit 1; }}\n"
            f"{EDIT_GRANTS.strip()}\nPY\n"
            # The rules are replaced as a whole: a merge patch would append to the list.
            f"{_kubectl(role, 'patch')} --type merge -p \"$(python3 -c 'import json,sys; "
            "print(json.dumps({\"rules\": json.load(open(sys.argv[1]))[\"rules\"]}))' \"$f.rules\")\" "
            "|| { rm -f \"$f\" \"$f.rules\"; exit 1; }; rm -f \"$f\" \"$f.rules\"; echo APPLIED")


def check_grants(role: str, triples) -> str:
    """PASS when the role no longer grants what the control reports."""
    _name(role)
    return (NEED_ADMIN +
            f"f=$(mktemp) || {{ echo FAIL; exit 0; }}; "
            f"{_kubectl(role)} -o json > \"$f\" 2>/dev/null || {{ rm -f \"$f\"; echo FAIL; exit 0; }}; "
            f"python3 - \"$f\" {_triples(triples)} <<'PY' && echo PASS || echo FAIL\n{CHECK_GRANTS.strip()}\nPY\n"
            "rm -f \"$f\"")


def remove_subject(binding: str, kind: str, name: str) -> str:
    """Shell statement that takes one subject out of one binding."""
    _name(binding)
    if ((kind not in ("User", "Group", "ServiceAccount") and not PLACEHOLDER.match(kind))
            or not OBJECT_RE.match(name.replace(":", "/")) and not PLACEHOLDER.match(name)):
        raise ValueError(f"invalid subject {kind}:{name}")
    return (NEED_ADMIN + _refuse_builtin(binding) +
            f"f=$(mktemp) || exit 1; {_binding(binding)} -o json > \"$f\" || "
            "{ rm -f \"$f\"; echo 'the binding could not be read' >&2; exit 1; }; "
            f"python3 - \"$f\" {kind} '{name}' <<'PY' || {{ rm -f \"$f\" \"$f.subjects\"; exit 1; }}\n"
            f"{EDIT_SUBJECTS.strip()}\nPY\n"
            f"{_binding(binding, 'replace')} -f \"$f.subjects\" || {{ rm -f \"$f\" \"$f.subjects\"; exit 1; }}; "
            "rm -f \"$f\" \"$f.subjects\"; echo APPLIED")


def check_subject(binding: str, kind: str, name: str) -> str:
    """PASS when the binding no longer names the subject."""
    _name(binding)
    return (NEED_ADMIN +
            f"f=$(mktemp) || {{ echo FAIL; exit 0; }}; "
            f"{_binding(binding)} -o json > \"$f\" 2>/dev/null || {{ rm -f \"$f\"; echo FAIL; exit 0; }}; "
            f"python3 - \"$f\" {kind} '{name}' <<'PY' && echo PASS || echo FAIL\n{CHECK_SUBJECTS.strip()}\nPY\n"
            "rm -f \"$f\"")


EDIT_WILDCARDS = r'''
import json, sys
path = sys.argv[1]
data = json.load(open(path))
rules = data.get("rules") or []
kept = [r for r in rules
        if "*" not in (r.get("resources") or []) and "*" not in (r.get("verbs") or [])]
if len(kept) == len(rules):
    sys.exit("this role has no rule with a wildcard")
data["rules"] = kept
json.dump(data, open(path + ".rules", "w"))
print("removed " + str(len(rules) - len(kept)) + " rule(s) that named a wildcard")
'''

CHECK_WILDCARDS = r'''
import json, sys
data = json.load(open(sys.argv[1]))
bad = [r for r in data.get("rules") or []
       if "*" in (r.get("resources") or []) or "*" in (r.get("verbs") or [])]
sys.exit(1 if bad else 0)
'''


def remove_wildcards(role: str) -> str:
    """Shell statement that takes every rule naming a wildcard out of one role.

    A wildcard cannot be narrowed to what the role needs - that is the operator's
    decision - so the rule is removed and the rest of the role is left as it is.
    """
    _name(role)
    return (NEED_ADMIN + _refuse_builtin(role) +
            f"f=$(mktemp) || exit 1; {_kubectl(role)} -o json > \"$f\" || "
            "{ rm -f \"$f\"; echo 'the role could not be read' >&2; exit 1; }; "
            f"python3 - \"$f\" <<'PY' || {{ rm -f \"$f\" \"$f.rules\"; exit 1; }}\n{EDIT_WILDCARDS.strip()}\nPY\n"
            f"{_kubectl(role, 'patch')} --type merge -p \"$(python3 -c 'import json,sys; "
            "print(json.dumps({\"rules\": json.load(open(sys.argv[1]))[\"rules\"]}))' \"$f.rules\")\" "
            "|| { rm -f \"$f\" \"$f.rules\"; exit 1; }; rm -f \"$f\" \"$f.rules\"; echo APPLIED")


def check_wildcards(role: str) -> str:
    """PASS when no rule of the role names a wildcard."""
    _name(role)
    return (NEED_ADMIN +
            f"f=$(mktemp) || {{ echo FAIL; exit 0; }}; "
            f"{_kubectl(role)} -o json > \"$f\" 2>/dev/null || {{ rm -f \"$f\"; echo FAIL; exit 0; }}; "
            f"python3 - \"$f\" <<'PY' && echo PASS || echo FAIL\n{CHECK_WILDCARDS.strip()}\nPY\n"
            "rm -f \"$f\"")
