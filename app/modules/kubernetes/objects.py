"""Cluster objects the fixes create or change, through the node's admin kubeconfig.

The audit reads these objects with kubectl; the fix writes them with kubectl.
Every statement fails closed: a kubectl that cannot reach the API, or an empty
answer, is an error rather than "nothing to do", so a fix is never reported as
applied because the cluster was unreachable.

What the operator decides, the template asks for: the Pod Security level and
whether the default-deny policy also blocks egress. What the benchmark decides
(the policy's name, its empty pod selector, the metrics address) is fixed here.
"""

import re

from .collect import ADMIN_KUBECONFIG

# A template is built before the operator fills it in, so a value that is still
# a placeholder is not checked here; the select it comes from carries the list.
PLACEHOLDER = re.compile(r"^\{[A-Z][A-Z0-9_]*\}$")

KC = f"kubectl --kubeconfig {ADMIN_KUBECONFIG} --request-timeout=30s"

NEED_ADMIN = (
    "command -v kubectl >/dev/null 2>&1 || "
    "{ echo 'kubectl is not installed on this node' >&2; exit 1; }; "
    f"[ -f {ADMIN_KUBECONFIG} ] || "
    "{ echo 'no admin kubeconfig on this node; run the fix on a control-plane node' >&2; exit 1; }; ")

# Namespaces whose workloads are the cluster's own; labelling them with a Pod
# Security level would stop the control plane's pods from being recreated.
SYSTEM_NAMESPACES = "kube-system|kube-public|kube-node-lease|kube-flannel"

PSA_LABEL = "pod-security.kubernetes.io/enforce"

_NAMESPACES = (f"nss=$({KC} get namespaces -o jsonpath='{{.items[*].metadata.name}}' 2>&1) || "
               "{ echo \"kubectl could not list the namespaces: $nss\" | head -1 >&2; exit 1; }; "
               '[ -n "$nss" ] || { echo "kubectl returned no namespaces" >&2; exit 1; }; ')


# ── Pod Security admission ────────────────────────────────────────────────

def psa_label(level: str) -> str:
    """Label every namespace the cluster does not own with a Pod Security level."""
    if level not in ("baseline", "restricted") and not PLACEHOLDER.match(level):
        raise ValueError(f"unknown Pod Security level {level!r}")
    return (NEED_ADMIN + _NAMESPACES +
            f'for ns in $nss; do case "$ns" in {SYSTEM_NAMESPACES}) continue;; esac; '
            f'{KC} label namespace "$ns" {PSA_LABEL}={level} --overwrite >/dev/null || exit 1; done; echo APPLIED')


def psa_check(level: str) -> str:
    """PASS when every namespace the cluster does not own carries the level."""
    return (NEED_ADMIN +
            f"out=$({KC} get namespaces -o jsonpath='{{range .items[*]}}{{.metadata.name}} "
            "{{.metadata.labels.pod-security\\.kubernetes\\.io/enforce}}{{\"\\n\"}}{{end}}' 2>/dev/null) || "
            "{ echo FAIL; exit 0; }; [ -n \"$out\" ] || { echo FAIL; exit 0; }; "
            f"bad=$(echo \"$out\" | awk -v lvl={level} '$1 !~ /^({SYSTEM_NAMESPACES})$/ && $2 != lvl {{ n++ }} "
            "END { print n + 0 }'); [ \"$bad\" -eq 0 ] && echo PASS || echo FAIL")


# ── Default-deny NetworkPolicy ───────────────────────────────────────────

def _policy(types) -> str:
    body = "".join(f"  - {t}\n" for t in types)
    return ("apiVersion: networking.k8s.io/v1\n"
            "kind: NetworkPolicy\n"
            "metadata:\n"
            "  name: default-deny\n"
            "  labels:\n"
            "    app.kubernetes.io/managed-by: ngcorion\n"
            "spec:\n"
            "  podSelector: {}\n"
            "  policyTypes:\n" + body)


def _types(text):
    """The policy types a default-deny policy blocks, from the operator's answer."""
    if isinstance(text, str):
        if PLACEHOLDER.match(text.strip()):
            return ["Ingress"]
        if text.strip() == "Ingress":
            return ["Ingress"]
        if text.strip() == "Ingress and Egress":
            return ["Ingress", "Egress"]
        raise ValueError(f"unknown policy scope {text!r}")
    return list(text)


def netpol(types) -> str:
    """Add a default-deny NetworkPolicy to every namespace that has none."""
    types = _types(types)
    for t in types:
        if t not in ("Ingress", "Egress"):
            raise ValueError(f"unknown policy type {t!r}")
    return (NEED_ADMIN + _NAMESPACES +
            f"have=$({KC} get networkpolicies -A -o jsonpath='{{range .items[*]}}{{.metadata.namespace}}{{\"\\n\"}}{{end}}' "
            "2>&1) || { echo \"kubectl could not list the network policies: $have\" | head -1 >&2; exit 1; }; "
            f'for ns in $nss; do case "$ns" in {SYSTEM_NAMESPACES}) continue;; esac; '
            'echo "$have" | grep -qx "$ns" && continue; '
            f'{KC} -n "$ns" apply -f - >/dev/null <<\'YAML\'\n{_policy(types)}YAML\ndone; echo APPLIED')


def netpol_check(types) -> str:
    """PASS when no namespace the cluster does not own is without a NetworkPolicy."""
    _types(types)
    return (NEED_ADMIN +
            f"nss=$({KC} get namespaces -o jsonpath='{{.items[*].metadata.name}}' 2>/dev/null) || {{ echo FAIL; exit 0; }}; "
            f"have=$({KC} get networkpolicies -A -o jsonpath='{{range .items[*]}}{{.metadata.namespace}}{{\"\\n\"}}{{end}}' "
            "2>/dev/null) || { echo FAIL; exit 0; }; [ -n \"$nss\" ] || { echo FAIL; exit 0; }; "
            f"bad=$(for ns in $nss; do case \"$ns\" in {SYSTEM_NAMESPACES}) continue;; esac; "
            'echo "$have" | grep -qx "$ns" || echo x; done | wc -l); '
            "[ \"$bad\" -eq 0 ] && echo PASS || echo FAIL")


# ── kube-proxy metrics ───────────────────────────────────────────────────

PROXY_EDIT = r'''
import re, sys
path, addr = sys.argv[1], sys.argv[2]
lines = open(path).read().split("\n")
out, done = [], False
for line in lines:
    if re.match(r"^metricsBindAddress\s*:", line):
        out.append("metricsBindAddress: " + addr)
        done = True
    else:
        out.append(line)
if not done:
    if out and out[-1] == "":
        out.insert(len(out) - 1, "metricsBindAddress: " + addr)
    else:
        out.append("metricsBindAddress: " + addr)
open(path, "w").write("\n".join(out))
'''

_PROXY_CONFIG = (f"{KC} -n kube-system get configmap kube-proxy "
                 "-o jsonpath='{.data.config\\.conf}'")


def proxy_metrics(addr: str) -> str:
    """Bind the kube-proxy metrics endpoint to an address, in the ConfigMap it reads."""
    return (NEED_ADMIN +
            # A flag on the daemonset would win over the ConfigMap, so it is refused
            # rather than edited: its value is the cluster's, not this control's.
            f"args=$({KC} -n kube-system get daemonset kube-proxy -o jsonpath="
            "'{.spec.template.spec.containers[0].args}' 2>/dev/null); "
            "case \"$args\" in *metrics-bind-address*) echo 'kube-proxy is started with --metrics-bind-address on the "
            "daemonset; change that argument instead of the ConfigMap' >&2; exit 1;; esac; "
            "f=$(mktemp) || exit 1; "
            f"{_PROXY_CONFIG} > \"$f\" || {{ rm -f \"$f\"; echo 'the kube-proxy ConfigMap could not be read' >&2; exit 1; }}; "
            "[ -s \"$f\" ] || { rm -f \"$f\"; echo 'the kube-proxy ConfigMap carries no config.conf' >&2; exit 1; }; "
            "command -v python3 >/dev/null 2>&1 || { rm -f \"$f\"; echo 'python3 is needed to edit the kube-proxy config' >&2; exit 1; }; "
            f"python3 - \"$f\" {addr} <<'PY'\n{PROXY_EDIT.strip()}\nPY\n"
            "patch=$(python3 -c 'import json, sys; print(json.dumps({\"data\": {\"config.conf\": open(sys.argv[1]).read()}}))' \"$f\") "
            "|| { rm -f \"$f\"; exit 1; }; "
            f"{KC} -n kube-system patch configmap kube-proxy --type merge -p \"$patch\" || {{ rm -f \"$f\"; exit 1; }}; "
            "rm -f \"$f\"; "
            f"{KC} -n kube-system rollout restart daemonset/kube-proxy")


def proxy_metrics_check(addr: str) -> str:
    """PASS when the kube-proxy ConfigMap now carries the address."""
    return (NEED_ADMIN +
            f"v=$({_PROXY_CONFIG} 2>/dev/null | sed -n 's/^metricsBindAddress:[[:space:]]*//p' | tail -1); "
            f"[ \"$v\" = {addr} ] && echo PASS || echo FAIL")
