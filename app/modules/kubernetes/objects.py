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


# ── Workload security contexts ───────────────────────────────────────────
# A running pod's spec cannot be changed, so the fix changes the workload that
# owns the pod - the Deployment, StatefulSet or DaemonSet - and waits for the
# controller to replace the pod from the new template. The selector below only
# decides which workloads are worth writing to; whether the control now passes
# is settled by re-running the audit's own rule over a fresh collection, so a
# selector that misses a workload fails the fix visibly instead of passing it.

POD_HARDEN = r'''
import json, subprocess, sys

KUBE = ["kubectl", "--kubeconfig", sys.argv[1], "--request-timeout=30s"]
PATCH = sys.argv[2]
KINDS = "deployments,statefulsets,daemonsets"
# The cluster's own workloads are left alone: a Pod Security level on kube-system
# would stop the control plane's pods from being recreated.
SYSTEM = {"kube-system", "kube-public", "kube-node-lease", "kube-flannel"}


def kubectl(*args):
    r = subprocess.run(KUBE + list(args), capture_output=True, text=True)
    if r.returncode != 0:
        msg = ((r.stderr or r.stdout).strip().splitlines() or ["no output"])[0]
        sys.exit("kubectl " + args[0] + " failed: " + msg)
    return r.stdout


def containers(spec):
    return [c for key in ("initContainers", "containers")
            for c in spec.get(key) or [] if isinstance(c, dict)]


def sc(obj):
    """The object's securityContext, created when the fix needs somewhere to write."""
    value = obj.get("securityContext")
    if not isinstance(value, dict):
        value = obj["securityContext"] = {}
    return value


def read_sc(obj):
    value = obj.get("securityContext")
    return value if isinstance(value, dict) else {}


def caps(c):
    value = sc(c).get("capabilities")
    if not isinstance(value, dict):
        value = sc(c)["capabilities"] = {}
    return value


def dropped(c):
    return [str(x).upper() for x in (caps(c).get("drop") or [])]


def drops(c, cap):
    return "ALL" in dropped(c) or cap in dropped(c)


def runs_as_root(spec, c):
    non_root = read_sc(c).get("runAsNonRoot", read_sc(spec).get("runAsNonRoot"))
    user = read_sc(c).get("runAsUser", read_sc(spec).get("runAsUser"))
    return not (non_root is True or (isinstance(user, int) and user > 0))


def seccomp_ok(spec):
    good = ("RuntimeDefault", "Localhost")
    pod = (read_sc(spec).get("seccompProfile") or {}).get("type")
    return all((((read_sc(c).get("seccompProfile") or {}).get("type")) or pod) in good
               for c in containers(spec))


def host_process(spec):
    return [o for o in [spec] + containers(spec)
            if (read_sc(o).get("windowsOptions") or {}).get("hostProcess")]


# ── what breaks the control, and what the fix writes ─────────────────────

def breaks_privileged(spec):
    return any(read_sc(c).get("privileged") for c in containers(spec))


def fix_privileged(spec):
    for c in containers(spec):
        sc(c)["privileged"] = False


def breaks_hostpid(spec):
    return bool(spec.get("hostPID"))


def fix_hostpid(spec):
    spec["hostPID"] = False


def breaks_hostipc(spec):
    return bool(spec.get("hostIPC"))


def fix_hostipc(spec):
    spec["hostIPC"] = False


def breaks_hostnetwork(spec):
    return bool(spec.get("hostNetwork"))


def fix_hostnetwork(spec):
    spec["hostNetwork"] = False


def breaks_escalation(spec):
    return any(read_sc(c).get("allowPrivilegeEscalation") is not False for c in containers(spec))


def fix_escalation(spec):
    for c in containers(spec):
        sc(c)["allowPrivilegeEscalation"] = False


def breaks_root(spec):
    return any(runs_as_root(spec, c) for c in containers(spec))


def fix_root(spec):
    sc(spec)["runAsNonRoot"] = True


def breaks_netraw(spec):
    return any(not drops(c, "NET_RAW") for c in containers(spec))


def fix_netraw(spec):
    for c in containers(spec):
        drop = caps(c).setdefault("drop", [])
        if "NET_RAW" not in drop:
            drop.append("NET_RAW")


def breaks_added_caps(spec):
    return any((read_sc(c).get("capabilities") or {}).get("add") for c in containers(spec))


def fix_added_caps(spec):
    for c in containers(spec):
        caps(c)["add"] = []


def breaks_drop_all(spec):
    return any(not drops(c, "ALL") for c in containers(spec))


def fix_drop_all(spec):
    for c in containers(spec):
        caps(c)["drop"] = ["ALL"]


def breaks_host_process(spec):
    return bool(host_process(spec))


def fix_host_process(spec):
    for obj in host_process(spec):
        sc(obj)["windowsOptions"]["hostProcess"] = False


def breaks_seccomp(spec):
    return not seccomp_ok(spec)


def fix_seccomp(spec):
    sc(spec)["seccompProfile"] = {"type": "RuntimeDefault"}


def breaks_context(spec):
    return not (read_sc(spec) or any(read_sc(c) for c in containers(spec)))


def fix_context(spec):
    # A pod and container security context: the runtime default seccomp profile for
    # the pod, and no privilege escalation for each container.
    sc(spec)["seccompProfile"] = {"type": "RuntimeDefault"}
    for c in containers(spec):
        sc(c)["allowPrivilegeEscalation"] = False


SETTINGS = {
    "privileged": (breaks_privileged, fix_privileged),
    "hostpid": (breaks_hostpid, fix_hostpid),
    "hostipc": (breaks_hostipc, fix_hostipc),
    "hostnetwork": (breaks_hostnetwork, fix_hostnetwork),
    "escalation": (breaks_escalation, fix_escalation),
    "nonroot": (breaks_root, fix_root),
    "netraw": (breaks_netraw, fix_netraw),
    "added-caps": (breaks_added_caps, fix_added_caps),
    "drop-all": (breaks_drop_all, fix_drop_all),
    "host-process": (breaks_host_process, fix_host_process),
    "seccomp": (breaks_seccomp, fix_seccomp),
    "security-context": (breaks_context, fix_context),
}


def roll_out(kind, name, namespace, workload):
    """Wait for the controller to replace the pods from the new template."""
    strategy = (workload.get("spec") or {}).get("updateStrategy") or {}
    if kind == "daemonset" and strategy.get("type") == "OnDelete":
        # This strategy never replaces a running pod on its own.
        selector = ((workload.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}
        kubectl("delete", "pods", "-n", namespace, "-l",
                ",".join(f"{k}={v}" for k, v in selector.items()), "--wait=false")
    r = subprocess.run(KUBE + ["rollout", "status", f"{kind}/{name}", "-n", namespace, "--timeout=120s"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"{kind}/{name} in {namespace} was changed but did not roll out: "
                 + ((r.stderr or r.stdout).strip().splitlines() or ["no output"])[0])


breaks, fix = SETTINGS[PATCH]
items = json.loads(kubectl("get", KINDS, "-A", "-o", "json") or "{}").get("items") or []
targets = []
for workload in items:
    meta = workload.get("metadata") or {}
    if meta.get("namespace") in SYSTEM:
        continue
    spec = ((workload.get("spec") or {}).get("template") or {}).get("spec") or {}
    if breaks(spec):
        targets.append((workload, spec))

if not targets:
    print("no workload outside kube-system needs this change")
    sys.exit(0)

for workload, spec in targets:
    meta = workload["metadata"]
    kind = workload["kind"].lower()
    fix(spec)
    # A merge patch on the template's spec keeps the template's labels and
    # annotations; the container list is replaced by the full list just read.
    kubectl("patch", kind, meta["name"], "-n", meta["namespace"], "--type", "merge",
            "-p", json.dumps({"spec": {"template": {"spec": spec}}}))
    print(f"patched {kind}/{meta['name']} in {meta['namespace']}")

for workload, _ in targets:
    meta = workload["metadata"]
    roll_out(workload["kind"].lower(), meta["name"], meta["namespace"], workload)
print("APPLIED")
'''


def pod_harden(setting: str) -> str:
    """Shell statement that writes one security setting into every workload the
    control names, and waits for its pods to be replaced."""
    if setting not in POD_SETTINGS:
        raise ValueError(f"unknown pod setting {setting!r}")
    return (NEED_ADMIN +
            "command -v python3 >/dev/null 2>&1 || "
            "{ echo 'python3 is needed to edit the workloads' >&2; exit 1; }; "
            f"python3 - {ADMIN_KUBECONFIG} {setting} <<'PY'\n{POD_HARDEN.strip()}\nPY")


POD_SETTINGS = frozenset({
    "privileged", "hostpid", "hostipc", "hostnetwork", "escalation", "nonroot",
    "netraw", "added-caps", "drop-all", "host-process", "seccomp", "security-context",
})
