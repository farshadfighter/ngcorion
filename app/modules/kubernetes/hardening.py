"""
Kubernetes remediation (kubeadm layout).

- File ownership and modes (1.1.x, 4.1.x): only the permission bits the
  benchmark disallows are removed.
- Control plane flags (1.2.x, 1.3.x, 1.4.x): the static pod manifest is
  edited with python3 as text (no YAML library needed on the node), one
  `- --flag=value` line at a time; a copy of the manifest goes to
  /etc/kubernetes/ngcorion-backup first, outside the manifests directory so
  the kubelet never loads it. The kubelet then restarts the component.
- Kubelet settings (4.2.x): a key of the kubelet config file is set - a
  top-level scalar or a nested block such as authentication.anonymous.enabled -
  the kubelet restarted, and the previous file put back automatically if the
  kubelet does not come up again. Refused when the same setting is given as a
  kubelet flag (the flag would win).
- Cluster objects (4.3.1, 5.2.1, 5.3.2): the kube-proxy ConfigMap, the Pod
  Security labels and a default-deny NetworkPolicy are written with kubectl,
  and every statement fails closed when the API cannot be reached.
- Default service accounts (5.1.5): automountServiceAccountToken: false,
  with the node's admin kubeconfig.
- Workload security contexts (5.2.2-5.2.11, 5.7.2, 5.7.3): a pod's spec cannot
  be changed, so the setting is written into the Deployment, StatefulSet or
  DaemonSet that owns it and the controller replaces the pods from the new
  template. The fix is judged by re-running the audit's own rule.
- Files the API server has to read (1.2.16, 1.2.27, 1.2.28, 3.2.1): the audit
  policy, the encryption configuration and the audit log directory are written
  on the node and mounted into the static pod at the same path, because a flag
  naming a path the pod cannot see is a pod that does not start.

Four controls are left to the operator because their remediation is a change to
the workload's own design - what replaces a hostPath volume, how a port is
exposed instead of a hostPort, how an application reads a Secret it is now
handed in its environment, and where an object in `default` belongs. They are
listed in NOT_A_SETTING with that reason, and the audit still reports each one.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from . import kubelet as K
from . import objects as O
from . import rbac as B
from . import rules as R
from .collect import ADMIN_KUBECONFIG, FILE_GROUPS, KUBELET_CONFIG_PATH, MANIFESTS

TEMPLATES = TemplateSet()
TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))
TEMPLATES.param(ParamMeta(
    name="GC_THRESHOLD", input_type="number", label="Terminated pod GC threshold",
    description="How many terminated pods the cluster keeps before garbage collection (Kubernetes default 12500).",
    required=True, min_value=10, max_value=100000, placeholder="1000"))
TEMPLATES.param(ParamMeta(
    name="PIDS_LIMIT", input_type="number", label="Pod PIDs limit",
    description="Maximum number of processes per pod on this node.",
    required=True, min_value=64, max_value=4194304, placeholder="4096"))
TEMPLATES.param(ParamMeta(
    name="PSA_LEVEL", input_type="select", label="Pod Security level",
    description="The Pod Security Standard every namespace the cluster does not own is labelled with.",
    required=True, options=["baseline", "restricted"]))
TEMPLATES.param(ParamMeta(
    name="NETPOL_TRAFFIC", input_type="select", label="Default-deny scope",
    description="What the default-deny NetworkPolicy blocks. Ingress-only keeps outbound traffic working.",
    required=True, options=["Ingress", "Ingress and Egress"]))
TEMPLATES.param(ParamMeta(
    name="RBAC_ROLE", input_type="text", label="Role",
    description="The role the finding names: its name, or namespace/name for a namespaced Role.",
    required=True, validation=r"[a-z0-9][-a-z0-9.:/]{0,251}[a-z0-9]", placeholder="acme-reader"))
TEMPLATES.param(ParamMeta(
    name="RBAC_BINDING", input_type="text", label="Binding",
    description="The binding the finding names: its name, or namespace/name for a RoleBinding.",
    required=True, validation=r"[a-z0-9][-a-z0-9.:/]{0,251}[a-z0-9]", placeholder="acme-admins"))
TEMPLATES.param(ParamMeta(
    name="RBAC_SUBJECT_KIND", input_type="select", label="Subject kind",
    description="What the binding grants cluster-admin to.",
    required=True, options=["User", "Group", "ServiceAccount"]))
TEMPLATES.param(ParamMeta(
    name="RBAC_SUBJECT_NAME", input_type="text", label="Subject name",
    description="The subject to take out of the binding.",
    required=True, validation=r"[A-Za-z0-9][-A-Za-z0-9._:@]{0,252}", placeholder="alice"))


def _add(sec, description, statements, verify, warning=None, params=(), restart=False, reaudit=False):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"K8S-{sec}", description=description, statements=statements, verify_statements=verify,
        parameters=list(params), warning=warning, requires_restart=restart, verify_by_reaudit=reaudit))


# 1.1.x / 4.1.x files ────────────────────────────────────────────────────

def _file_fix(sec, tag, label, owner, mode):
    paths = FILE_GROUPS[tag]
    if owner:
        user = owner.split(":")[0]
        precheck = (f"id {user} >/dev/null 2>&1 || {{ echo 'there is no {user} user on this node: create it first "
                    f"(useradd -r -s /sbin/nologin {user})' >&2; exit 1; }}; " if user != "root" else "")
        _add(sec, f"Set the {label} ownership to {owner}",
             [precheck + f"for f in {paths}; do [ -e \"$f\" ] && chown {owner} \"$f\"; done; true"],
             [f"r=PASS; for f in {paths}; do [ -e \"$f\" ] || continue; "
              f"[ \"$(stat -c %U:%G \"$f\")\" = {owner} ] || r=FAIL; done; echo $r"])
    else:
        _add(sec, f"Set the {label} permissions to {mode:o} or more restrictive",
             [f"for f in {paths}; do [ -e \"$f\" ] || continue; m=$(stat -c %a \"$f\"); "
              f"chmod $(printf '%o' $(( 0$m & 0{mode:o} ))) \"$f\"; done; true"],
             [f"r=PASS; for f in {paths}; do [ -e \"$f\" ] || continue; m=$(stat -c %a \"$f\"); "
              f"[ $(( 0$m & ~0{mode:o} & 07777 )) -eq 0 ] || r=FAIL; done; echo $r"])


for _sec, _tag, _label, _owner, _mode in R.CONTROL_PLANE_FILES + R.NODE_FILES:
    _file_fix(_sec, _tag, _label, _owner, _mode)


# Control plane flags ────────────────────────────────────────────────────

MANIFEST_EDIT = r'''
import os, re, shutil, sys, time
path, binary, flag, op, value = sys.argv[1:6]
lines = open(path).read().split("\n")
idx = next((i for i, l in enumerate(lines) if re.match(r"^\s*- " + re.escape(binary) + r"\s*$", l)), None)
if idx is None:
    sys.exit("the command list of " + binary + " was not found in " + path)
indent = re.match(r"^(\s*)- ", lines[idx]).group(1)
j, found = idx + 1, None
while j < len(lines) and lines[j].startswith(indent + "- "):
    if re.match(r"^\s*- --" + re.escape(flag) + r"(=|\s*$)", lines[j]):
        found = j
    j += 1
current = lines[found].split("=", 1)[1].strip() if found is not None and "=" in lines[found] else ""
if op == "set":
    new = value
else:
    items = [x for x in current.split(",") if x]
    if op == "add" and value not in items:
        items.append(value)
    if op == "remove":
        items = [x for x in items if x != value]
    new = ",".join(items)
if found is not None and new == "":
    del lines[found]
elif found is not None:
    lines[found] = indent + "- --" + flag + "=" + new
elif new != "":
    lines.insert(j, indent + "- --" + flag + "=" + new)
backup = "/etc/kubernetes/ngcorion-backup"
os.makedirs(backup, mode=0o700, exist_ok=True)
name = os.path.basename(path)
if not os.path.exists(os.path.join(backup, name + ".orig")):
    shutil.copy2(path, os.path.join(backup, name + ".orig"))
shutil.copy2(path, os.path.join(backup, name + "." + time.strftime("%Y%m%d%H%M%S") + "-" + str(time.time_ns() % 10**9)))
tmp = os.path.join(backup, ".manifest.tmp")
with open(tmp, "w") as fh:
    fh.write("\n".join(lines))
os.chmod(tmp, os.stat(path).st_mode & 0o7777)
shutil.move(tmp, path)
'''

RESTARTS = ("The kubelet restarts {comp} with the new setting (about half a minute; on a single control-plane "
            "node the API is unavailable meanwhile). The original and each previous manifest are kept in "
            "/etc/kubernetes/ngcorion-backup.")


def manifest_edit(comp, flag, op, value) -> str:
    """Shell statement that edits one flag of a kubeadm static-pod manifest with an embedded Python
    script (set a value, add to or remove from a comma list); the kubelet restarts the component
    when the file changes. Flags and values are module constants or validated parameters.
    """
    path = MANIFESTS[comp]
    return (f"f={path}; [ -f $f ] || {{ echo \"$f not found: {comp} does not run as a kubeadm static pod on this node\" >&2; "
            "exit 1; }; command -v python3 >/dev/null 2>&1 || { echo 'python3 is needed to edit the manifest' >&2; exit 1; }; "
            f"python3 - $f {comp} {flag} {op} {value} <<'PY'\n{MANIFEST_EDIT.strip()}\nPY")


def manifest_check(comp, flag, op, value) -> str:
    """Verify statement for manifest_edit: prints PASS when the manifest carries the flag as asked.
    """
    path = MANIFESTS[comp]
    line = f"grep -E -- '^[[:space:]]*- --{flag}=' {path}"
    if op == "set":
        cond = f"{line} | grep -qE -- '={value}[[:space:]]*$'"
    elif op == "add":
        cond = f"{line} | grep -qE -- '[=,]{value}(,|[[:space:]]*$)'"
    else:
        cond = f"! {line} | grep -qE -- '[=,]{value}(,|[[:space:]]*$)'"
    return f"[ -f {path} ] || {{ echo FAIL; exit 0; }}; if {cond}; then echo PASS; else echo FAIL; fi"


def _flag(sec, comp, flag, op, value, description, warning=None, params=()):
    _add(sec, description, [manifest_edit(comp, flag, op, value)], [manifest_check(comp, flag, op, value)],
         warning=" ".join(x for x in (warning, RESTARTS.format(comp=comp)) if x), params=params)


# A file the API server has to read - an audit policy, an encryption configuration,
# an audit log - is not visible inside its static pod unless the pod mounts it. A flag
# that names an unmounted path is a pod that does not start, so the mount is part of
# the fix rather than a sentence in its warning.

MANIFEST_MOUNT = r'''
import os, re, shutil, sys, time
path, name, target, kind = sys.argv[1:5]
lines = open(path).read().split("\n")

def find(pattern):
    return next((i for i, l in enumerate(lines) if re.match(pattern, l)), None)

def indent(line):
    return len(line) - len(line.lstrip(" "))

mount_at = find(r"^[ \t]+volumeMounts:[ \t]*$")
volume_at = find(r"^[ \t]+volumes:[ \t]*$")
if mount_at is None or volume_at is None:
    sys.exit("this manifest has no volumeMounts or volumes list; add the volume by hand")
if any(re.match(r"^[ \t]+(- )?name:[ \t]*" + re.escape(name) + r"[ \t]*$", l) for l in lines):
    sys.exit("this manifest already has a volume named " + name)


def item_indent(key):
    """The indent the list under this key already uses; YAML allows it to sit at the
    key's own indentation, so the key's indent is not a safe guess."""
    for line in lines[key + 1:]:
        if not line.strip():
            continue
        return indent(line) if re.match(r"^[ \t]*- ", line) else indent(lines[key]) + 2
    return indent(lines[key]) + 2


m = item_indent(mount_at)
v = item_indent(volume_at)
mount = [" " * m + "- mountPath: " + target,
         " " * m + "  name: " + name,
         " " * m + "  readOnly: true"]
volume = [" " * v + "- hostPath:",
          " " * v + "    path: " + target,
          " " * v + "    type: " + kind,
          " " * v + "  name: " + name]
# The later block is inserted first, so the earlier index is still where it was.
for index, block in sorted(((volume_at, volume), (mount_at, mount)), reverse=True):
    lines[index + 1:index + 1] = block
backup = "/etc/kubernetes/ngcorion-backup"
os.makedirs(backup, mode=0o700, exist_ok=True)
base = os.path.basename(path)
if not os.path.exists(os.path.join(backup, base + ".orig")):
    shutil.copy2(path, os.path.join(backup, base + ".orig"))
shutil.copy2(path, os.path.join(backup, base + "." + time.strftime("%Y%m%d%H%M%S")
                               + "-" + str(time.time_ns() % 10**9)))
tmp = os.path.join(backup, ".mount.tmp")
with open(tmp, "w") as fh:
    fh.write("\n".join(lines))
os.chmod(tmp, os.stat(path).st_mode & 0o7777)
shutil.move(tmp, path)
'''


def manifest_mount(comp: str, name: str, target: str, kind: str = "File") -> str:
    """Shell statement that mounts a host path into a kubeadm static pod at the same
    path, so a flag naming that path is one the container can actually read.
    """
    path = MANIFESTS[comp]
    return (f"f={path}; [ -f $f ] || {{ echo \"$f not found: {comp} does not run as a kubeadm static pod on "
            "this node\" >&2; exit 1; }; "
            "command -v python3 >/dev/null 2>&1 || { echo 'python3 is needed to edit the manifest' >&2; exit 1; }; "
            f"python3 - $f {name} {target} {kind} <<'PY'\n{MANIFEST_MOUNT.strip()}\nPY")


def _waits_for(flag: str) -> str:
    """Shell statement that waits, bounded, for the restarted API server to carry a flag.

    The audit reads the running process before the manifest, so a fix that changed the
    manifest and returned at once would be judged against the process it replaced.
    """
    return ("for i in $(seq 1 60); do "
            "ps -eo args= | grep -E '^(\\S*/)?kube-apiserver( |$)' | grep -qE -- "
            f"'--{flag}(=|[[:space:]])' && break; sleep 5; done; true")


# ── The API server's audit policy and encryption configuration ───────────

AUDIT_POLICY_DOC = """apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
  - RequestReceived
rules:
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods/exec", "pods/portforward", "pods/attach", "secrets", "configmaps"]
      - group: "authentication.k8s.io"
        resources: ["tokenreviews"]
  - level: Metadata
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
  - level: Metadata
    resources:
      - group: ""
        resources: ["pods", "services", "namespaces", "serviceaccounts", "persistentvolumes"]
  - level: Metadata
"""


def _write_audit_policy(path: str) -> str:
    """Write the policy where the API server reads it, unless a policy is already there."""
    return (f"f={path}; [ -e \"$f\" ] || {{ mkdir -p \"$(dirname $f)\"; cat > \"$f\" <<'YAML'\n"
            f"{AUDIT_POLICY_DOC}YAML\nchmod 600 \"$f\"; }}; echo \"audit policy: $f\"")


_add("3.2.1", "Give the API server an audit policy it can read",
     [_write_audit_policy("{AUDIT_POLICY_FILE}"),
      manifest_mount("kube-apiserver", "audit-policy", "{AUDIT_POLICY_FILE}"),
      manifest_edit("kube-apiserver", "audit-policy-file", "set", "{AUDIT_POLICY_FILE}"),
      _waits_for("audit-policy-file")],
     [], reaudit=True, params=["AUDIT_POLICY_FILE"],
     warning="The policy is written only when no file is there yet: an existing policy is left as it is and only "
             "mounted. " + RESTARTS.format(comp="kube-apiserver"))


ENCRYPTION_ORDER = r'''
import os, re, shutil, sys
path = sys.argv[1]
lines = open(path).read().split("\n")
start = next((i for i, l in enumerate(lines) if re.match(r"^\s*providers:\s*$", l)), None)
if start is None:
    sys.exit("this encryption configuration has no providers: list")
base = len(lines[start]) - len(lines[start].lstrip())
end = start + 1
while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > base):
    end += 1
body = lines[start + 1:end]
items = [i for i, l in enumerate(body) if re.match(r"^[ \t]*-[ \t]", l)]
if not items:
    sys.exit("no provider entries were found under providers:")
width = len(body[items[0]]) - len(body[items[0]].lstrip())
# A provider entry is a list item at the list's own indentation; the keys nested
# inside one are indented further and are not entries.
starts = [i for i in items if len(body[i]) - len(body[i].lstrip()) == width]
entries = [body[i:(starts[n + 1] if n + 1 < len(starts) else len(body))] for n, i in enumerate(starts)]

def name(entry):
    return re.match(r"^\s*-\s+([a-z0-9]+):", entry[0]).group(1)

if name(entries[0]) != "identity":
    print("the providers are already ordered")
    sys.exit(0)
ordered = [e for e in entries if name(e) != "identity"] + [e for e in entries if name(e) == "identity"]
if name(ordered[0]) == "identity":
    sys.exit("identity is the only provider in this file: a key has to be created before it can encrypt")
backup = "/etc/kubernetes/ngcorion-backup"
os.makedirs(backup, mode=0o700, exist_ok=True)
keep = os.path.join(backup, os.path.basename(path) + ".orig")
if not os.path.exists(keep):
    shutil.copy2(path, keep)
    os.chmod(keep, 0o600)
lines[start + 1:end] = [l for e in ordered for l in e]
with open(path, "w") as fh:
    fh.write("\n".join(lines))
print("identity moved to the end of the provider list")
'''


def _encryption_file(path: str) -> str:
    """Create the encryption configuration when it is not there yet, and only when it is
    not: rewriting one would replace its keys and make every existing Secret unreadable.
    The key is generated inside the command, so it never appears in the run history.
    """
    return (f"f={path}; if [ ! -e \"$f\" ]; then mkdir -p \"$(dirname $f)\"; "
            "k=$(head -c 32 /dev/urandom | base64 | tr -d '\\n'); "
            "cat > \"$f\" <<YAML\n"
            "apiVersion: apiserver.config.k8s.io/v1\n"
            "kind: EncryptionConfiguration\n"
            "resources:\n"
            "  - resources:\n"
            "      - secrets\n"
            "    providers:\n"
            "      - aescbc:\n"
            "          keys:\n"
            "            - name: key1\n"
            "              secret: $k\n"
            "      - identity: {}\n"
            "YAML\n"
            "chmod 600 \"$f\"; unset k; fi; echo \"encryption configuration: $f\"")


def _reorder_providers(path: str) -> str:
    return (f"f={path}; [ -f \"$f\" ] || {{ echo \"$f is not there\" >&2; exit 1; }}; "
            "command -v python3 >/dev/null 2>&1 || { echo 'python3 is needed to edit the configuration' >&2; exit 1; }; "
            f"python3 - \"$f\" <<'PY'\n{ENCRYPTION_ORDER.strip()}\nPY")


def _reencrypt() -> str:
    """Rewrite every Secret through the API so it is stored with the new provider."""
    kc = f"kubectl --kubeconfig {ADMIN_KUBECONFIG} --request-timeout=30s"
    return (f"for i in $(seq 1 60); do {kc} get --raw /readyz >/dev/null 2>&1 && break; sleep 5; done; "
            f"{kc} get secrets -A -o json | {kc} replace -f - >/dev/null && "
            "echo 'every Secret has been written again with the new provider'")


_add("1.2.28", "Encrypt Secrets at rest with a real provider",
     [_encryption_file("{ENCRYPTION_CONFIG}"),
      _reorder_providers("{ENCRYPTION_CONFIG}"),
      manifest_mount("kube-apiserver", "encryption-config", "{ENCRYPTION_CONFIG}"),
      manifest_edit("kube-apiserver", "encryption-provider-config", "set", "{ENCRYPTION_CONFIG}"),
      _waits_for("encryption-provider-config"),
      _reencrypt()],
     [], reaudit=True, params=["ENCRYPTION_CONFIG", "CONFIRM"],
     warning="A configuration that already exists keeps its keys: only the order of its providers is changed, so "
             "nothing becomes unreadable. Then every Secret in the cluster is read and written back through the API "
             "server, which is what makes them encrypted - on a large cluster this takes a while, and each Secret's "
             "resourceVersion changes. " + RESTARTS.format(comp="kube-apiserver"))


# ── The values only the operator knows ───────────────────────────────────
# A certificate path, an audit log path, an admission or encryption configuration:
# the benchmark says the flag must be set, the site says to what. Each is a required
# parameter with no default, so the product never invents a path on the node.

def _path_param(name: str, label: str, description: str, placeholder: str) -> None:
    TEMPLATES.param(ParamMeta(
        name=name, input_type="text", label=label, description=description, required=True,
        validation=r"/[A-Za-z0-9_./-]{1,200}", placeholder=placeholder))


_path_param("KUBELET_CLIENT_CERT", "Kubelet client certificate",
            "The client certificate the API server presents to the kubelet.",
            "/etc/kubernetes/pki/apiserver-kubelet-client.crt")
_path_param("KUBELET_CLIENT_KEY", "Kubelet client key",
            "The key of that certificate.", "/etc/kubernetes/pki/apiserver-kubelet-client.key")
_path_param("KUBELET_CA", "Kubelet serving CA",
            "The CA that signed the kubelet serving certificates.",
            "/etc/kubernetes/pki/ca.crt")
_path_param("ADMISSION_CONFIG", "Admission configuration",
            "The admission control configuration file the API server loads.",
            "/etc/kubernetes/admission-config.yaml")
_path_param("AUDIT_LOG", "Audit log path",
            "Where the API server writes its audit log, inside a mounted volume.",
            "/var/log/kubernetes/audit/audit.log")
_path_param("AUDIT_POLICY_FILE", "Audit policy",
            "Where the API server reads its audit policy. The file is mounted into the static pod at this path.",
            "/etc/kubernetes/audit-policy.yaml")
_path_param("SA_KEY", "Service account key",
            "The service account signing key.", "/etc/kubernetes/pki/sa.key")
_path_param("CLIENT_CA", "Client CA",
            "The CA that signed the client certificates the API server accepts.",
            "/etc/kubernetes/pki/ca.crt")
_path_param("ENCRYPTION_CONFIG", "Encryption configuration",
            "The EncryptionConfiguration file for secrets at rest.",
            "/etc/kubernetes/encryption-config.yaml")
_path_param("ROOT_CA", "Root CA",
            "The root CA the controller manager puts in the service account tokens.",
            "/etc/kubernetes/pki/ca.crt")
_path_param("ETCD_CERT", "etcd certificate",
            "The certificate the API server uses to reach etcd.",
            "/etc/kubernetes/pki/apiserver-etcd-client.crt")
_path_param("ETCD_KEY", "etcd key",
            "The key of that certificate.", "/etc/kubernetes/pki/apiserver-etcd-client.key")
_path_param("ETCD_CA", "etcd CA",
            "The CA that signed the etcd server certificate.", "/etc/kubernetes/pki/etcd/ca.crt")
_path_param("TLS_CERT", "API server certificate",
            "The certificate the API server serves.", "/etc/kubernetes/pki/apiserver.crt")
_path_param("TLS_KEY", "API server key",
            "The key of that certificate.", "/etc/kubernetes/pki/apiserver.key")
_path_param("ETCD_PEER_CERT", "etcd peer certificate",
            "The certificate etcd uses with its peers.", "/etc/kubernetes/pki/etcd/peer.crt")
_path_param("ETCD_PEER_KEY", "etcd peer key",
            "The key of that certificate.", "/etc/kubernetes/pki/etcd/peer.key")

STRONG_CIPHERS = (
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,"
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,"
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305")
# The same list as the kubelet config writes it: a YAML list of quoted names.
_CIPHER_LIST = "[" + ", ".join(f'"{c}"' for c in STRONG_CIPHERS.split(",")) + "]"

_path_param("KUBELET_TLS_CERT", "Kubelet serving certificate",
            "The certificate the kubelet serves.", "/etc/kubernetes/pki/kubelet.crt")
_path_param("KUBELET_TLS_KEY", "Kubelet serving key",
            "The key of that certificate.", "/etc/kubernetes/pki/kubelet.key")


def _flag_absent(sec, comp, flag, description, warning=None):
    """A flag the document says must not be set at all."""
    path = MANIFESTS[comp]
    _add(sec, description, [manifest_edit(comp, flag, "set", "")],
         [f"[ -f {path} ] || {{ echo FAIL; exit 0; }}; "
          f"if grep -qE -- '^[[:space:]]*- --{flag}(=|[[:space:]]*$)' {path}; then echo FAIL; else echo PASS; fi"],
         warning=" ".join(x for x in (warning, RESTARTS.format(comp=comp)) if x))


def _flags(sec, comp, ops, description, warning=None, params=()):
    """Several flags of one component changed together, all of which must read back."""
    _add(sec, description, [manifest_edit(comp, *op) for op in ops],
         [manifest_check(comp, *op) for op in ops],
         warning=" ".join(x for x in (warning, RESTARTS.format(comp=comp)) if x), params=params)


A, C, E = "kube-apiserver", "kube-controller-manager", "etcd"

_flag("1.2.1", A, "anonymous-auth", "set", "false",
      "Require authentication before the API server answers a request.",
      warning="kubeadm's liveness probes call the API anonymously; give them a credential or point them at "
              "the authenticated port before this change.", params=["CONFIRM"])
_flag_absent("1.2.2", A, "token-auth-file", "Stop accepting the static token file as an authentication method.",
             warning="A client that still authenticates with a token from that file loses access.")
_flag("1.2.3", A, "enable-admission-plugins", "add", "DenyServiceExternalIPs",
      "Refuse services that ask for an external IP.")
_flag("1.2.6", A, "authorization-mode", "set", "Node,RBAC",
      "Authorise with Node and RBAC instead of AlwaysAllow.",
      warning="A cluster that relied on AlwaysAllow loses the access it never granted.")
_flag("1.2.7", A, "authorization-mode", "set", "Node,RBAC",
      "Authorise the kubelet's requests through the Node authorizer (with RBAC).")
_flag("1.2.8", A, "authorization-mode", "set", "Node,RBAC", "Authorise requests through RBAC (with the Node authorizer).")
_flag("1.2.12", A, "disable-admission-plugins", "remove", "ServiceAccount",
      "Turn the ServiceAccount admission plugin back on.")
_flag("1.2.13", A, "disable-admission-plugins", "remove", "NamespaceLifecycle",
      "Turn the NamespaceLifecycle admission plugin back on.")
_flag("1.2.29", A, "tls-cipher-suites", "set", STRONG_CIPHERS,
      "Offer only the strong TLS cipher suites.")
_flag("1.2.30", A, "service-account-extend-token-expiration", "set", "false",
      "Let a bound service account token keep its own expiry.")
_flag("1.3.6", C, "feature-gates", "add", "RotateKubeletServerCertificate=true",
      "Let the kubelet rotate its serving certificate.")
_flag("2.2", E, "client-cert-auth", "set", "true", "Require a client certificate on the etcd client port.",
      warning="Anything that reaches etcd without a certificate loses access.")
_flag_absent("2.3", E, "auto-tls", "Stop using a self-signed certificate for etcd.")
_flag("2.5", E, "peer-client-cert-auth", "set", "true", "Require a client certificate between etcd peers.",
      warning="A peer that does not present a certificate can no longer join.")
_flag_absent("2.6", E, "peer-auto-tls", "Stop using a self-signed certificate between etcd peers.")

_flags("1.2.4", A, [("kubelet-client-certificate", "set", "{KUBELET_CLIENT_CERT}"),
                    ("kubelet-client-key", "set", "{KUBELET_CLIENT_KEY}")],
       "Give the API server its client certificate for the kubelet.",
       params=["KUBELET_CLIENT_CERT", "KUBELET_CLIENT_KEY"])
_flag("1.2.5", A, "kubelet-certificate-authority", "set", "{KUBELET_CA}",
      "Make the API server check the kubelet's serving certificate.", params=["KUBELET_CA"])
_flag("1.2.9", A, "admission-control-config-file", "set", "{ADMISSION_CONFIG}",
      "Load the admission configuration that carries EventRateLimit.", params=["ADMISSION_CONFIG"])
_add("1.2.16", "Write the API server's audit log to a volume it can reach",
     ["d=$(dirname {AUDIT_LOG}); mkdir -p \"$d\"; "
      + manifest_mount("kube-apiserver", "audit-log", '"$d"', "DirectoryOrCreate")
      + "; " + manifest_edit(A, "audit-log-path", "set", "{AUDIT_LOG}") + "; " + _waits_for("audit-log-path")],
     [], reaudit=True, params=["AUDIT_LOG", "CONFIRM"],
     warning="The log directory is created on the node and mounted into the API server pod at the same path; the "
             "server restarts once for the mount and the flag together. " + RESTARTS.format(comp=A))
_flag("1.2.22", A, "service-account-key-file", "set", "{SA_KEY}",
      "Verify service account tokens with this key.", params=["SA_KEY"])
_flags("1.2.23", A, [("etcd-certfile", "set", "{ETCD_CERT}"), ("etcd-keyfile", "set", "{ETCD_KEY}")],
       "Authenticate the API server to etcd with a client certificate.",
       params=["ETCD_CERT", "ETCD_KEY"])
_flags("1.2.24", A, [("tls-cert-file", "set", "{TLS_CERT}"), ("tls-private-key-file", "set", "{TLS_KEY}")],
       "Serve the API with this certificate.", params=["TLS_CERT", "TLS_KEY"])
_flag("1.2.25", A, "client-ca-file", "set", "{CLIENT_CA}",
      "Accept client certificates signed by this CA.", params=["CLIENT_CA"])
_flag("1.2.26", A, "etcd-cafile", "set", "{ETCD_CA}",
      "Check the etcd server certificate against this CA.", params=["ETCD_CA"])
_add("1.2.27", "Give the API server an encryption configuration it can read",
     [_encryption_file("{ENCRYPTION_CONFIG}"),
      manifest_mount("kube-apiserver", "encryption-config", "{ENCRYPTION_CONFIG}"),
      manifest_edit(A, "encryption-provider-config", "set", "{ENCRYPTION_CONFIG}"),
      _waits_for("encryption-provider-config")],
     [], reaudit=True, params=["ENCRYPTION_CONFIG", "CONFIRM"],
     warning="A configuration that is already there keeps its keys; one is created only when the file is missing. "
             + RESTARTS.format(comp=A))
_flag("1.3.4", C, "service-account-private-key-file", "set", "{SA_KEY}",
      "Sign service account tokens with this key.", params=["SA_KEY"])
_flag("1.3.5", C, "root-ca-file", "set", "{ROOT_CA}",
      "Put this root CA in the service account token.", params=["ROOT_CA"])
_flags("2.1", E, [("cert-file", "set", "{TLS_CERT}"), ("key-file", "set", "{TLS_KEY}")],
       "Serve etcd with this certificate.", params=["TLS_CERT", "TLS_KEY"])
_flags("2.4", E, [("peer-cert-file", "set", "{ETCD_PEER_CERT}"), ("peer-key-file", "set", "{ETCD_PEER_KEY}")],
       "Use this certificate between etcd peers.", params=["ETCD_PEER_CERT", "ETCD_PEER_KEY"])

# The kube-proxy kubeconfig, when the node has one.
_PROXY_CONF = "/etc/kubernetes/proxy.conf"
_add("4.1.3", "Restrict the kube-proxy kubeconfig to its owner",
     [f"for f in {_PROXY_CONF}; do [ -e \"$f\" ] && chmod 600 \"$f\"; done; true"],
     [f"r=PASS; for f in {_PROXY_CONF}; do [ -e \"$f\" ] || continue; "
      f"[ $(( 0$(stat -c %a \"$f\") & ~0600 & 07777 )) -eq 0 ] || r=FAIL; done; echo $r"])
_add("4.1.4", "Give the kube-proxy kubeconfig to root",
     [f"for f in {_PROXY_CONF}; do [ -e \"$f\" ] && chown root:root \"$f\"; done; true"],
     [f"r=PASS; for f in {_PROXY_CONF}; do [ -e \"$f\" ] || continue; "
      f"[ \"$(stat -c %U:%G \"$f\")\" = root:root ] || r=FAIL; done; echo $r"])


A, C, S = "kube-apiserver", "kube-controller-manager", "kube-scheduler"
_flag("1.2.10", A, "enable-admission-plugins", "remove", "AlwaysAdmit", "Remove the AlwaysAdmit admission plugin")
_flag("1.2.11", A, "enable-admission-plugins", "add", "AlwaysPullImages", "Enable the AlwaysPullImages admission plugin",
      warning="Every pod start pulls its image again: pods using images that only exist on the node, or private "
              "images without pull secrets, stop starting; registry outages delay pod starts.", params=["CONFIRM"])
_flag("1.2.14", A, "enable-admission-plugins", "add", "NodeRestriction", "Enable the NodeRestriction admission plugin")
_flag("1.2.15", A, "profiling", "set", "false", "Turn API server profiling off")
_flag("1.2.17", A, "audit-log-maxage", "set", "30", "Keep API server audit logs for 30 days",
      warning="Takes effect once --audit-log-path is set.")
_flag("1.2.18", A, "audit-log-maxbackup", "set", "10", "Keep 10 rotated API server audit logs",
      warning="Takes effect once --audit-log-path is set.")
_flag("1.2.19", A, "audit-log-maxsize", "set", "100", "Rotate API server audit logs at 100 MB",
      warning="Takes effect once --audit-log-path is set.")
_flag("1.2.21", A, "service-account-lookup", "set", "true", "Validate service account tokens against etcd")
_flag("1.3.1", C, "terminated-pod-gc-threshold", "set", "{GC_THRESHOLD}", "Set the terminated pod garbage-collection threshold",
      params=["GC_THRESHOLD"])
_flag("1.3.2", C, "profiling", "set", "false", "Turn controller manager profiling off")
_flag("1.3.3", C, "use-service-account-credentials", "set", "true", "Run each controller with its own service account")
_flag("1.3.7", C, "bind-address", "set", "127.0.0.1", "Bind the controller manager to 127.0.0.1",
      warning="Metrics and health endpoints are then reachable only from the node itself (remote Prometheus scraping stops).",
      params=["CONFIRM"])
_flag("1.4.1", S, "profiling", "set", "false", "Turn scheduler profiling off")
_flag("1.4.2", S, "bind-address", "set", "127.0.0.1", "Bind the scheduler to 127.0.0.1",
      warning="Metrics and health endpoints are then reachable only from the node itself (remote Prometheus scraping stops).",
      params=["CONFIRM"])


# Kubelet settings ───────────────────────────────────────────────────────

def kubelet_edit(pairs, flags=()) -> str:
    """Shell statement that sets keys of the kubelet config file and restarts the kubelet; refused
    when the same setting is given as a command-line flag (the flag would win).
    """
    guard = ""
    for flag in flags:
        guard += ("ps -eo args= | grep -E '^(\\S*/)?kubelet( |$)' | grep -qE -- "
                  f"'--{flag}([= ]|$)' && {{ echo '--{flag} is set on the kubelet command line and would override the "
                  "config file; change it in the kubelet flags (kubeadm-flags.env) instead' >&2; exit 1; }; ")
    return guard + K.edit(KUBELET_CONFIG_PATH, pairs)


def kubelet_check(pairs) -> str:
    return K.check(KUBELET_CONFIG_PATH, pairs)


KUBELET_WARNING = "The kubelet restarts (running pods are not affected); it is put back if it does not start."


def _kubelet(sec, pairs, flags, description, params=(), warning=None):
    _add(sec, description, [kubelet_edit(pairs, flags)], [kubelet_check(pairs)],
         warning=" ".join(x for x in (warning, KUBELET_WARNING) if x), params=params)


_kubelet("4.2.1", [("authentication.anonymous.enabled", "false")], ["anonymous-auth"],
         "Refuse anonymous requests to the kubelet")
_kubelet("4.2.2", [("authorization.mode", "Webhook")], ["authorization-mode"],
         "Authorise the kubelet's requests through the API server")
_kubelet("4.2.3", [("authentication.x509.clientCAFile", "{CLIENT_CA}")], ["client-ca-file"],
         "Accept kubelet clients only with a certificate from this CA", params=["CLIENT_CA"])
_kubelet("4.2.4", [("readOnlyPort", "0")], ["read-only-port"], "Close the kubelet read-only port")
_kubelet("4.2.5", [("streamingConnectionIdleTimeout", "4h0m0s")], ["streaming-connection-idle-timeout"],
         "Time out idle streaming connections after 4 hours")
_kubelet("4.2.6", [("makeIPTablesUtilChains", "true")], ["make-iptables-util-chains"],
         "Let the kubelet manage its iptables chains")
_kubelet("4.2.9", [("tlsCertFile", "{KUBELET_TLS_CERT}"), ("tlsPrivateKeyFile", "{KUBELET_TLS_KEY}")],
         ["tls-cert-file", "tls-private-key-file"], "Give the kubelet a CA-signed serving certificate",
         params=["KUBELET_TLS_CERT", "KUBELET_TLS_KEY"])
_kubelet("4.2.10", [("rotateCertificates", "true")], ["rotate-certificates"], "Rotate the kubelet client certificate")
_kubelet("4.2.11", [("featureGates.RotateKubeletServerCertificate", "true")], ["feature-gates"],
         "Rotate the kubelet serving certificate")
_kubelet("4.2.12", [("tlsCipherSuites", _CIPHER_LIST)], ["tls-cipher-suites"],
         "Offer only the strong TLS cipher suites")
_kubelet("4.2.13", [("podPidsLimit", "{PIDS_LIMIT}")], ["pod-max-pids"], "Limit the number of processes per pod",
         params=["PIDS_LIMIT"])

# The kubelet reads its own flags from the file kubeadm writes, and a drop-in
# of the unit may add more; the flag is taken out of both.
_add("4.2.7", "Stop overriding the node name on the kubelet command line",
     [K.remove_flag("{FLAGS} {UNITS}".replace("{FLAGS}", K.FLAGS_FILE)
                    .replace("{UNITS}", FILE_GROUPS["kubelet_service"]), "hostname-override")],
     ["if ps -eo args= | grep -E '^(\\S*/)?kubelet( |$)' | grep -qE -- '--hostname-override([= ]|$)'; "
      "then echo FAIL; elif systemctl is-active --quiet kubelet; then echo PASS; else echo FAIL; fi"],
     warning="The node re-registers under its own hostname. Where --hostname-override was what matched the node "
             "object's name, the node object is replaced: drain and remove the old one first, or leave this "
             "control alone. " + KUBELET_WARNING, params=["CONFIRM"])


# Cluster objects ────────────────────────────────────────────────────────

_add("4.3.1", "Bind the kube-proxy metrics endpoint to localhost",
     [O.proxy_metrics("127.0.0.1:10249")], [O.proxy_metrics_check("127.0.0.1:10249")],
     warning="kube-proxy is restarted on every node, which interrupts service routing for a few seconds.",
     params=["CONFIRM"])

_add("5.2.1", "Label every namespace the cluster does not own with a Pod Security level",
     [O.psa_label("{PSA_LEVEL}")], [O.psa_check("{PSA_LEVEL}")],
     warning="A pod that violates the level can no longer be created in those namespaces; running pods are left "
             "alone. Start with baseline, or label one namespace by hand first to see what it refuses.",
     params=["PSA_LEVEL", "CONFIRM"])

_add("5.3.2", "Add a default-deny NetworkPolicy to every namespace that has none",
     [O.netpol("{NETPOL_TRAFFIC}")], [O.netpol_check("{NETPOL_TRAFFIC}")],
     warning="New connections are refused until each workload's own policy allows them. Ingress-only leaves "
             "outbound traffic working; adding Egress as well also stops DNS until a policy allows it.",
     params=["NETPOL_TRAFFIC", "CONFIRM"])


# 5.1.5 default service accounts ─────────────────────────────────────────

_KC = f"kubectl --kubeconfig {ADMIN_KUBECONFIG}"
_add("5.1.5", "Stop mounting tokens of the default service accounts",
     # A kubectl failure must fail the fix and its verification: an empty
     # namespace list or empty output is never read as "nothing to do".
     [f"[ -f {ADMIN_KUBECONFIG} ] || {{ echo 'no admin kubeconfig on this node' >&2; exit 1; }}; "
      f"nss=$({_KC} get ns -o jsonpath='{{.items[*].metadata.name}}' 2>&1) || "
      "{ echo \"kubectl failed: $nss\" | head -1 >&2; exit 1; }; "
      "[ -n \"$nss\" ] || { echo 'kubectl returned no namespaces' >&2; exit 1; }; "
      f"for ns in $nss; do "
      f"{_KC} -n \"$ns\" patch serviceaccount default -p '{{\"automountServiceAccountToken\": false}}' >/dev/null || exit 1; done"],
     [f"out=$({_KC} get serviceaccounts -A -o jsonpath='{{range .items[?(@.metadata.name==\"default\")]}}"
      "{.automountServiceAccountToken}{\"\\n\"}{end}' 2>/dev/null) || { echo FAIL; exit 0; }; "
      "[ -n \"$out\" ] || { echo FAIL; exit 0; }; "
      "echo \"$out\" | grep -qvx false && echo FAIL || echo PASS"],
     warning="Pods that use the default service account and call the Kubernetes API lose their token when they are "
             "next recreated; give those workloads their own service account first.", params=["CONFIRM"])



# Pod security ───────────────────────────────────────────────────────────
# A running pod's spec cannot be changed, so each fix writes the setting into the
# workloads outside kube-system that break it, and waits for their pods to be
# replaced from the new template. What it wrote is confirmed by re-running the
# audit's own rule over a fresh collection, not by a second predicate that could
# drift from the one that found the finding.

_POD_WARNING = ("The workload is changed and its pods are replaced from the new template: a pod that still "
                "violates the control no longer starts. A workload managed by GitOps (Argo CD, Flux) is put back "
                "by the next sync.")


def _pod(sec, setting, description, warning=None):
    _add(sec, description, [O.pod_harden(setting)], [], reaudit=True,
         warning=" ".join(x for x in (warning, _POD_WARNING) if x), params=["CONFIRM"])


_pod("5.2.2", "privileged", "Remove privileged mode from every container",
     "A container that needs a host device or a kernel capability stops working.")
_pod("5.2.3", "hostpid", "Stop every pod from sharing the host's process namespace",
     "A container that reads the host's process list stops seeing it.")
_pod("5.2.4", "hostipc", "Stop every pod from sharing the host's IPC namespace",
     "A container that shared the host's shared memory or semaphores loses it.")
_pod("5.2.5", "hostnetwork", "Stop every pod from sharing the host's network namespace",
     "A pod that bound a host port or reached a loopback service on the node is scheduled with its own namespace.")
_pod("5.2.6", "escalation", "Stop every container from gaining privileges through setuid binaries",
     "A setuid binary inside a container no longer gains privileges.")
_pod("5.2.7", "nonroot", "Run every container as a non-root user",
     "A container that runs as root, or whose image expects to, fails to start until it is given a user it can "
     "run as; runAsNonRoot makes the kubelet refuse it rather than let it run.")
_pod("5.2.8", "netraw", "Drop the NET_RAW capability from every container",
     "A container that builds raw packets (ping, some CNI and monitoring agents) stops being allowed to.")
_pod("5.2.9", "added-caps", "Take away every capability a container added",
     "A container that needs a capability it added (NET_ADMIN, SYS_TIME, ...) loses it.")
_pod("5.2.10", "drop-all", "Drop all capabilities from every container",
     "A container that relies on a default capability (CHOWN, SETUID, NET_BIND_SERVICE, ...) loses it.")
_pod("5.2.11", "host-process", "Stop Windows containers from using the host's process namespace",
     "A Windows container that needs the host's process namespace stops working.")
_pod("5.7.2", "seccomp", "Give every pod the runtime default seccomp profile",
     "A container that is not compatible with the runtime's default system calls fails to start.")
_pod("5.7.3", "security-context", "Give every pod and container a security context",
     "The same change as the seccomp and privilege-escalation controls: a workload that breaks under either of "
     "them breaks here.")

_add("5.1.3", "Take every rule that names a wildcard out of the role",
     [B.remove_wildcards("{RBAC_ROLE}")], [B.check_wildcards("{RBAC_ROLE}")],
     warning="The role keeps every rule that names its resources and verbs explicitly. A rule that named * is "
             "removed whole, because what it should be narrowed to is the role's design, not this fix's guess: a "
             "workload that relied on it loses what it allowed until the rule is written back explicitly.",
     params=["RBAC_ROLE", "CONFIRM"])


# RBAC ───────────────────────────────────────────────────────────────────
# The audit names the role that grants too much; the fix takes exactly that
# grant out of it. A wildcard rule or a role the cluster owns is refused: the
# operator is told why rather than losing access by surprise.

def _role_fix(sec, triples, description, warning=None):
    _add(sec, description, [B.remove_grants("{RBAC_ROLE}", triples)], [B.check_grants("{RBAC_ROLE}", triples)],
         warning=" ".join(x for x in (warning, "A workload that relied on this grant stops being allowed to do it. "
                                      "The role keeps every other rule.") if x), params=["RBAC_ROLE", "CONFIRM"])


_role_fix("5.1.2", [(["secrets"], ["get", "list", "watch"], "")],
          "Take read access to Secrets out of the role")
_role_fix("5.1.4", [(["pods"], ["create"], "")], "Take the permission to create pods out of the role")
_role_fix("5.1.8", [(["clusterroles", "roles"], ["bind", "escalate"], "rbac.authorization.k8s.io"),
                    (["users", "groups", "serviceaccounts"], ["impersonate"], ""),
                    (["userextras", "uids"], ["impersonate"], "authentication.k8s.io")],
          "Take bind, escalate and impersonate out of the role",
          warning="Impersonation is how an operator reaches a cluster without a personal account: check that nobody "
                  "depends on it before removing it.")
_role_fix("5.1.9", [(["persistentvolumes"], ["create"], "")],
          "Take the permission to create persistent volumes out of the role")
_role_fix("5.1.10", [(["nodes/proxy"], ["get", "create", "update", "patch", "delete", "list", "watch"], "")],
          "Take access to the nodes/proxy sub-resource out of the role")
_role_fix("5.1.11", [(["certificatesigningrequests/approval"], ["update", "patch"], "certificates.k8s.io")],
          "Take the permission to approve certificate requests out of the role")
_role_fix("5.1.12", [(["validatingwebhookconfigurations", "mutatingwebhookconfigurations"],
                      ["create", "update", "patch", "delete"], "admissionregistration.k8s.io")],
          "Take write access to the admission webhook configurations out of the role")
_role_fix("5.1.13", [(["serviceaccounts/token"], ["create"], "")],
          "Take the permission to mint service account tokens out of the role")

_add("5.1.1", "Take a subject out of the binding that grants it cluster-admin",
     [B.remove_subject("{RBAC_BINDING}", "{RBAC_SUBJECT_KIND}", "{RBAC_SUBJECT_NAME}")],
     [B.check_subject("{RBAC_BINDING}", "{RBAC_SUBJECT_KIND}", "{RBAC_SUBJECT_NAME}")],
     warning="What that subject did through cluster-admin stops working. Give it a narrower role first, or keep one "
             "break-glass account and leave it bound.",
     params=["RBAC_BINDING", "RBAC_SUBJECT_KIND", "RBAC_SUBJECT_NAME", "CONFIRM"])


# Guidance only ──────────────────────────────────────────────────────────

_GUIDANCE = {
    "1.2.1": "Set --anonymous-auth=false; kubeadm's liveness probes call the API anonymously, so give them credentials "
             "or switch them to the authenticated port first.",
    "1.2.3": "Add DenyServiceExternalIPs to --enable-admission-plugins.",
    "1.2.5": "Sign the kubelet serving certificates with a CA and set --kubelet-certificate-authority.",
    "1.2.9": "Write an EventRateLimit admission configuration and pass it with --admission-control-config-file.",
    "1.2.29": "Set --tls-cipher-suites to ECDHE suites with AES-GCM or ChaCha20.",
    "2.3": "Give etcd real certificates and remove --auto-tls.",
    "2.6": "Give etcd real peer certificates and remove --peer-auto-tls.",
}
for _r in R.all_rules():
    if _r.id not in TEMPLATES.templates:
        TEMPLATES.manual(_r.id, _GUIDANCE.get(_r.section, _r.remediation))


# Controls whose remediation is a change to the workload's own design, which the
# product cannot make in the operator's place: what replaces a hostPath volume,
# how a port is exposed instead of a hostPort, how an application reads a Secret
# it is now handed in its environment, and where an object in `default` belongs.
# The audit still reports each of them, and the finding names the workload; the
# change itself is the operator's. Every other scored control has a fix.
NOT_A_SETTING = frozenset({
    "K8S-5.2.12",  # a hostPath volume: what replaces it depends on what the workload reads
    "K8S-5.2.13",  # a hostPort: how the port is exposed instead is the workload's design
    "K8S-5.4.1",   # a Secret in the environment: the application has to be changed to read a file
    "K8S-5.7.4",   # an object in `default`: where it belongs is the operator's decision
})
