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

Flags that need an audit policy volume or an encryption configuration, and
every RBAC and pod finding, come with guidance only.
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


def _add(sec, description, statements, verify, warning=None, params=(), restart=False):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"K8S-{sec}", description=description, statements=statements, verify_statements=verify,
        parameters=list(params), warning=warning, requires_restart=restart))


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
_flag("1.2.16", A, "audit-log-path", "set", "{AUDIT_LOG}",
      "Write the API server's audit log to a mounted volume.", params=["AUDIT_LOG"])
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
_flag("1.2.27", A, "encryption-provider-config", "set", "{ENCRYPTION_CONFIG}",
      "Encrypt secrets at rest with this configuration.", params=["ENCRYPTION_CONFIG"])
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
    "1.2.16": "Mount a hostPath for the audit log directory into the API server pod and set --audit-log-path.",
    "1.2.27": "Create an EncryptionConfiguration (aescbc or kms), mount it and set --encryption-provider-config.",
    "1.2.28": "Put aescbc, secretbox or kms first in the EncryptionConfiguration, then re-encrypt secrets.",
    "1.2.29": "Set --tls-cipher-suites to ECDHE suites with AES-GCM or ChaCha20.",
    "2.3": "Give etcd real certificates and remove --auto-tls.",
    "2.6": "Give etcd real peer certificates and remove --peer-auto-tls.",
    "3.2.1": "Write an audit policy, mount it and set --audit-policy-file.",
}
for _r in R.all_rules():
    if _r.id not in TEMPLATES.templates:
        TEMPLATES.manual(_r.id, _GUIDANCE.get(_r.section, _r.remediation))
