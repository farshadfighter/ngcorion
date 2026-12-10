"""
Kubernetes module (CIS Kubernetes Benchmark, kubeadm).

Node rules run on sections captured from a real kubeadm v1.32.2
control-plane node (kind); cluster rules (section 5) on kubectl JSON built in
tests/k8s_sample.py, passed through the module's own reduction. Also: the
text editors the fixes run on the node (manifest and kubelet config), the
fail-closed behaviour when kubectl cannot reach the API, and the audit ->
fix flow through the engine against a simulated host.

TestLive runs collection and fixes against a real kind node container and
is skipped unless NGCORION_K8S_NODE names one (e.g. ngk-control-plane).
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.core.database import engine as db_engine
from app.models import Asset, AuditResult, User
from app.models.asset_types import AssetType
from app.models.audit import CheckStatus, DeviceType
from app.modules.benchmark.audit_service import BenchmarkAuditService
from app.modules.benchmark.hardening_service import BenchmarkHardeningService, run_template
from app.modules.benchmark.rules import assemble, evaluate, section
from app.modules.benchmark.templates import PLACEHOLDER_RE
from app.modules.kubernetes import collect as C
from app.modules.kubernetes import hardening as H
from app.modules.kubernetes import kubelet as KB
from app.modules.kubernetes import objects as O
from app.modules.kubernetes import rbac as B
from app.modules.kubernetes import rules as R
from app.modules.kubernetes.collect import NO_KUBERNETES, collect, kubernetes_commands
from app.modules.kubernetes.hardening import TEMPLATES
from app.modules.kubernetes.spec import SPEC

sys.path.insert(0, str(Path(__file__).parent))
import k8s_sample as S  # noqa: E402
from benchmark_fakes import FakeHost, install  # noqa: E402


def run(dump):
    report = evaluate(dump, R.rules_for(dump), R.JSON_SECTIONS)
    return report, {f["id"]: f["status"] for f in report["findings"]}


def evidence(dump, rid):
    return next(f["evidence"] for f in run(dump)[0]["findings"] if f["id"] == rid)


DUMP = S.dump()


class TestNodeCapture:
    """The real kubeadm node, as captured (the API server was not running)."""

    def test_rule_set(self):
        rules = R.all_rules()
        assert len({r.id for r in rules}) == len(rules) == 131
        assert sum(r.manual for r in rules) == 15
        sections = [tuple(int(p) for p in r.section.split(".")) for r in rules]
        assert sections == sorted(sections)

    def test_cluster_checks_are_not_evaluated_without_the_api(self):
        report, st = run(S.NODE_DUMP)
        errors = [rid for rid, s in st.items() if s == "error"]
        assert errors and all(e.startswith(("K8S-5.", "K8S-4.3.1")) for e in errors)
        assert "connection" in evidence(S.NODE_DUMP, "K8S-5.1.1").lower()

    @pytest.mark.parametrize("rid, expected", [
        ("K8S-1.1.1", "pass"), ("K8S-1.1.12", "fail"), ("K8S-1.1.13", "pass"), ("K8S-1.1.20", "fail"),
        ("K8S-1.1.21", "pass"), ("K8S-1.2.1", "fail"), ("K8S-1.2.6", "pass"), ("K8S-1.2.8", "pass"),
        ("K8S-1.2.14", "pass"), ("K8S-1.2.15", "fail"), ("K8S-1.2.16", "fail"), ("K8S-1.2.21", "pass"),
        ("K8S-1.2.27", "fail"), ("K8S-1.3.3", "pass"), ("K8S-1.3.7", "pass"), ("K8S-1.4.1", "fail"),
        ("K8S-2.2", "pass"), ("K8S-2.5", "pass"), ("K8S-3.2.1", "fail"), ("K8S-4.1.1", "fail"),
        ("K8S-4.1.5", "pass"), ("K8S-4.1.9", "fail"), ("K8S-4.2.1", "pass"), ("K8S-4.2.2", "pass"),
        ("K8S-4.2.4", "pass"), ("K8S-4.2.5", "pass"), ("K8S-4.2.10", "pass"), ("K8S-4.2.13", "fail"),
    ])
    def test_verdicts(self, rid, expected):
        assert run(S.NODE_DUMP)[1][rid] == expected

    def test_settings_come_from_the_manifest_when_not_running(self):
        assert "static pod manifest" in evidence(S.NODE_DUMP, "K8S-1.2.15")
        assert R.describe(S.NODE_DUMP) == "Kubernetes v1.32.2 control-plane node ngk-control-plane"

    def test_running_process_wins_over_the_manifest(self):
        procs = section(S.NODE_DUMP, "PROCS").replace(
            "### kube-scheduler\n", "### kube-scheduler\n/usr/local/bin/kube-scheduler --profiling=false --bind-address=0.0.0.0\n")
        d = S.dump()
        d = d.replace(section(d, "PROCS"), procs)
        _, st = run(d)
        assert st["K8S-1.4.1"] == "pass" and st["K8S-1.4.2"] == "fail"

    def test_kubeadm_zero_idle_timeout_is_the_default(self):
        """kubeadm writes streamingConnectionIdleTimeout: 0s; the kubelet reads it as 4h."""
        assert "0s" in section(S.NODE_DUMP, "KUBELET_CONFIG")
        assert "default" in evidence(S.NODE_DUMP, "K8S-4.2.5")

    def test_worker_node_gets_node_and_cluster_rules(self):
        d = DUMP.replace("control_plane=yes", "control_plane=no")
        ids = {r.id for r in R.rules_for(d)}
        assert not any(i.startswith(("K8S-1.", "K8S-2.", "K8S-3.")) for i in ids)
        assert "K8S-4.2.1" in ids and "K8S-5.1.1" in ids

    def test_not_kubernetes_is_refused(self):
        with pytest.raises(ValueError, match="not installed"):
            R.rules_for(assemble({"NODE": NO_KUBERNETES}))


class TestCluster:
    @pytest.mark.parametrize("rid, expected", [
        ("K8S-4.3.1", "fail"), ("K8S-5.1.1", "fail"), ("K8S-5.1.2", "fail"), ("K8S-5.1.3", "fail"),
        ("K8S-5.1.5", "fail"), ("K8S-5.1.8", "pass"), ("K8S-5.1.10", "fail"), ("K8S-5.1.11", "pass"),
        ("K8S-5.1.12", "pass"), ("K8S-5.2.1", "pass"), ("K8S-5.2.2", "fail"), ("K8S-5.2.3", "fail"),
        ("K8S-5.2.4", "pass"), ("K8S-5.2.12", "fail"), ("K8S-5.2.13", "fail"), ("K8S-5.3.2", "fail"),
        ("K8S-5.4.1", "fail"), ("K8S-5.7.2", "fail"), ("K8S-5.7.4", "fail"),
    ])
    def test_verdicts(self, rid, expected):
        assert run(DUMP)[1][rid] == expected

    def test_default_admin_groups_are_not_findings(self):
        ev = evidence(DUMP, "K8S-5.1.1")
        assert "alice@corp.example.com" in ev and "system:masters" not in ev and "kubeadm:cluster-admins" not in ev

    def test_builtin_roles_are_not_findings(self):
        ev = evidence(DUMP, "K8S-5.1.2")
        assert "ci-deployer" in ev and "system:node" not in ev and "admin" not in ev.replace("ci-deployer", "")

    def test_kube_system_pods_are_left_out(self):
        assert "kube-apiserver" not in evidence(DUMP, "K8S-5.2.5")
        assert "monitoring/node-exporter" in evidence(DUMP, "K8S-5.2.5")

    def test_namespaces_with_network_policies(self):
        ev = evidence(DUMP, "K8S-5.3.2")
        assert "monitoring" in ev and "default" in ev and "shop" not in ev and "kube-system" not in ev

    def test_no_kube_proxy_is_not_a_finding(self):
        assert run(S.dump(K8S_PROXY_CONFIG="NONE"))[1]["K8S-4.3.1"] == "pass"

    def test_unreadable_kube_proxy_config_is_an_error(self):
        assert run(S.NODE_DUMP)[1]["K8S-4.3.1"] == "error"


class TestPrivacy:
    def test_secret_values_never_reach_the_dump(self):
        for value in ("tok-9f8e7d6c5b4a", "hunter2", "last-applied-configuration", "LOG_LEVEL"):
            assert value not in DUMP
        pods = json.loads(section(DUMP, "K8S_PODS"))
        debug = next(p for p in pods if p["name"] == "debug")
        assert debug["containers"][0]["secretEnv"] == ["DB_PASSWORD"]
        assert debug["containers"][0]["secretEnvFrom"] == ["legacy-creds"]

    def test_secrets_are_never_listed(self):
        text = " ".join(kubernetes_commands().values())
        assert not re.search(r"get[^|;]*\bsecrets?\b", text)

    def test_encryption_keys_never_leave_the_node(self):
        assert "grep -oE" in kubernetes_commands()["ENCRYPTION"]


class TestTemplates:
    def test_every_rule_has_a_template(self):
        assert set(TEMPLATES.templates) == {r.id for r in R.all_rules()}
        assert len([t for t in TEMPLATES.templates.values() if not t.manual_only]) == 114

    def test_parameters(self):
        assert TEMPLATES.missing("K8S-1.2.11", {}) == ["CONFIRM"]
        assert TEMPLATES.missing("K8S-1.3.1", {}) == ["GC_THRESHOLD"]
        assert TEMPLATES.missing("K8S-4.2.13", {}) == ["PIDS_LIMIT"]
        assert TEMPLATES.missing("K8S-5.1.5", {}) == ["CONFIRM"]
        for cid, t in TEMPLATES.templates.items():
            leftovers = {m for s in t.statements + t.verify_statements for m in PLACEHOLDER_RE.findall(s)}
            assert leftovers <= {"{" + p + "}" for p in t.parameters}, cid

    def test_manifest_backups_stay_out_of_the_manifest_directory(self):
        assert "/etc/kubernetes/ngcorion-backup" in H.MANIFEST_EDIT
        assert "manifests" not in H.MANIFEST_EDIT

    def _apiserver_manifest(self, tmp_path):
        text = section(S.NODE_DUMP, "MANIFESTS").split("### kube-apiserver\n", 1)[1].split("\n### ", 1)[0]
        path = tmp_path / "kube-apiserver.yaml"
        path.write_text(text)
        return path

    def _edit(self, tmp_path, path, *argv):
        code = H.MANIFEST_EDIT.replace("/etc/kubernetes/ngcorion-backup", str(tmp_path / "backup"))
        subprocess.run([sys.executable, "-c", code, str(path), "kube-apiserver", *argv], check=True)
        return R.yaml.safe_load(path.read_text())["spec"]["containers"][0]["command"]

    def test_manifest_edit_on_the_real_manifest(self, tmp_path):
        path = self._apiserver_manifest(tmp_path)
        cmd = self._edit(tmp_path, path, "profiling", "set", "false")
        assert "--profiling=false" in cmd and cmd[0] == "kube-apiserver"
        cmd = self._edit(tmp_path, path, "enable-admission-plugins", "add", "AlwaysPullImages")
        assert "--enable-admission-plugins=NodeRestriction,AlwaysPullImages" in cmd
        cmd = self._edit(tmp_path, path, "enable-admission-plugins", "remove", "NodeRestriction")
        assert "--enable-admission-plugins=AlwaysPullImages" in cmd
        cmd = self._edit(tmp_path, path, "enable-admission-plugins", "remove", "AlwaysPullImages")
        assert not [c for c in cmd if c.startswith("--enable-admission-plugins")]
        backups = sorted(p.name for p in (tmp_path / "backup").iterdir())
        assert len(backups) == 5 and "kube-apiserver.yaml.orig" in backups

    def test_kubelet_config_edit(self, tmp_path):
        """A top-level key, a nested key and a nested block the file does not have."""
        cfg = tmp_path / "config.yaml"
        cfg.write_text(section(S.NODE_DUMP, "KUBELET_CONFIG").split("\n", 1)[1])
        edits = ["readOnlyPort=0", "podPidsLimit=4096", "readOnlyPort=0",
                 "authentication.anonymous.enabled=true",
                 "featureGates.RotateKubeletServerCertificate=true",
                 "tlsCertFile=/etc/kubernetes/pki/kubelet.crt",
                 "tlsPrivateKeyFile=/etc/kubernetes/pki/kubelet.key"]
        subprocess.run([sys.executable, "-c", KB.EDIT, str(cfg), *edits], check=True)
        text = cfg.read_text()
        assert text.count("readOnlyPort:") == 1
        assert "readOnlyPort: 0" in text and "podPidsLimit: 4096" in text
        assert "authentication:\n  anonymous:\n    enabled: true" in text
        assert "featureGates:\n  RotateKubeletServerCertificate: true" in text
        assert "tlsCertFile: /etc/kubernetes/pki/kubelet.crt" in text
        # the block's other keys and the rest of the file are left alone
        assert "cacheTTL: 0s" in text and "clientCAFile: /etc/kubernetes/pki/ca.crt" in text
        assert text.count("authentication:") == 1
        assert (tmp_path / "config.yaml.ngcorion-orig").exists()
        # and the reader the verification uses agrees with the editor
        ok = [sys.executable, "-c", KB.READ, str(cfg)]
        assert subprocess.run(ok + ["authentication.anonymous.enabled=true"], capture_output=True).returncode == 0
        assert subprocess.run(ok + ["authorization.mode=Webhook"], capture_output=True).returncode == 0
        assert subprocess.run(ok + ["authentication.anonymous.enabled=false"], capture_output=True).returncode == 1
        assert subprocess.run(ok + ["nosuch.key=1"], capture_output=True).returncode == 1

    def test_default_service_account_fix_fails_closed(self, tmp_path):
        """With the API unreachable, the verification must print FAIL, never PASS."""
        fake = tmp_path / "kubectl"
        fake.write_text("#!/bin/sh\necho 'connection refused' >&2\nexit 1\n")
        fake.chmod(0o755)
        env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}")
        verify = TEMPLATES.templates["K8S-5.1.5"].verify_statements[0]
        out = subprocess.run(["sh", "-c", verify], capture_output=True, text=True, env=env).stdout
        assert out.strip() == "FAIL"


class TestEngine:
    def test_failed_statement_is_never_a_success(self):
        """A fix whose statement failed is not applied, even if verification reads PASS."""
        class Conn:
            def execute(self, script):
                if "PASS" in script:
                    return "PASS"
                raise RuntimeError("--icc is set on the dockerd command line")
        from app.modules.docker.spec import SPEC as DOCKER
        r = run_template(DOCKER, Conn(), "DKR-2.16", {})
        assert r["success"] is False and "command line" in r["error_message"]


@pytest.fixture
def ctx(monkeypatch):
    connection = db_engine.connect()
    trans = connection.begin()
    db = Session(bind=connection, join_transaction_mode="create_savepoint")
    u = User(username="k8s-tester", email="k8s-tester@example.com", hashed_password="x", role="admin")
    t = AssetType(type_name="Kubernetes Node (test)", category="server")
    db.add_all([u, t])
    db.flush()
    a = Asset(asset_name="K8S-CP1", asset_type_id=t.id, ip_address="10.10.0.30", os_name="Ubuntu 24.04")
    db.add(a)
    db.flush()
    host = install(monkeypatch, FakeHost(kubernetes_commands(), S.sections(), TEMPLATES, ip=a.ip_address),
                   connector_key="ssh", password_field="ssh_password", password="K8s-Pass-1")
    monkeypatch.setattr(SPEC, "save_software", None)
    try:
        yield db, u, a, host
    finally:
        db.close()
        trans.rollback()
        connection.close()


CREDS = {"ssh_username": "k8sadmin", "ssh_password": "K8s-Pass-1", "ssh_port": 22}


def test_audit_then_fix(ctx):
    db, user, asset, host = ctx
    session = BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, dict(CREDS))
    assert session.status == "completed" and session.device_type == DeviceType.KUBERNETES
    assert session.error_checks == 0
    out = BenchmarkHardeningService(SPEC).batch_execute_selected(db, session.id, asset.id, dict(CREDS), [
        {"check_id": "K8S-1.2.15", "parameters": {}}, {"check_id": "K8S-4.1.9", "parameters": {}},
        {"check_id": "K8S-4.2.13", "parameters": {"PIDS_LIMIT": "4096"}}, {"check_id": "K8S-1.3.1", "parameters": {}}],
        allow_without_auto_revert=True)
    assert out["successful"] == 3 and out["failed"] == 1
    rows = {r.check_number: r.status for r in db.query(AuditResult).filter_by(session_id=session.id)}
    assert rows["K8S-1.2.15"] == rows["K8S-4.1.9"] == rows["K8S-4.2.13"] == CheckStatus.PASS
    assert rows["K8S-1.3.1"] == CheckStatus.FAIL


def test_integration_and_classification():
    from app.core.target_catalog import target_for_device_type
    from app.modules.hardening.harden_all.families import get_family
    from app.modules.scheduling.audit_dispatch import REQUIRED_PARAMS, SUPPORTED_TECHNOLOGIES
    from app.utils.device_classification import family_matches, infer_device_family
    t = target_for_device_type("kubernetes")
    assert t.icon == "cluster" and t.category == "platforms"
    assert get_family(DeviceType.KUBERNETES).capabilities.backup
    assert "kubernetes" in SUPPORTED_TECHNOLOGIES and REQUIRED_PARAMS["kubernetes"] == {"ssh_username", "ssh_password"}

    def asset(name, os_name, type_name):
        return type("A", (), {"manufacturer": None, "os_name": os_name, "os_version": "", "model": None,
                              "asset_name": name, "asset_type": type("T", (), {"type_name": type_name})()})()
    assert infer_device_family(asset("k8s-cp1", "Ubuntu 24.04", "Kubernetes Node")) == "kubernetes"
    assert infer_device_family(asset("node3", "Ubuntu 24.04", "Docker host, kubelet")) == "kubernetes"
    assert family_matches("kubernetes", "linux") and family_matches("linux", "kubernetes")


# ── live: a real kubeadm node (kind) ────────────────────────────────────

NODE_CONTAINER = os.environ.get("NGCORION_K8S_NODE")


class DockerExecConnection:
    """The SSH connection's contract, run in a kind node container as root."""
    ip = "kind"

    def _x(self, script):
        p = subprocess.run(["docker", "exec", NODE_CONTAINER, "sh", "-c", script], capture_output=True, text=True,
                           timeout=180)
        return p.stdout + (("\n" + p.stderr) if p.stderr.strip() else ""), p.returncode

    def run(self, script):
        out, rc = self._x(script)
        if rc:
            return f"CMD_ERROR: exit {rc}: {out.strip().splitlines()[-1] if out.strip() else ''}"
        return out if out.strip() else "(no output)"

    def execute(self, script):
        out, rc = self._x(script)
        if rc:
            raise RuntimeError(out.strip().splitlines()[-1] if out.strip() else f"exit {rc}")
        return out if out.strip() else "(ok)"


@pytest.mark.skipif(not NODE_CONTAINER, reason="set NGCORION_K8S_NODE to a kind node container to run")
class TestLive:
    def test_collect_and_fix(self):
        conn = DockerExecConnection()
        dump = collect(conn)
        report, st = run(dump)
        assert st["K8S-1.1.1"] in ("pass", "fail") and R.node(dump).get("control_plane") == "yes"
        cfg = "/var/lib/kubelet/config.yaml"
        mode = conn.run(f"stat -c %a {cfg}").strip()
        try:
            conn.execute(f"chmod 644 {cfg}")
            assert run_template(SPEC, conn, "K8S-4.1.9", {})["success"]
            assert conn.run(f"stat -c %a {cfg}").strip() == "600"
            assert run_template(SPEC, conn, "K8S-5.1.5", {"CONFIRM": "yes"})["success"] is (
                not section(dump, "K8S_RBAC").startswith("CMD_ERROR"))
        finally:
            conn.execute(f"chmod {mode} {cfg}")


def test_the_benchmark_edition_is_named_and_a_newer_node_is_called_out():
    """The rules follow one edition; a node that runs a newer Kubernetes release is
    still scored against it, and the session says so instead of implying the cluster
    was measured against its own version."""
    from app.modules.kubernetes.spec import K8S_BENCHMARK, benchmark_for

    same = "===SECTION:NODE===\nkubelet_version=v1.29.4\n"
    assert benchmark_for(same) == K8S_BENCHMARK

    newer = "===SECTION:NODE===\nkubelet_version=v1.31.2\n"
    label = benchmark_for(newer)
    assert label.startswith(K8S_BENCHMARK)
    assert "newer" in label and "1.31" in label


class TestClusterObjects:
    """The kubectl statements, run against a kubectl that keeps the cluster's state in files."""

    FAKE = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
state = os.environ["KSTATE"]
def read(name):
    try:
        return open(os.path.join(state, name)).read()
    except FileNotFoundError:
        return ""
def write(name, text):
    open(os.path.join(state, name), "w").write(text)
ns, words, i = "", [], 0
while i < len(a):
    if a[i] == "--kubeconfig":
        i += 2
        continue
    if a[i].startswith("--request-timeout"):
        i += 1
        continue
    if a[i] == "-n":
        ns = a[i + 1]
        i += 2
        continue
    words.append(a[i])
    i += 1
if words[:2] == ["get", "namespaces"] and any("range" in w for w in words):
    for n in ("default", "web", "kube-system"):
        level = next((l.split("=", 1)[1] for l in read("psa").splitlines() if l.startswith(n + "=")), "")
        print(n, level)
elif words[:2] == ["get", "namespaces"]:
    print("default web kube-system")
elif words[0] == "label":
    write("psa", read("psa") + words[2] + "=" + words[3].split("=", 1)[1] + "\n")
elif words[:2] == ["get", "networkpolicies"]:
    print(read("netpol"), end="")
elif words[0] == "apply":
    write("netpol", read("netpol") + ns + "\n")
elif words[:2] == ["get", "daemonset"]:
    print(read("dsargs"), end="")
elif words[:2] == ["get", "configmap"]:
    print(read("conf"), end="")
elif words[0] == "patch":
    write("conf", json.loads(words[words.index("-p") + 1])["data"]["config.conf"])
elif words[0] == "rollout":
    print("restarted")
else:
    sys.stderr.write("unexpected kubectl: " + " ".join(a) + "\n")
    sys.exit(9)
'''

    def cluster(self, tmp_path, monkeypatch):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        kubectl = bin_dir / "kubectl"
        kubectl.write_text(self.FAKE)
        kubectl.chmod(0o755)
        admin = tmp_path / "admin.conf"
        admin.write_text("# the node's admin kubeconfig\n")
        state = tmp_path / "state"
        state.mkdir()
        (state / "netpol").write_text("")
        (state / "dsargs").write_text("")
        (state / "conf").write_text(
            "apiVersion: kubeproxy.config.k8s.io/v1alpha1\nbindAddress: 0.0.0.0\n"
            "metricsBindAddress: 0.0.0.0:10249\nmode: \"\"\n")
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        monkeypatch.setenv("KSTATE", str(state))
        return state

    def run(self, statement, tmp_path):
        script = statement.replace("/etc/kubernetes/admin.conf", str(tmp_path / "admin.conf"))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)

    def test_pod_security_labels(self, tmp_path, monkeypatch):
        self.cluster(tmp_path, monkeypatch)
        assert self.run(O.psa_check("restricted"), tmp_path).stdout.strip() == "FAIL"
        assert self.run(O.psa_label("restricted"), tmp_path).stdout.strip() == "APPLIED"
        assert self.run(O.psa_check("restricted"), tmp_path).stdout.strip() == "PASS"
        # a namespace the cluster owns is never labelled, and the level is the operator's
        assert self.run(O.psa_check("baseline"), tmp_path).stdout.strip() == "FAIL"

    def test_default_deny_network_policy(self, tmp_path, monkeypatch):
        state = self.cluster(tmp_path, monkeypatch)
        (state / "netpol").write_text("web\n")
        assert self.run(O.netpol_check(["Ingress"]), tmp_path).stdout.strip() == "FAIL"
        assert self.run(O.netpol(["Ingress", "Egress"]), tmp_path).stdout.strip() == "APPLIED"
        assert sorted((state / "netpol").read_text().split()) == ["default", "web"]
        assert self.run(O.netpol_check(["Ingress"]), tmp_path).stdout.strip() == "PASS"

    def test_the_policy_it_writes_blocks_by_default(self, tmp_path, monkeypatch):
        self.cluster(tmp_path, monkeypatch)
        policy = O._policy(["Ingress", "Egress"])
        assert "podSelector: {}" in policy and "- Ingress" in policy and "- Egress" in policy

    def test_kube_proxy_metrics(self, tmp_path, monkeypatch):
        state = self.cluster(tmp_path, monkeypatch)
        assert self.run(O.proxy_metrics_check("127.0.0.1:10249"), tmp_path).stdout.strip() == "FAIL"
        self.run(O.proxy_metrics("127.0.0.1:10249"), tmp_path)
        assert "metricsBindAddress: 127.0.0.1:10249" in (state / "conf").read_text()
        assert self.run(O.proxy_metrics_check("127.0.0.1:10249"), tmp_path).stdout.strip() == "PASS"

    def test_a_daemonset_flag_is_refused_rather_than_overridden(self, tmp_path, monkeypatch):
        state = self.cluster(tmp_path, monkeypatch)
        (state / "dsargs").write_text("--config=/var/lib/kube-proxy/config.conf --metrics-bind-address=0.0.0.0:10249")
        out = self.run(O.proxy_metrics("127.0.0.1:10249"), tmp_path)
        assert out.returncode == 1 and "--metrics-bind-address" in out.stderr
        assert "metricsBindAddress: 0.0.0.0:10249" in (state / "conf").read_text()

    def test_every_statement_fails_closed_without_kubectl(self, tmp_path, monkeypatch):
        # A PATH with the shell and nothing else: the statement must stop at its first guard.
        shell = tmp_path / "shell"
        shell.mkdir()
        (shell / "bash").symlink_to(subprocess.check_output(["which", "bash"], text=True).strip())
        monkeypatch.setenv("PATH", str(shell))
        for statement in (O.psa_label("baseline"), O.psa_check("baseline"),
                          O.netpol(["Ingress"]), O.netpol_check(["Ingress"]),
                          O.proxy_metrics("127.0.0.1:10249"), O.proxy_metrics_check("127.0.0.1:10249")):
            out = self.run(statement, tmp_path)
            assert out.returncode != 0 or "PASS" not in out.stdout, statement[:60]


class TestKubeletFlags:
    """4.2.7: the flag is taken out of every file the kubelet starts with."""

    def test_the_flag_goes_and_its_value_with_it(self, tmp_path):
        flags = tmp_path / "kubeadm-flags.env"
        flags.write_text('KUBELET_KUBEADM_ARGS="--container-runtime-endpoint=unix:///run/containerd/containerd.sock '
                         '--hostname-override=node-7 --v=2"\n')
        drop_in = tmp_path / "10-kubeadm.conf"
        drop_in.write_text('Environment="KUBELET_EXTRA_ARGS=--hostname-override node-7 --v=2"\n')
        clean = tmp_path / "clean.env"
        clean.write_text('KUBELET_KUBEADM_ARGS="--v=2"\n')
        subprocess.run([sys.executable, "-c", KB.REMOVE_FLAG, "hostname-override",
                        str(flags), str(drop_in), str(clean)], check=True, capture_output=True)
        assert flags.read_text() == ('KUBELET_KUBEADM_ARGS="--container-runtime-endpoint='
                                     'unix:///run/containerd/containerd.sock --v=2"\n')
        assert drop_in.read_text() == 'Environment="KUBELET_EXTRA_ARGS=--v=2"\n'
        # a file without the flag is left alone, and not backed up
        assert clean.read_text() == 'KUBELET_KUBEADM_ARGS="--v=2"\n'
        assert (tmp_path / "kubeadm-flags.env.ngcorion-orig").exists()
        assert not (tmp_path / "clean.env.ngcorion-orig").exists()

    def test_the_last_flag_keeps_the_closing_quote(self, tmp_path):
        f = tmp_path / "tail.env"
        f.write_text('KUBELET_KUBEADM_ARGS="--v=2 --hostname-override=node-7"\n')
        subprocess.run([sys.executable, "-c", KB.REMOVE_FLAG, "hostname-override", str(f)],
                       check=True, capture_output=True)
        assert f.read_text().rstrip().endswith('"')

    def test_the_fix_and_its_verification_are_wired(self):
        t = TEMPLATES.templates["K8S-4.2.7"]
        assert t.parameters == ["CONFIRM"] and t.warning
        assert "kubeadm-flags.env" in t.statements[0]
        assert "hostname-override" in t.verify_statements[0]


class TestNewParameters:
    def test_the_operator_decides_the_security_level_and_the_policy_scope(self):
        assert TEMPLATES.missing("K8S-5.2.1", {}) == ["PSA_LEVEL", "CONFIRM"]
        assert TEMPLATES.missing("K8S-5.3.2", {}) == ["NETPOL_TRAFFIC", "CONFIRM"]
        assert [p.name for p in TEMPLATES.params_for("K8S-4.2.9")] == ["KUBELET_TLS_CERT", "KUBELET_TLS_KEY"]
        assert TEMPLATES.missing("K8S-4.2.9", {}) == ["KUBELET_TLS_CERT", "KUBELET_TLS_KEY"]
        assert TEMPLATES.missing("K8S-4.2.1", {}) == []

    def test_a_kubelet_fix_is_refused_when_a_flag_would_override_it(self):
        assert "--anonymous-auth is set on the kubelet command line" in TEMPLATES.statements("K8S-4.2.1", {})[0]

    def test_the_cipher_list_is_a_yaml_list_of_the_strong_suites(self):
        statement = TEMPLATES.statements("K8S-4.2.12", {})[0]
        assert 'tlsCipherSuites=["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"' in statement
        assert "TLS_RSA_WITH_AES_128_CBC_SHA" not in statement


class TestRbac:
    """The role and binding edits, against a kubectl that keeps the objects in a file."""

    FAKE = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
state = os.environ["KSTATE"]; db = os.path.join(state, "objects.json")
data = json.load(open(db))
def save(): json.dump(data, open(db, "w"))
ns, out, i = "", [], 0
while i < len(a):
    if a[i] == "--kubeconfig": i += 2; continue
    if a[i].startswith("--request-timeout"): i += 1; continue
    if a[i] == "-n": ns = a[i + 1]; i += 2; continue
    out.append(a[i]); i += 1
key = lambda kind, name: f"{kind}/{ns}/{name}"
if out[0] == "get":
    o = data.get(key(out[1], out[2]))
    if o is None: sys.stderr.write("NotFound\n"); sys.exit(1)
    print(json.dumps(o))
elif out[0] == "patch":
    data[key(out[1], out[2])].update(json.loads(out[out.index("-p") + 1])); save()
elif out[0] == "replace":
    o = json.load(open(out[out.index("-f") + 1]))
    data[key(o["kind"].lower(), o["metadata"]["name"])] = o; save()
else:
    sys.exit(9)
'''

    def cluster(self, tmp_path, monkeypatch, objects):
        import json
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        kubectl = bin_dir / "kubectl"
        kubectl.write_text(self.FAKE)
        kubectl.chmod(0o755)
        (tmp_path / "admin.conf").write_text("# kubeconfig\n")
        state = tmp_path / "state"
        state.mkdir()
        (state / "objects.json").write_text(json.dumps(objects))
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        monkeypatch.setenv("KSTATE", str(state))
        return state

    def run(self, statement, tmp_path):
        return subprocess.run(["bash", "-c", statement.replace("/etc/kubernetes/admin.conf",
                                                               str(tmp_path / "admin.conf"))],
                              capture_output=True, text=True, timeout=60)

    OBJECTS = {
        "clusterrole//acme-reader": {
            "kind": "ClusterRole", "metadata": {"name": "acme-reader"},
            "rules": [{"apiGroups": [""], "resources": ["secrets", "configmaps"], "verbs": ["get", "list", "watch"]},
                      {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "create"]}]},
        "clusterrole//wide-open": {
            "kind": "ClusterRole", "metadata": {"name": "wide-open"},
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
        "clusterrole//edit": {"kind": "ClusterRole", "metadata": {"name": "edit"}, "rules": []},
        "clusterrolebinding//admins": {
            "kind": "ClusterRoleBinding", "metadata": {"name": "admins"},
            "subjects": [{"kind": "User", "name": "alice"}, {"kind": "Group", "name": "ops"}]},
    }
    SECRETS = [(["secrets"], ["get", "list", "watch"], "")]

    def test_the_grant_goes_and_the_rest_of_the_role_stays(self, tmp_path, monkeypatch):
        import json
        state = self.cluster(tmp_path, monkeypatch, json.loads(json.dumps(self.OBJECTS)))
        assert self.run(B.check_grants("acme-reader", self.SECRETS), tmp_path).stdout.strip() == "FAIL"
        assert self.run(B.remove_grants("acme-reader", self.SECRETS), tmp_path).stdout.strip() == "APPLIED"
        rules = json.loads((state / "objects.json").read_text())["clusterrole//acme-reader"]["rules"]
        # the secret is gone, the configmap in the same rule is not
        assert rules[0] == {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]}
        assert rules[1]["resources"] == ["pods"]
        assert self.run(B.check_grants("acme-reader", self.SECRETS), tmp_path).stdout.strip() == "PASS"

    def test_only_the_offending_verb_goes(self, tmp_path, monkeypatch):
        import json
        state = self.cluster(tmp_path, monkeypatch, json.loads(json.dumps(self.OBJECTS)))
        self.run(B.remove_grants("acme-reader", [(["pods"], ["create"], "")]), tmp_path)
        rules = json.loads((state / "objects.json").read_text())["clusterrole//acme-reader"]["rules"]
        assert rules[1]["verbs"] == ["get"]

    def test_a_wildcard_role_is_refused_and_left_alone(self, tmp_path, monkeypatch):
        import json
        state = self.cluster(tmp_path, monkeypatch, json.loads(json.dumps(self.OBJECTS)))
        before = (state / "objects.json").read_text()
        out = self.run(B.remove_grants("wide-open", self.SECRETS), tmp_path)
        assert out.returncode == 1 and "wildcard" in out.stderr
        assert (state / "objects.json").read_text() == before

    def test_a_role_the_cluster_owns_is_refused(self, tmp_path, monkeypatch):
        import json
        self.cluster(tmp_path, monkeypatch, json.loads(json.dumps(self.OBJECTS)))
        out = self.run(B.remove_grants("edit", self.SECRETS), tmp_path)
        assert out.returncode == 1 and "the cluster manages" in out.stderr

    def test_a_role_that_does_not_exist_is_an_error_not_a_pass(self, tmp_path, monkeypatch):
        import json
        self.cluster(tmp_path, monkeypatch, json.loads(json.dumps(self.OBJECTS)))
        assert self.run(B.remove_grants("nosuch", self.SECRETS), tmp_path).returncode == 1
        assert self.run(B.check_grants("nosuch", self.SECRETS), tmp_path).stdout.strip() == "FAIL"

    def test_a_subject_goes_out_of_the_binding(self, tmp_path, monkeypatch):
        import json
        state = self.cluster(tmp_path, monkeypatch, json.loads(json.dumps(self.OBJECTS)))
        assert self.run(B.check_subject("admins", "User", "alice"), tmp_path).stdout.strip() == "FAIL"
        assert self.run(B.remove_subject("admins", "User", "alice"), tmp_path).stdout.strip() == "APPLIED"
        assert json.loads((state / "objects.json").read_text())["clusterrolebinding//admins"]["subjects"] == [
            {"kind": "Group", "name": "ops"}]
        assert self.run(B.check_subject("admins", "User", "alice"), tmp_path).stdout.strip() == "PASS"
        # a subject that is not there is refused rather than reported as done
        assert self.run(B.remove_subject("admins", "User", "bob"), tmp_path).returncode == 1

    def test_the_operator_names_the_object(self):
        assert TEMPLATES.missing("K8S-5.1.2", {}) == ["RBAC_ROLE", "CONFIRM"]
        assert TEMPLATES.missing("K8S-5.1.1", {}) == ["RBAC_BINDING", "RBAC_SUBJECT_KIND",
                                                      "RBAC_SUBJECT_NAME", "CONFIRM"]
        # the fix and the check read the same object, and the check cannot pass by accident
        t = TEMPLATES.templates["K8S-5.1.13"]
        assert "{RBAC_ROLE}" in t.statements[0] and "{RBAC_ROLE}" in t.verify_statements[0]

    def test_a_name_that_is_not_a_kubernetes_name_is_refused(self):
        with pytest.raises(ValueError):
            B.remove_grants("acme-reader; rm -rf /", self.SECRETS)


class TestWorkloadSecurityContexts:
    """The pod fixes, run against a kubectl that keeps the workloads in a file.

    The audit reads running pods; the fix writes the workload's pod template. Each
    test therefore checks the same thing the product promises: the pod the
    controller would now create passes the rule that reported the finding.
    """

    FAKE = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
state = os.environ["WSTATE"]
words, i, ns = [], 0, ""
while i < len(a):
    if a[i] == "--kubeconfig":
        i += 2
        continue
    if a[i].startswith("--request-timeout"):
        i += 1
        continue
    if a[i] == "-n":
        ns = a[i + 1]
        i += 2
        continue
    words.append(a[i])
    i += 1

def load(name):
    try:
        return json.load(open(os.path.join(state, name)))
    except FileNotFoundError:
        return {}

def save(name, data):
    json.dump(data, open(os.path.join(state, name), "w"))

if words[0] == "get" and words[1].startswith("deployments"):
    print(json.dumps({"items": load("workloads.json").get("items", [])}))
elif words[0] == "get" and words[1] == "clusterrole":
    print(json.dumps(load("roles.json").get(words[2], {})))
elif words[0] == "patch" and words[1] == "clusterrole":
    patch = json.loads(words[words.index("-p") + 1])
    roles = load("roles.json")
    roles[words[2]]["rules"] = patch["rules"]
    save("roles.json", roles)
    print("patched")
elif words[0] == "patch":
    patch = json.loads(words[words.index("-p") + 1])["spec"]["template"]["spec"]
    data = load("workloads.json")
    for w in data["items"]:
        if w["kind"].lower() == words[1] and w["metadata"]["name"] == words[2]:
            w["spec"]["template"]["spec"] = patch
    save("workloads.json", data)
    print("patched")
elif words[0] == "rollout":
    print(words[1] + " successfully rolled out")
elif words[0] == "delete":
    print("pod deleted")
else:
    sys.stderr.write("unexpected kubectl: " + " ".join(a) + "\n")
    sys.exit(9)
'''

    def cluster(self, tmp_path, monkeypatch, workloads, roles=None):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        kubectl = bin_dir / "kubectl"
        kubectl.write_text(self.FAKE)
        kubectl.chmod(0o755)
        (tmp_path / "admin.conf").write_text("# the node's admin kubeconfig\n")
        state = tmp_path / "state"
        state.mkdir()
        (state / "workloads.json").write_text(json.dumps({"items": workloads}))
        (state / "roles.json").write_text(json.dumps(roles or {}))
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        monkeypatch.setenv("WSTATE", str(state))
        return state

    def run(self, statement, tmp_path):
        script = statement.replace("/etc/kubernetes/admin.conf", str(tmp_path / "admin.conf"))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120)

    @staticmethod
    def workload(kind, name, namespace, spec):
        return {"kind": kind, "metadata": {"name": name, "namespace": namespace},
                "spec": {"template": {"metadata": {"labels": {"app": name}}, "spec": spec}}}

    @staticmethod
    def pod(workload, name="pod-1"):
        """The pod the controller would create from a workload's template."""
        return {"metadata": {"name": name, "namespace": workload["metadata"]["namespace"]},
                "spec": workload["spec"]["template"]["spec"],
                "status": {"phase": "Running"}}

    @staticmethod
    def rule(check_id):
        return next(r for r in R.build_rules() if r.id == check_id)

    @staticmethod
    def dump_for(pods):
        """An audit dump carrying these pods, through the module's own reduction."""
        raw = json.dumps({"items": [{"metadata": p["metadata"], "spec": p["spec"],
                                     "status": p["status"]} for p in pods]})
        return assemble({"K8S_PODS": C.slim_pods(raw), "K8S_NAMESPACES": "[]"})

    SAMPLES = {
        "K8S-5.2.2": ("privileged", {"containers": [{"name": "app", "securityContext": {"privileged": True}}]}),
        "K8S-5.2.3": ("hostpid", {"hostPID": True, "containers": [{"name": "app"}]}),
        "K8S-5.2.4": ("hostipc", {"hostIPC": True, "containers": [{"name": "app"}]}),
        "K8S-5.2.5": ("hostnetwork", {"hostNetwork": True, "containers": [{"name": "app"}]}),
        "K8S-5.2.6": ("escalation", {"containers": [{"name": "app", "securityContext": {"allowPrivilegeEscalation": True}}]}),
        "K8S-5.2.7": ("nonroot", {"containers": [{"name": "app", "securityContext": {"runAsUser": 0}}]}),
        "K8S-5.2.8": ("netraw", {"containers": [{"name": "app"}]}),
        "K8S-5.2.9": ("added-caps", {"containers": [{"name": "app", "securityContext": {
            "capabilities": {"add": ["NET_ADMIN"], "drop": ["ALL"]}}}]}),
        "K8S-5.2.10": ("drop-all", {"containers": [{"name": "app"}]}),
        "K8S-5.2.11": ("host-process", {"containers": [{"name": "app", "securityContext": {
            "windowsOptions": {"hostProcess": True}}}]}),
        "K8S-5.7.2": ("seccomp", {"containers": [{"name": "app"}]}),
        "K8S-5.7.3": ("security-context", {"containers": [{"name": "app"}]}),
    }

    @pytest.mark.parametrize("check_id", sorted(SAMPLES))
    def test_the_fix_turns_the_pod_the_controller_creates_from_failing_to_passing(self, check_id, tmp_path, monkeypatch):
        setting, spec = self.SAMPLES[check_id]
        workload = self.workload("Deployment", "web", "shop", spec)
        rule = self.rule(check_id)
        assert rule.check_fn(self.dump_for([self.pod(workload)])) is False, check_id

        self.cluster(tmp_path, monkeypatch, [workload])
        out = self.run(O.pod_harden(setting), tmp_path)
        assert out.returncode == 0 and "APPLIED" in out.stdout, out.stderr

        after = json.loads((tmp_path / "state" / "workloads.json").read_text())["items"][0]
        assert rule.check_fn(self.dump_for([self.pod(after)])) is True, check_id

    def test_the_clusters_own_workloads_are_left_alone(self, tmp_path, monkeypatch):
        own = self.workload("DaemonSet", "kube-proxy", "kube-system",
                            {"hostNetwork": True, "containers": [{"name": "proxy"}]})
        mine = self.workload("Deployment", "web", "shop",
                             {"hostNetwork": True, "containers": [{"name": "app"}]})
        self.cluster(tmp_path, monkeypatch, [own, mine])
        assert self.run(O.pod_harden("hostnetwork"), tmp_path).returncode == 0
        items = json.loads((tmp_path / "state" / "workloads.json").read_text())["items"]
        assert items[0]["spec"]["template"]["spec"]["hostNetwork"] is True
        assert items[1]["spec"]["template"]["spec"]["hostNetwork"] is False

    def test_a_workload_that_needs_nothing_is_not_rewritten(self, tmp_path, monkeypatch):
        clean = self.workload("Deployment", "web", "shop",
                              {"hostNetwork": False, "containers": [{"name": "app"}]})
        self.cluster(tmp_path, monkeypatch, [clean])
        before = (tmp_path / "state" / "workloads.json").read_text()
        out = self.run(O.pod_harden("hostnetwork"), tmp_path)
        assert out.returncode == 0 and "no workload outside kube-system needs this change" in out.stdout
        assert (tmp_path / "state" / "workloads.json").read_text() == before

    def test_a_rollout_that_does_not_finish_fails_the_fix(self, tmp_path, monkeypatch):
        state = self.cluster(tmp_path, monkeypatch, [
            self.workload("Deployment", "web", "shop", {"hostNetwork": True, "containers": [{"name": "app"}]})])
        kubectl = tmp_path / "bin" / "kubectl"
        kubectl.write_text(self.FAKE.replace('print(words[1] + " successfully rolled out")',
                                             'sys.stderr.write("error: deployment \\"web\\" exceeded its progress '
                                             'deadline\\n"); sys.exit(1)'))
        out = self.run(O.pod_harden("hostnetwork"), tmp_path)
        assert out.returncode != 0 and "did not roll out" in out.stderr

    def test_every_statement_fails_closed_without_kubectl(self, tmp_path, monkeypatch):
        shell = tmp_path / "shell"
        shell.mkdir()
        (shell / "bash").symlink_to(subprocess.check_output(["which", "bash"], text=True).strip())
        monkeypatch.setenv("PATH", str(shell))
        for setting in sorted(O.POD_SETTINGS):
            assert self.run(O.pod_harden(setting), tmp_path).returncode != 0

    def test_an_unknown_setting_is_refused(self):
        with pytest.raises(ValueError):
            O.pod_harden("everything")


class TestWildcardRoles:
    def test_a_wildcard_rule_is_taken_out_and_the_rest_kept(self, tmp_path, monkeypatch):
        roles = {"acme": {"metadata": {"name": "acme"}, "rules": [
            {"apiGroups": [""], "resources": ["*"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["*"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}]}}
        fake = TestWorkloadSecurityContexts()
        state = fake.cluster(tmp_path, monkeypatch, [], roles)
        assert fake.run(B.check_wildcards("acme"), tmp_path).stdout.strip() == "FAIL"
        assert "APPLIED" in fake.run(B.remove_wildcards("acme"), tmp_path).stdout
        kept = json.loads((state / "roles.json").read_text())["acme"]["rules"]
        assert kept == [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}]
        assert fake.run(B.check_wildcards("acme"), tmp_path).stdout.strip() == "PASS"

    def test_a_role_without_a_wildcard_is_refused_rather_than_emptied(self, tmp_path, monkeypatch):
        roles = {"acme": {"metadata": {"name": "acme"},
                          "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]}}
        fake = TestWorkloadSecurityContexts()
        fake.cluster(tmp_path, monkeypatch, [], roles)
        out = fake.run(B.remove_wildcards("acme"), tmp_path)
        assert out.returncode != 0 and "no rule with a wildcard" in out.stderr

    def test_a_builtin_role_is_refused(self, tmp_path, monkeypatch):
        fake = TestWorkloadSecurityContexts()
        fake.cluster(tmp_path, monkeypatch, [])
        out = fake.run(B.remove_wildcards("cluster-admin"), tmp_path)
        assert out.returncode != 0 and "the cluster manages" in out.stderr


def test_the_scored_controls_left_without_a_fix_are_the_documented_ones():
    """Every scored control has a fix except the four whose remediation is a change
    to the workload's own design. The list may only shrink."""
    gaps = {r.id for r in R.all_rules() if not r.manual and not TEMPLATES.has_fix(r.id)}
    assert gaps == set(H.NOT_A_SETTING)


def test_a_pod_fix_is_verified_by_re_running_the_audit():
    for check_id in ("K8S-5.2.2", "K8S-5.2.6", "K8S-5.7.3"):
        template = TEMPLATES.templates[check_id]
        assert template.verify_by_reaudit and not template.verify_statements
        assert TEMPLATES.missing(check_id, {}) == ["CONFIRM"]


class TestFilesTheApiServerReads:
    """A flag naming a path the static pod cannot see is a pod that does not start."""

    def _manifest(self, tmp_path):
        text = section(S.NODE_DUMP, "MANIFESTS").split("### kube-apiserver\n", 1)[1].split("\n### ", 1)[0]
        path = tmp_path / "kube-apiserver.yaml"
        path.write_text(text)
        return path

    def test_the_mount_is_added_beside_the_existing_volumes(self, tmp_path):
        path = self._manifest(tmp_path)
        code = H.MANIFEST_MOUNT.replace("/etc/kubernetes/ngcorion-backup", str(tmp_path / "backup"))
        subprocess.run([sys.executable, "-c", code, str(path), "audit-policy",
                        "/etc/kubernetes/audit-policy.yaml", "File"], check=True)
        manifest = R.yaml.safe_load(path.read_text())
        mounts = manifest["spec"]["containers"][0]["volumeMounts"]
        volumes = manifest["spec"]["volumes"]
        assert {"name": "audit-policy", "mountPath": "/etc/kubernetes/audit-policy.yaml",
                "readOnly": True} in mounts
        assert {"name": "audit-policy",
                "hostPath": {"path": "/etc/kubernetes/audit-policy.yaml", "type": "File"}} in volumes
        # the volumes the cluster already had are untouched
        assert len(volumes) > 1 and any(v["name"] == "k8s-certs" for v in volumes)

    def test_a_volume_that_is_already_there_is_refused(self, tmp_path):
        path = self._manifest(tmp_path)
        code = H.MANIFEST_MOUNT.replace("/etc/kubernetes/ngcorion-backup", str(tmp_path / "backup"))
        subprocess.run([sys.executable, "-c", code, str(path), "audit-policy", "/x", "File"], check=True)
        out = subprocess.run([sys.executable, "-c", code, str(path), "audit-policy", "/x", "File"],
                             capture_output=True, text=True)
        assert out.returncode != 0 and "already has a volume" in out.stderr

    def test_the_audit_policy_is_written_only_when_there_is_none(self, tmp_path):
        target = tmp_path / "audit-policy.yaml"
        statement = H._write_audit_policy(str(target)).replace("$(dirname $f)", str(tmp_path))
        subprocess.run(["bash", "-c", statement], check=True)
        first = target.read_text()
        assert first.startswith("apiVersion: audit.k8s.io/v1") and "pods/exec" in first
        assert R.yaml.safe_load(first)["rules"]
        # a policy the site already wrote is never replaced
        target.write_text("apiVersion: audit.k8s.io/v1\nkind: Policy\nrules: []\n")
        subprocess.run(["bash", "-c", statement], check=True)
        assert target.read_text().endswith("rules: []\n")

    def test_an_existing_encryption_configuration_keeps_every_key(self, tmp_path):
        path = tmp_path / "encryption-config.yaml"
        path.write_text(
            "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n"
            "  - resources:\n      - secrets\n    providers:\n"
            "      - identity: {}\n"
            "      - aescbc:\n          keys:\n            - name: key1\n              secret: AAAA\n")
        code = H.ENCRYPTION_ORDER.replace("/etc/kubernetes/ngcorion-backup", str(tmp_path / "backup"))
        subprocess.run([sys.executable, "-c", code, str(path)], check=True)
        providers = R.yaml.safe_load(path.read_text())["resources"][0]["providers"]
        assert [list(p)[0] for p in providers] == ["aescbc", "identity"]
        assert providers[0]["aescbc"]["keys"][0]["secret"] == "AAAA"

    def test_a_configuration_that_is_already_ordered_is_left_alone(self, tmp_path):
        path = tmp_path / "encryption-config.yaml"
        text = ("apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n"
                "  - resources:\n      - secrets\n    providers:\n"
                "      - secretbox:\n          keys:\n            - name: k\n              secret: BB\n"
                "      - identity: {}\n")
        path.write_text(text)
        code = H.ENCRYPTION_ORDER.replace("/etc/kubernetes/ngcorion-backup", str(tmp_path / "backup"))
        subprocess.run([sys.executable, "-c", code, str(path)], check=True)
        assert path.read_text() == text

    def test_a_new_configuration_is_created_with_a_key_it_never_prints(self, tmp_path):
        target = tmp_path / "encryption-config.yaml"
        statement = H._encryption_file(str(target)).replace("$(dirname $f)", str(tmp_path))
        out = subprocess.run(["bash", "-c", statement], capture_output=True, text=True, check=True)
        body = target.read_text()
        providers = R.yaml.safe_load(body)["resources"][0]["providers"]
        assert list(providers[0]) == ["aescbc"] and providers[-1] == {"identity": {}}
        secret = providers[0]["aescbc"]["keys"][0]["secret"]
        assert len(secret) >= 40
        # the key is generated inside the command: it is not in the statement or its output
        assert secret not in statement and secret not in out.stdout
        assert (target.stat().st_mode & 0o777) == 0o600

    def test_the_audit_policy_and_encryption_fixes_mount_what_they_name(self):
        for check_id, flag in (("K8S-3.2.1", "audit-policy-file"),
                               ("K8S-1.2.28", "encryption-provider-config"),
                               ("K8S-1.2.27", "encryption-provider-config"),
                               ("K8S-1.2.16", "audit-log-path")):
            template = TEMPLATES.templates[check_id]
            joined = "\n".join(template.statements)
            assert "--" + flag + "=" in joined or flag in joined, check_id
            assert "hostPath:" in joined and "volumeMounts" in joined or "volumes" in joined, check_id
            assert template.verify_by_reaudit and not template.verify_statements, check_id
