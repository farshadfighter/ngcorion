"""
Docker module (CIS Docker Benchmark).

The rules run on output captured from a real Docker Engine 29.3.1 host
(Ubuntu 24.04, tests/mock_data/docker/docker29_ubuntu24_dump.txt) with two
containers: ngt-app started with the benchmark's runtime options and ngt-web
started privileged, root, with /etc mounted and a port on 0.0.0.0. Edge
cases change single sections of that capture. The SSH connector is tested
against a stub runner; the audit -> fix flow runs through the engine against
a simulated host.

TestLive runs the real collection and real fixes on the local Docker daemon
(as root, without SSH) and is skipped unless NGCORION_DOCKER_LIVE=1.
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
from app.modules.benchmark import connectors
from app.modules.benchmark.audit_service import BenchmarkAuditService
from app.modules.benchmark.hardening_service import BenchmarkHardeningService, run_template
from app.modules.benchmark.rules import assemble, evaluate, section
from app.modules.benchmark.templates import PLACEHOLDER_RE
from app.modules.docker import rules as R
from app.modules.docker.collect import NO_DOCKER, collect, docker_commands, slim_containers
from app.modules.docker.hardening import TEMPLATES, daemon_json_edit
from app.modules.docker.spec import SPEC, redact

sys.path.insert(0, str(Path(__file__).parent))
from benchmark_fakes import FakeHost, install  # noqa: E402

DUMP = (Path(__file__).parent / "mock_data" / "docker" / "docker29_ubuntu24_dump.txt").read_text()


def sections(dump=DUMP):
    out, name = {}, None
    for line in dump.split("\n"):
        m = re.match(r"^===SECTION:(\w+)===$", line)
        if m:
            name = m.group(1)
            out[name] = []
        elif name:
            out[name].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def changed(**new):
    s = sections()
    s.update({k: v if isinstance(v, str) else json.dumps(v) for k, v in new.items()})
    return assemble(s)


def run(dump=DUMP):
    report = evaluate(dump, R.rules_for(dump), R.JSON_SECTIONS)
    return report, {f["id"]: f["status"] for f in report["findings"]}


def evidence(dump, rid):
    report, _ = run(dump)
    return next(f["evidence"] for f in report["findings"] if f["id"] == rid)


def containers():
    return json.loads(sections()["CONTAINERS"])


def info(**fields):
    data = json.loads(sections()["DOCKER_INFO"])
    data.update(fields)
    return data


class TestRules:
    def test_rule_set(self):
        rules = R.all_rules()
        assert len({r.id for r in rules}) == len(rules) == 118
        # 94 controls of v1.9.0 plus the Content trust control v1.9.0 dropped.
        assert sum(r.manual for r in rules) == 95
        assert all(r.source == "CIS" for r in rules)
        counts = {}
        for r in rules:
            counts[r.section.split(".")[0]] = counts.get(r.section.split(".")[0], 0) + 1
        assert counts == {"1": 20, "2": 19, "3": 24, "4": 12, "5": 32, "6": 2, "7": 9}

    def test_real_capture_evaluates_without_errors(self):
        report, st = run()
        assert report["summary"]["error_checks"] == 0
        # v1.9.0 marks 23 controls Automated and the other 94 Manual.
        assert report["summary"]["total_rules_scored"] == 23
        assert report["summary"]["manual_checks"] == 94
        assert report["summary"]["passed_scored"] == 14 and report["summary"]["failed_scored"] == 9

    @pytest.mark.parametrize("rid, expected", [
        ("DKR-1.1.3", "fail"), ("DKR-1.1.6", "fail"), ("DKR-1.1.7", "fail"), ("DKR-1.1.8", "pass"),
        ("DKR-1.1.9", "fail"), ("DKR-1.1.10", "fail"), ("DKR-1.1.11", "pass"), ("DKR-1.1.12", "fail"),
        ("DKR-1.1.13", "pass"), ("DKR-1.1.14", "fail"), ("DKR-1.1.15", "pass"), ("DKR-1.1.17", "fail"),
        ("DKR-1.1.18", "fail"), ("DKR-3.1", "pass"), ("DKR-3.2", "pass"), ("DKR-3.3", "pass"),
        ("DKR-3.4", "pass"), ("DKR-3.5", "pass"), ("DKR-3.6", "pass"), ("DKR-3.15", "pass"),
        ("DKR-3.16", "pass"), ("DKR-3.23", "pass"), ("DKR-3.24", "pass"),
    ])
    def test_the_documents_automated_controls_are_scored(self, rid, expected):
        assert run()[1][rid] == expected

    @pytest.mark.parametrize("rid", [
        "DKR-1.1.1", "DKR-2.2", "DKR-2.5", "DKR-2.8", "DKR-4.1", "DKR-4.5", "DKR-5.5", "DKR-5.32", "DKR-6.1",
    ])
    def test_a_manual_control_is_reported_not_scored(self, rid):
        assert run()[1][rid] == "skipped"
        assert "Collected evidence:" in evidence(DUMP, rid)

    @pytest.mark.parametrize("rid, text", [
        ("DKR-2.2", "enable_icc = true"),
        ("DKR-2.5", "insecure registries: none"),
        ("DKR-2.10", "userns-remap = None"),
        ("DKR-2.16", "LiveRestoreEnabled = False"),
        ("DKR-2.17", "userland-proxy = true (default)"),
        ("DKR-4.1", "ngt-web (user root (default))"),
        ("DKR-5.5", "ngt-web (privileged)"),
        ("DKR-5.6", "ngt-web (/etc)"),
        ("DKR-5.13", "writable root filesystem"),
        ("DKR-5.26", "no-new-privileges not set"),
        ("DKR-5.30", "ngt-app (on the default bridge)"),
    ])
    def test_a_manual_control_still_shows_what_was_measured(self, rid, text):
        assert text in evidence(DUMP, rid)

    def test_only_the_insecure_container_is_named(self):
        for rid in ("DKR-5.5", "DKR-5.6", "DKR-5.11", "DKR-5.13", "DKR-5.26", "DKR-5.29"):
            ev = evidence(DUMP, rid)
            assert "ngt-web" in ev and "ngt-app" not in ev, rid

    def test_no_running_containers(self):
        _, st = run(changed(CONTAINERS="[]", CONTAINER_PROCS="NONE"))
        runtime = [r.id for r in R.all_rules() if r.section.startswith("5.")]
        assert all(st[rid] in ("skipped", "pass") for rid in runtime)
        assert "nothing to judge" in evidence(changed(CONTAINERS="[]", CONTAINER_PROCS="NONE"), "DKR-5.5")

    def test_docker_missing_is_refused(self):
        with pytest.raises(ValueError, match="Docker is not installed"):
            R.rules_for(assemble({"DOCKER_VERSION": NO_DOCKER}))

    def test_daemon_down_is_refused(self):
        with pytest.raises(ValueError, match="not running"):
            R.rules_for(changed(DOCKER_VERSION="CMD_ERROR: exit 1: Cannot connect to the Docker daemon"))

    def test_icc_configured_but_not_in_effect(self):
        d = changed(DAEMON_JSON={"icc": False})
        assert "not yet in effect" in evidence(d, "DKR-2.2")
        nets = sections()["NETWORKS"].replace('enable_icc":"true"', 'enable_icc":"false"')
        assert "enable_icc = false" in evidence(changed(NETWORKS=nets), "DKR-2.2")

    def test_tcp_listener_needs_tls(self):
        d = changed(DOCKERD_ARGS="/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375")
        assert "tcp://0.0.0.0:2375" in evidence(d, "DKR-2.8")
        d = changed(DOCKERD_ARGS="/usr/bin/dockerd -H tcp://0.0.0.0:2376 --tlsverify --tlscacert=/etc/docker/ca.pem "
                                 "--tlscert=/etc/docker/cert.pem --tlskey=/etc/docker/key.pem")
        assert "tlsverify = True" in evidence(d, "DKR-2.8")

    def test_setting_from_the_command_line(self):
        d = changed(DOCKERD_ARGS="/usr/bin/dockerd --userland-proxy=false --no-new-privileges")
        assert "userland-proxy = False" in evidence(d, "DKR-2.17")
        assert "no-new-privileges = True" in evidence(d, "DKR-2.15")
        assert "All 2 running containers meet this check" in evidence(d, "DKR-5.26")

    def test_insecure_registry_from_docker_info(self):
        reg = info()["RegistryConfig"]
        reg["InsecureRegistryCIDRs"] = ["127.0.0.0/8", "10.0.0.0/8"]
        assert "10.0.0.0/8" in evidence(changed(DOCKER_INFO=info(RegistryConfig=reg)), "DKR-2.5")

    def test_audit_rules(self):
        rules = ("-w /usr/bin/dockerd -p rwxa -k docker\n"
                 "-a always,exit -F path=/usr/bin/runc -F perm=rwxa -F key=docker\n"
                 "-w /var/lib/docker -p rwxa -k docker")
        _, st = run(changed(AUDIT_RULES=rules))
        assert st["DKR-1.1.3"] == st["DKR-1.1.18"] == "pass"
        assert st["DKR-1.1.5"] == "skipped"   # v1.9.0 marks /var/lib/docker Manual
        assert st["DKR-1.1.6"] == "fail"
        assert "auditd is not installed" in evidence(DUMP, "DKR-1.1.3")

    def test_file_modes(self):
        files = sections()["FILES"].replace("/var/run/docker.sock|root|docker|660", "/var/run/docker.sock|root|docker|666")
        assert run(changed(FILES=files))[1]["DKR-3.16"] == "fail"
        files = sections()["FILES"].replace("/var/run/docker.sock|root|docker|660", "/var/run/docker.sock|root|docker|600")
        assert run(changed(FILES=files))[1]["DKR-3.16"] == "pass"
        files = sections()["FILES"] + "\ntlskey|/etc/docker/key.pem|root|root|644|regular file"
        # The key file's ownership and mode are Manual controls in v1.9.0; the
        # measured mode is still reported.
        assert "/etc/docker/key.pem (644)" in evidence(changed(FILES=files), "DKR-3.14")

    def test_sshd_in_a_container(self):
        procs = sections()["CONTAINER_PROCS"].replace("### d4c15d2fb28c\nsleep", "### d4c15d2fb28c\nsshd\nsleep")
        assert "ngt-web" in evidence(changed(CONTAINER_PROCS=procs), "DKR-5.7")

    def test_dangerous_capabilities(self):
        cs = containers()
        cs[0]["HostConfig"]["CapAdd"] = ["NET_BIND_SERVICE"]
        assert "meet this check" in evidence(changed(CONTAINERS=cs), "DKR-5.4")
        cs[0]["HostConfig"]["CapAdd"] = ["SYS_ADMIN"]
        assert "SYS_ADMIN" in evidence(changed(CONTAINERS=cs), "DKR-5.4")

    def test_docker_socket_mount(self):
        cs = containers()
        cs[0]["Mounts"] = [{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock",
                            "RW": True, "Propagation": "rprivate"}]
        assert "docker.sock mounted" in evidence(changed(CONTAINERS=cs), "DKR-5.32")

    def test_build_history_heuristics(self):
        assert not R._uses_add(["ADD file:4b03b5f551e3fbdf47ec609712007327828f7530cc3455c43bbcdcaf449a75a9 in / "])
        assert not R._uses_add(["ADD alpine-minirootfs-3.20.3-x86_64.tar.gz / # buildkit"])
        assert R._uses_add(["ADD https://example.com/app.tar.gz /opt/ # buildkit"])
        assert R._update_alone(["RUN /bin/sh -c apt-get update"])
        assert not R._update_alone(["RUN /bin/sh -c apt-get update && apt-get install -y curl"])

    def test_describe(self):
        assert R.describe(DUMP) == "Docker Engine 29.3.1 on Ubuntu 24.04.4 LTS, 2 running containers"


class TestEditions:
    """A host is scored against the document that covers its engine release."""

    @pytest.mark.parametrize("engine, edition", [
        ("20.10.20", "CIS Docker Benchmark v1.6.0"),
        ("21.0.0", "CIS Docker Benchmark v1.6.0"),
        ("26.0.9", "CIS Docker Benchmark v1.6.0"),
        ("26.1.4", "CIS Docker Benchmark v1.9.0"),
        ("29.3.1", "CIS Docker Benchmark v1.9.0"),
    ])
    def test_the_engine_release_selects_the_document(self, engine, edition):
        d = changed(DOCKER_VERSION=json.dumps({"Server": {"Version": engine}}))
        assert R.benchmark_for(d).startswith(edition)

    def test_an_engine_older_than_every_document_is_refused(self):
        d = changed(DOCKER_VERSION=json.dumps({"Server": {"Version": "19.03.15"}}))
        with pytest.raises(ValueError, match="20.10"):
            R.rules_for(d)

    @pytest.mark.parametrize("edition, count, scored", [
        ("CIS Docker Benchmark v1.6.0", 117, 21),
        ("CIS Docker Benchmark v1.7.0", 117, 23),
        ("CIS Docker Benchmark v1.8.0", 118, 23),
        ("CIS Docker Benchmark v1.9.0", 117, 23),
    ])
    def test_each_document_carries_its_own_controls_and_status(self, edition, count, scored):
        rules = R.build_rules(edition)
        assert len(rules) == count
        assert sum(not r.manual for r in rules) == scored
        assert len({r.section for r in rules}) == count

    def test_section_two_is_numbered_differently_after_v1_8_0(self):
        old = {r.id: r.section for r in R.build_rules("CIS Docker Benchmark v1.6.0")}
        new = {r.id: r.section for r in R.build_rules("CIS Docker Benchmark v1.9.0")}
        assert old["DKR-2.8"] == "2.7" and new["DKR-2.8"] == "2.8"       # TLS
        assert old["DKR-2.9"] == "2.8" and new["DKR-2.9"] == "2.9"       # default ulimit
        assert old["DKR-2.10"] == "2.9" and new["DKR-2.10"] == "2.10"    # user namespace
        assert "DKR-2.7" not in old                                       # devicemapper arrived in v1.8.0

    def test_section_four_is_numbered_differently_after_v1_9_0(self):
        old = {r.id: r.section for r in R.build_rules("CIS Docker Benchmark v1.8.0")}
        new = {r.id: r.section for r in R.build_rules("CIS Docker Benchmark v1.9.0")}
        assert old["DKR-4.5CT"] == "4.5" and "DKR-4.5CT" not in new
        assert old["DKR-4.5"] == "4.6" and new["DKR-4.5"] == "4.5"       # HEALTHCHECK
        assert old["DKR-4.11"] == "4.12" and new["DKR-4.11"] == "4.11"   # signed artifacts

    def test_the_sysconfig_file_controls_are_not_swapped(self):
        by_id = {r.id: r for r in R.build_rules("CIS Docker Benchmark v1.9.0")}
        assert "permissions" in by_id["DKR-3.21"].title
        assert "ownership" in by_id["DKR-3.22"].title

    def test_every_control_of_every_document_has_a_remediation(self):
        for edition in R.EDITIONS:
            for rule in R.build_rules(edition):
                assert rule.id in TEMPLATES.templates, rule.id
                assert rule.remediation, rule.id


class TestPrivacy:
    def test_container_environment_is_not_kept(self):
        raw = json.dumps([{"Id": "abc", "Name": "/db", "Config": {"Image": "postgres:16", "User": "",
                           "Env": ["POSTGRES_PASSWORD=hunter2"], "Labels": {"secret": "x"}},
                           "HostConfig": {"Privileged": False}, "Mounts": [], "State": {},
                           "NetworkSettings": {"Ports": {}, "Networks": {"bridge": {}}}}])
        out = slim_containers(raw)
        assert "hunter2" not in out and "Env" not in out and json.loads(out)[0]["Image"] == "postgres:16"

    def test_redact(self):
        text = ("RUN |1 DB_PASSWORD=hunter2 /bin/sh -c ./setup\n"
                '"HttpProxy":"http://alice:s3cret@proxy.corp:3128"')
        out = redact(text)
        assert "hunter2" not in out and "s3cret" not in out and "DB_PASSWORD=***" in out

    def test_collection_never_runs_inside_containers(self):
        text = " ".join(docker_commands().values())
        assert "docker exec" not in text and "docker run" not in text


class TestTemplates:
    def test_every_rule_has_a_template(self):
        assert set(TEMPLATES.templates) == {r.id for r in R.all_rules()}
        assert len([t for t in TEMPLATES.templates.values() if not t.manual_only]) == 56

    @pytest.mark.parametrize("rid", ["DKR-2.2", "DKR-2.4", "DKR-2.5", "DKR-2.10", "DKR-2.15"])
    def test_disruptive_changes_need_confirmation(self, rid):
        assert TEMPLATES.missing(rid, {}) == ["CONFIRM"]

    def test_no_shell_text_reads_as_a_parameter(self):
        """Brace text in a shell statement must be a parameter the template
        declares - never a `${var}` or a `{{.Info}}` the engine would try to
        substitute. The two fixes that take a value declare it."""
        for cid, t in TEMPLATES.templates.items():
            allowed = {"{" + p + "}" for p in t.parameters}
            found = {m for s in t.statements + t.verify_statements for m in PLACEHOLDER_RE.findall(s)}
            assert found <= allowed, (cid, sorted(found - allowed))

    def test_runtime_findings_are_guidance_only(self):
        # Section 5 is about how containers were started, which is the container's
        # own definition; 5.1 is the exception - it is a host-level swarm decision,
        # so the product takes the node out of the swarm instead of describing it.
        assert all(TEMPLATES.templates[r.id].manual_only
                   for r in R.all_rules() if r.section.startswith("5.") and r.id != "DKR-5.1")
        assert not TEMPLATES.templates["DKR-5.1"].manual_only

    def test_daemon_json_edit_is_valid_python(self):
        stmt = daemon_json_edit({"icc": False}, remove=["debug"], flags=["icc"])
        code = stmt.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        compile(code, "daemon_json_edit", "exec")
        assert "--icc([= ]|$)" in stmt and "dockerd --validate" in stmt

    def test_live_restore_refuses_swarm(self):
        assert "swarm mode" in TEMPLATES.templates["DKR-2.16"].statements[0]

    def test_the_ulimit_is_written_as_numbers_and_compared_first(self):
        """2.9 is Manual in the document because the limit is the workload's own number,
        so both values come from the operator. They have to reach daemon.json as JSON
        numbers - a quoted "65536" fails dockerd - and a hard limit below the soft one
        must stop the run before the file is touched."""
        template = TEMPLATES.templates["DKR-2.9"]
        assert not template.manual_only and template.requires_restart
        assert TEMPLATES.missing("DKR-2.9", {}) == ["DOCKER_NOFILE_SOFT", "DOCKER_NOFILE_HARD"]
        statement = TEMPLATES.statements("DKR-2.9", {"DOCKER_NOFILE_SOFT": "4096",
                                                     "DOCKER_NOFILE_HARD": "65536"})[0]
        assert "'Soft': int('4096'), 'Hard': int('65536')" in statement
        assert '"Soft": "4096"' not in statement
        assert "[ 65536 -ge 4096 ]" in statement and "below the soft limit" in statement

    def test_the_two_removals_drop_the_override_and_refuse_a_command_line_value(self):
        for cid, key, extra in (("DKR-2.11", "cgroup-parent", ""),
                                ("DKR-2.12", "dm.basesize", "dm.basesize")):
            template = TEMPLATES.templates[cid]
            assert not template.manual_only, cid
            statement = TEMPLATES.statements(cid, {})[0]
            # Never on the dockerd command line: daemon.json would not win there.
            assert "change it in the service unit instead" in statement, cid
            assert key in statement, cid
            if extra:
                assert "d['storage-opts'] = [x for x in o if 'dm.basesize' not in str(x)]" in statement

    def test_the_swarm_is_left_only_after_confirmation(self):
        template = TEMPLATES.templates["DKR-5.1"]
        assert not template.manual_only and template.warning
        assert TEMPLATES.missing("DKR-5.1", {}) == ["CONFIRM"]
        statement = TEMPLATES.statements("DKR-5.1", {"CONFIRM": "yes"})[0]
        assert "docker swarm leave --force" in statement
        assert "state" in statement and "nothing to do" in statement

    def test_daemon_json_edit_on_a_local_file(self, tmp_path):
        """The merge itself, run with a real python3 on a copy of the file."""
        stmt = daemon_json_edit({"icc": False}, remove=["insecure-registries"])
        code = stmt.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        target = tmp_path / "daemon.json"
        target.write_text(json.dumps({"log-driver": "json-file", "insecure-registries": ["10.0.0.5:5000"]}))
        code = code.replace("/etc/docker/daemon.json", str(target))
        subprocess.run([sys.executable, "-c", code], check=True)
        merged = json.loads((tmp_path / "daemon.json.ngcorion-new").read_text())
        assert merged == {"log-driver": "json-file", "icc": False}


class _Runner:
    """Stub of HardeningSSHRunner: answers by command."""
    def __init__(self, sudo_ok=True, fail_connect=None):
        self.ip, self.sudo_ok, self.fail_connect, self.sent = "10.0.0.9", sudo_ok, fail_connect, []

    def connect(self):
        if self.fail_connect:
            raise self.fail_connect

    def disconnect(self):
        pass

    def send_command_with_status(self, command, use_sudo=False, timeout=30):
        self.sent.append(command)
        if command == "true":
            return ("", 0) if self.sudo_ok else ("Sorry, user bob is not in the sudoers file", 1)
        if "exit 3" in command:
            return ("boom: something failed", 3)
        return ("hello", 0)

    def run_with_status(self, command, timeout=30):
        self.sent.append(command)
        return ("root-out", 0)


class TestSSHConnector:
    CREDS = {"ssh_username": "bob", "ssh_password": "pw", "ssh_port": 22}

    def _open(self, monkeypatch, runner, creds=None):
        import app.modules.linux.common.fast_ssh_runner as fsr
        monkeypatch.setattr(fsr, "HardeningSSHRunner", lambda **kw: runner)
        return connectors.get_connector("ssh").open("10.0.0.9", creds or self.CREDS)

    def test_scripts_run_under_sudo(self, monkeypatch):
        runner = _Runner()
        with self._open(monkeypatch, runner) as conn:
            assert conn.run("echo hi") == "hello"
            assert conn.run("exit 3").startswith("CMD_ERROR: exit 3: boom")
            with pytest.raises(RuntimeError, match="boom"):
                conn.execute("exit 3")
        assert runner.sent[-1].startswith("sh -c ")

    def test_root_login_skips_sudo(self, monkeypatch):
        runner = _Runner(sudo_ok=False)
        with self._open(monkeypatch, runner, dict(self.CREDS, ssh_username="root")) as conn:
            assert conn.run("id") == "root-out"

    def test_sudo_refused(self, monkeypatch):
        with pytest.raises(PermissionError, match="sudo was refused"):
            with self._open(monkeypatch, _Runner(sudo_ok=False)):
                pass

    def test_connection_errors(self, monkeypatch):
        from app.core.ssh_exceptions import SSHAuthenticationError, SSHNetworkError
        with pytest.raises(PermissionError):
            with self._open(monkeypatch, _Runner(fail_connect=SSHAuthenticationError("10.0.0.9"))):
                pass
        with pytest.raises(ConnectionError):
            with self._open(monkeypatch, _Runner(fail_connect=SSHNetworkError("10.0.0.9"))):
                pass

    def test_fields(self):
        c = connectors.get_connector("ssh")
        assert set(c.request_fields) == {"ssh_username", "ssh_password", "ssh_port", "sudo_password"}
        assert c.required_for_schedule == {"ssh_username", "ssh_password"}


@pytest.fixture
def ctx(monkeypatch):
    connection = db_engine.connect()
    trans = connection.begin()
    db = Session(bind=connection, join_transaction_mode="create_savepoint")
    u = User(username="docker-tester", email="docker-tester@example.com", hashed_password="x", role="admin")
    t = AssetType(type_name="Docker Host (test)", category="server")
    db.add_all([u, t])
    db.flush()
    a = Asset(asset_name="DOCK01", asset_type_id=t.id, ip_address="10.10.0.20", os_name="Ubuntu 24.04")
    db.add(a)
    db.flush()
    host = install(monkeypatch, FakeHost(docker_commands(), sections(), TEMPLATES, ip=a.ip_address),
                   connector_key="ssh", password_field="ssh_password", password="Dock-Pass-1")
    monkeypatch.setattr(SPEC, "save_software", None)
    try:
        yield db, u, a, host
    finally:
        db.close()
        trans.rollback()
        connection.close()


CREDS = {"ssh_username": "dockadmin", "ssh_password": "Dock-Pass-1", "ssh_port": 22}


def test_audit_then_fix(ctx):
    db, user, asset, host = ctx
    session = BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, dict(CREDS))
    assert session.status == "completed" and session.device_type == DeviceType.DOCKER
    assert session.passed_checks == 14 and session.failed_checks == 9
    out = BenchmarkHardeningService(SPEC).batch_execute_selected(db, session.id, asset.id, dict(CREDS), [
        {"check_id": "DKR-2.16", "parameters": {}}, {"check_id": "DKR-2.17", "parameters": {}},
        {"check_id": "DKR-2.2", "parameters": {}}, {"check_id": "DKR-5.5", "parameters": {}}],
        allow_without_auto_revert=True)
    assert out["successful"] == 2 and out["failed"] == 2
    rows = {r.check_number: r.status for r in db.query(AuditResult).filter_by(session_id=session.id)}
    # 2.16 and 2.17 verified their change; the two fixes that failed leave their
    # rows as the audit left them - the document marks both controls Manual, so
    # they are reported for review rather than scored.
    assert rows["DKR-2.16"] == rows["DKR-2.17"] == CheckStatus.PASS
    assert rows["DKR-2.2"] == rows["DKR-5.5"] == CheckStatus.NOT_APPLICABLE


def test_a_family_without_a_guard_is_refused_unless_acknowledged(ctx):
    """Docker has no rollback yet, so a run is refused by default; the fix only happens when the
    operator explicitly accepts running without one. Nothing is changed on the host either way in
    the refused case.
    """
    from app.modules.hardening_runs import GuardUnavailable

    db, user, asset, host = ctx
    session = BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, dict(CREDS))
    before = len(host.executed)
    with pytest.raises(GuardUnavailable):
        BenchmarkHardeningService(SPEC).batch_execute_selected(
            db, session.id, asset.id, dict(CREDS),
            [{"check_id": "DKR-2.16", "parameters": {}}])
    assert len(host.executed) == before          # refused before anything ran
    rows = {r.check_number: r.status for r in db.query(AuditResult).filter_by(session_id=session.id)}
    assert rows["DKR-2.15"] != CheckStatus.PASS


def test_integration_and_classification():
    from app.core.target_catalog import target_for_device_type
    from app.modules.hardening.harden_all.families import get_family
    from app.modules.scheduling.audit_dispatch import REQUIRED_PARAMS, SUPPORTED_TECHNOLOGIES
    from app.utils.device_classification import family_matches, infer_device_family
    t = target_for_device_type("docker")
    assert t.icon == "container" and t.category == "platforms" and t.connects_via == "SSH"
    fam = get_family(DeviceType.DOCKER)
    assert fam.capabilities.backup and {f.name for f in fam.credential_fields} >= {"ssh_username", "sudo_password"}
    # The plan tells the UI this family cannot undo a change, so the wizard can
    # ask for the acknowledgement instead of letting the run fail unexplained.
    assert fam.capabilities.rollback is False
    assert "docker" in SUPPORTED_TECHNOLOGIES and REQUIRED_PARAMS["docker"] == {"ssh_username", "ssh_password"}

    def asset(name, os_name, type_name):
        return type("A", (), {"manufacturer": None, "os_name": os_name, "os_version": "", "model": None,
                              "asset_name": name, "asset_type": type("T", (), {"type_name": type_name})()})()
    assert infer_device_family(asset("dock01", "Ubuntu 24.04", "Docker Host")) == "docker"
    assert family_matches("docker", "linux") and family_matches("linux", "docker")
    assert not family_matches("windows", "docker")


# ── live: real Docker on this machine ───────────────────────────────────

LIVE = os.environ.get("NGCORION_DOCKER_LIVE") == "1"


class LocalConnection:
    """The SSH connection's contract, run locally as root."""
    ip = "127.0.0.1"

    def _x(self, script):
        p = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=120)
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


@pytest.mark.skipif(not LIVE, reason="set NGCORION_DOCKER_LIVE=1 to run against the local Docker daemon (root)")
class TestLive:
    def test_collect_and_evaluate(self):
        dump = redact(collect(LocalConnection()))
        report, st = run(dump)
        assert report["summary"]["error_checks"] == 0
        assert section(dump, "DOCKER_INFO").startswith("{")
        assert "Env" not in section(dump, "CONTAINERS")

    def test_fixes_on_the_local_daemon(self, tmp_path):
        conn = LocalConnection()
        daemon_json = Path("/etc/docker/daemon.json")
        saved = daemon_json.read_text() if daemon_json.exists() else None
        default = Path("/etc/default/docker")
        mode = default.stat().st_mode & 0o7777 if default.exists() else None
        ct = Path("/etc/profile.d/docker-content-trust.sh")
        try:
            if default.exists():
                default.chmod(0o666)
            assert run_template(SPEC, conn, "DKR-2.18", {})["success"]
            assert run_template(SPEC, conn, "DKR-2.15", {})["success"]
            assert json.loads(daemon_json.read_text())["live-restore"] is True
            if default.exists():
                assert run_template(SPEC, conn, "DKR-3.20", {})["success"]
                assert default.stat().st_mode & 0o7777 == 0o644
            assert run_template(SPEC, conn, "DKR-4.5", {"CONFIRM": "yes"})["success"]
            assert run(redact(collect(conn)))[1]["DKR-2.15"] == "pass"
        finally:
            # A reload without the file keeps the reloaded values: put
            # live-restore back explicitly, reload, then restore the file.
            restored = json.loads(saved) if saved else {}
            restored.setdefault("live-restore", False)
            daemon_json.write_text(json.dumps(restored))
            subprocess.run("kill -HUP $(pidof dockerd); sleep 1", shell=True)
            if saved is None:
                daemon_json.unlink(missing_ok=True)
            else:
                daemon_json.write_text(saved)
            Path("/etc/docker/daemon.json.ngcorion-orig").unlink(missing_ok=True)
            if mode is not None:
                default.chmod(mode)
            ct.unlink(missing_ok=True)


class TestSwarmAutoLock:
    """7.5 is a single command on a manager, and the one swarm control that can
    be applied without a design decision - but it changes how the swarm starts."""

    def test_the_fix_needs_a_confirmation_and_names_the_cost(self):
        t = TEMPLATES.get("DKR-7.5")
        assert not t.manual_only
        assert TEMPLATES.missing("DKR-7.5", {}) == ["CONFIRM"]
        assert "unlock" in t.warning and "vault" in t.warning

    def test_the_fix_and_the_check_read_the_same_setting(self):
        t = TEMPLATES.get("DKR-7.5")
        assert "docker swarm update --autolock=true" in t.statements[0]
        assert "Swarm.AutoLockManagers" in t.verify_statements[0]

    def test_a_host_outside_a_swarm_passes(self):
        assert "not part of a swarm" in TEMPLATES.get("DKR-7.5").statements[0]
        assert "echo PASS" in TEMPLATES.get("DKR-7.5").verify_statements[0]


class TestDaemonSettingsThatNeedAValue:
    """2.8 and 2.14 are daemon.json settings whose value only the operator
    knows: the certificate paths and the log server."""

    def test_the_tls_fix_takes_the_three_paths_and_does_nothing_without_a_listener(self):
        t = TEMPLATES.get("DKR-2.8")
        assert TEMPLATES.missing("DKR-2.8", {}) == ["DOCKER_TLS_CA", "DOCKER_TLS_CERT", "DOCKER_TLS_KEY",
                                                    "CONFIRM"]
        stmt = t.statements[0]
        # a host that only listens on the local socket already passes
        assert "no TCP listener to secure" in stmt
        assert "tlsverify" in stmt and "dockerd --validate" in stmt

    def test_the_tls_fix_refuses_a_path_that_is_not_a_path(self):
        from app.core.hardening_param_security import ParameterSecurityError
        with pytest.raises(ParameterSecurityError):
            TEMPLATES.statements("DKR-2.8", {"DOCKER_TLS_CA": "/etc/x; rm -rf /", "DOCKER_TLS_CERT": "/a",
                                             "DOCKER_TLS_KEY": "/b", "CONFIRM": "yes"})

    def test_the_log_fix_names_the_server_the_operator_gives(self):
        stmt = TEMPLATES.statements("DKR-2.14", {"SYSLOG_ADDRESS": "tcp://10.0.0.20:514", "CONFIRM": "yes"})[0]
        assert "tcp://10.0.0.20:514" in stmt and "log-driver" in stmt
        assert TEMPLATES.missing("DKR-2.14", {}) == ["SYSLOG_ADDRESS", "CONFIRM"]

    def test_a_log_address_that_is_not_a_server_is_refused(self):
        from app.core.hardening_param_security import ParameterSecurityError
        with pytest.raises(ParameterSecurityError):
            TEMPLATES.statements("DKR-2.14", {"SYSLOG_ADDRESS": "file:///etc/passwd", "CONFIRM": "yes"})
