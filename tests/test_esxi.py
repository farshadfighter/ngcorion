"""
VMware ESXi module (CIS VMware ESXi 6.7/7/8/9), reached over SSH.

No ESXi host is available to the test suite, so two stand-ins are used:

- tests/esxi_sample.py: an ESXi 8.0 U2 host's collector output written by
  hand in esxcli's text formats (tests/mock_data/esxi/ holds the dump);
- tests/fake_esxi.py: an emulator of esxcli, vim-cmd, chkconfig, vmware and
  the init.d scripts, so the module's real shell scripts - awk/sed
  pipelines, loops, read-back verification - run under busybox sh (as on
  ESXi; plain sh when busybox is missing) and change emulated state.

Both must agree: collection through the emulator yields the same verdicts
and evidence as the sample.
"""
import shutil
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
from app.modules.benchmark.connectors import ESXiConnector, SSHConnection
from app.modules.benchmark.audit_service import BenchmarkAuditService
from app.modules.benchmark.hardening_service import BenchmarkHardeningService, run_template
from app.modules.benchmark.rules import evaluate, section
from app.modules.benchmark.templates import PLACEHOLDER_RE
from app.modules.esxi import rules as R
from app.modules.esxi.collect import COMMANDS, collect, esxi_commands
from app.modules.esxi.hardening import TEMPLATES
from app.modules.esxi.spec import SPEC, collect_software, redact

sys.path.insert(0, str(Path(__file__).parent))
import fake_esxi  # noqa: E402
from benchmark_fakes import FakeHost, install  # noqa: E402
from esxi_sample import SECTIONS, advanced, dump, legacy_dump  # noqa: E402

DUMP = (Path(__file__).parent / "mock_data" / "esxi" / "esxi8_0_u2_esx01_dump.txt").read_text()
PARAMS = {"CONFIRM": "yes", "NTP_SERVERS": "ntp1.corp.example.com,10.10.0.5",
          "SYSLOG_HOST": "ssl://syslog.corp.example.com:1514",
          "BANNER_TEXT": "Authorized use only. Activity is monitored.",
          "LOG_DIR": "[datastore1] logs/esxi01", "AUDIT_LOG_SIZE": "1024",
          "MGMT_NET": "10.20.0.0/24", "VMK": "vmk1", "ISCSI_ADAPTER": "vmhba64",
          "CHAP_NAME": "esxi01-chap", "CHAP_SECRET": "A-long-chap-secret-01",
          "PORTGROUP": "Trunk-Monitor", "VLAN_ID": "40",
          # The collector and the administrator account are the operator's to name.
          "DUMP_SERVER": "10.10.0.30", "ADMIN_USER": "cisadmin", "ADMIN_PASSWORD": "A-long-admin-pass-01"}


def run(d=DUMP):
    report = evaluate(d, R.rules_for(d), frozenset())
    return report, {f["id"]: f["status"] for f in report["findings"]}


def evidence(d, rid):
    return next(f["evidence"] for f in run(d)[0]["findings"] if f["id"] == rid)


class TestRules:
    def test_rule_set(self):
        rules = R.all_rules()
        assert len({r.id for r in rules}) == len(rules)
        assert len(R.build_rules()) == 134
        assert sum(r.manual for r in R.build_rules()) == 96
        assert [r.section for r in R.build_rules()][:3] == ["1.1", "1.2", "1.3"]
        assert R.build_rules()[-1].section == "8.15"

    def test_sample_dump_is_current(self):
        assert DUMP == dump()

    def test_sample(self):
        report, _ = run()
        assert report["summary"]["error_checks"] == 0
        assert (report["summary"]["passed_scored"], report["summary"]["failed_scored"]) == (15, 23)
        assert R.describe(DUMP) == "VMware ESXi 8.0.2 build-22380479, 3 VMs, 2 standard vSwitches, 4 port groups"

    @pytest.mark.parametrize("rid, expected", [
        ("ESXI-2.4", "pass"), ("ESXI-2.6", "fail"), ("ESXI-2.10", "pass"), ("ESXI-3.1", "fail"),
        ("ESXI-3.2", "pass"), ("ESXI-3.3", "pass"), ("ESXI-3.7", "pass"), ("ESXI-3.8", "fail"),
        ("ESXI-3.9", "fail"), ("ESXI-3.12", "pass"), ("ESXI-3.13", "pass"), ("ESXI-3.20", "fail"),
        ("ESXI-3.21", "fail"), ("ESXI-4.2", "fail"), ("ESXI-5.6", "fail"), ("ESXI-5.7", "fail"),
        ("ESXI-5.8", "fail"), ("ESXI-5.9", "pass"), ("ESXI-5.10", "fail"), ("ESXI-6.3.1", "fail"),
        ("ESXI-7.4", "pass"), ("ESXI-7.6", "fail"), ("ESXI-7.7", "fail"), ("ESXI-7.8", "fail"),
        ("ESXI-7.9", "fail"), ("ESXI-7.12", "fail"), ("ESXI-7.13", "fail"), ("ESXI-7.14", "pass"),
        ("ESXI-7.15", "pass"), ("ESXI-7.16", "pass"), ("ESXI-7.17", "pass"), ("ESXI-7.18", "fail"),
        ("ESXI-7.19", "pass"), ("ESXI-7.21", "fail"), ("ESXI-7.22", "fail"), ("ESXI-7.24", "pass"),
        ("ESXI-7.26", "fail"), ("ESXI-7.27", "fail"),
        ("ESXI-1.1", "skipped"), ("ESXI-2.5", "skipped"), ("ESXI-8.15", "skipped"),
    ])
    def test_verdicts(self, rid, expected):
        assert run()[1][rid] == expected

    def test_evidence(self):
        assert evidence(DUMP, "ESXI-3.1").startswith("SSH: startup policy on, SSH is running (this audit connects over SSH")
        assert evidence(DUMP, "ESXI-5.6") == ("Allow Forged Transmits allowed on: vSwitch vSwitch1, port group Backup "
                                              "Network, port group Trunk-Monitor")
        assert evidence(DUMP, "ESXI-5.10") == "port groups on VLAN 4095: Trunk-Monitor (VLAN 4095)"
        assert "vSphereClient" in evidence(DUMP, "ESXI-5.1") and "sshServer" not in evidence(DUMP, "ESXI-5.1")
        assert evidence(DUMP, "ESXI-7.12") == "3 VMs; devices present: lab-nested (usb.present)"
        assert evidence(DUMP, "ESXI-7.13") == "3 VMs; devices present: lab-nested (serial0.present)"
        assert "web01 (not set)" in evidence(DUMP, "ESXI-7.6") and "db01" not in evidence(DUMP, "ESXI-7.6")
        assert "net-usbnic" in evidence(DUMP, "ESXI-2.5")

    def test_hardened_values_pass(self):
        d = dump(ADVANCED=advanced(
            ints={"/UserVars/ESXiShellInteractiveTimeOut": 300, "/UserVars/ESXiShellTimeOut": 3600,
                  "/UserVars/HostClientCEIPOptIn": 2, "/Security/PasswordHistory": 5, "/Security/PasswordMaxDays": 90,
                  "/Net/BlockGuestBPDU": 1},
            strings={"/Security/PasswordQualityControl": "retry=3 min=disabled,disabled,disabled,disabled,15",
                     "/Syslog/global/logHost": "ssl://syslog.corp.example.com:1514", "/Annotations/WelcomeMessage": "x",
                     "/Config/Etc/issue": "Authorized use only"}),
            SERVICES=SECTIONS["SERVICES"].replace("SSH|on|SSH is running", "SSH|off|SSH is not running"),
            LOCKDOWN='lockdownMode = "lockdownNormal"', SSH_KEYS="0")
        st = run(d)[1]
        for rid in ("3.8", "3.9", "3.12", "3.13", "2.10", "4.2", "3.7", "3.20"):
            assert st[f"ESXI-{rid}"] == "pass", rid

    def test_limits(self):
        too_long = dump(ADVANCED=advanced(ints={"/UserVars/ESXiShellInteractiveTimeOut": 900,
                                                "/Security/AccountLockFailures": 0}))
        st = run(too_long)[1]
        assert st["ESXI-3.8"] == "fail" and st["ESXI-3.12"] == "fail"  # 0 = never lock

    def test_missing_option_and_failed_section(self):
        lines = [ln for ln in advanced().splitlines()]
        i = lines.index("### /Syslog/global/auditRecord/remoteEnable")
        d = dump(ADVANCED="\n".join(lines[:i + 1] + lines[i + 4:]))
        assert "Syslog.global.auditRecord.remoteEnable = not present on this host" in evidence(d, "ESXI-4.9")
        d = dump(NTP="CMD_ERROR: exit 1: Error: Unknown command or namespace system ntp get")
        report, st = run(d)
        assert st["ESXI-2.6"] == "error" and report["summary"]["error_checks"] == 1

    def test_firewall_table_parsing(self):
        _head, enabled, allowed = R.firewall(DUMP)
        assert len(enabled) == 14 and enabled["sshServer"] and not enabled["CIMSLP"]
        assert allowed["sshServer"] == "10.10.0.0/24" and allowed["vSphereClient"] == "All"
        assert "Name" not in enabled and "----" not in "".join(enabled)

    def test_remote_host_none(self):
        assert R.adv(DUMP, "/Syslog/global/logHost") == ""
        assert evidence(DUMP, "ESXI-4.2") == "remote syslog host = none"

    def test_version_gate(self):
        with pytest.raises(ValueError, match="not VMware ESXi"):
            R.rules_for(dump(ESXI_VERSION="NOT_ESXI"))
        with pytest.raises(ValueError, match="covers ESXi 6.7, 7, 8 and 9"):
            R.rules_for(dump(ESXI_VERSION="VMware ESXi 6.5.0 build-15254135"))
        assert R.rules_for(dump(ESXI_VERSION="VMware ESXi 9.0.0 build-24022510"))


class TestLegacyEditions:
    """The ESXi 6.7 and 7.0 documents: their own numbering, their own controls."""

    def test_each_document_keeps_its_own_numbering(self):
        assert len(R.rules_for(legacy_dump(ESXI_VERSION="VMware ESXi 7.0.3 build-21930508"))) == 90
        assert len(R.rules_for(legacy_dump(ESXI_VERSION="VMware ESXi 6.7.0 build-19195723"))) == 94
        seven = R.rules_for(legacy_dump(ESXI_VERSION="VMware ESXi 7.0.3 build-21930508"))
        assert [r.section for r in seven][:3] == ["1.1", "1.2", "1.3"]
        assert seven[-1].section == "8.7.3"

    def test_a_control_the_document_calls_manual_is_reported(self):
        report = evaluate(legacy_dump(), R.rules_for(legacy_dump()), frozenset())
        manual = [f for f in report["findings"] if f["manual"]]
        assert len(manual) == 29
        assert all(f["status"] == "skipped" for f in manual)
        assert report["summary"]["manual_checks"] == 29
        assert report["summary"]["total_rules_scored"] == 61

    def test_a_hardened_esxi_7_host_meets_every_automated_control(self):
        d = legacy_dump()
        report = evaluate(d, R.rules_for(d), frozenset())
        assert report["summary"] == {
            "total_rules_scored": 61, "manual_checks": 29, "error_checks": 0, "passed_scored": 61,
            "failed_scored": 0, "compliance_pct": 100.0, "weighted_compliance_pct": 100.0}

    def test_a_hardened_esxi_6_7_host_meets_its_own_controls(self):
        d = legacy_dump(ESXI_VERSION="VMware ESXi 6.7.0 build-19195723")
        report = evaluate(d, R.rules_for(d), frozenset())
        failed = [f["id"] for f in report["findings"] if f["status"] == "fail"]
        assert failed == []
        # The one control whose data is a vCenter object is reported, not guessed.
        assert report["summary"]["error_checks"] == 1
        assert [f["id"] for f in report["findings"] if f["status"] == "error"] == ["ESXI-VDS-PORT-OVERRIDE"]

    def test_a_default_host_fails_what_it_should(self):
        st = {f["id"]: f["status"] for f in evaluate(legacy_dump(hardened=False),
                                                     R.rules_for(legacy_dump(hardened=False)),
                                                     frozenset())["findings"]}
        for rid in ("ESXI-NTP", "ESXI-COREDUMP-NETWORK", "ESXI-4.2", "ESXI-3.1", "ESXI-3.20", "ESXI-3.21",
                    "ESXI-VM-AUTOLOGON", "ESXI-VM-UNITY", "ESXI-7.26", "ESXI-VM-NONPERSISTENT"):
            assert st[rid] == "fail", rid
        for rid in ("ESXI-2.4", "ESXI-3.2", "ESXI-3.3"):
            assert st[rid] == "pass", rid

    def test_the_session_names_the_hosts_own_document(self):
        assert R.benchmark_for(legacy_dump()) == "CIS VMware ESXi 7.0 Benchmark v1.6.0"
        assert R.benchmark_for(legacy_dump(ESXI_VERSION="VMware ESXi 6.7.0 build-1")) == (
            "CIS VMware ESXi 6.7 Benchmark v1.3.0")
        assert R.benchmark_for(DUMP) == "CIS VMware ESXi 8.0 Benchmark v1.4.0"
        assert R.benchmark_for(dump(ESXI_VERSION="VMware ESXi 9.0.0 build-24022510")) == (
            "CIS VMware ESXi 9.0 Benchmark v1.0.0")

    def test_the_controls_that_the_newer_documents_dropped_are_scored(self):
        d = legacy_dump(hardened=False)
        st = {f["id"]: f["status"] for f in evaluate(d, R.rules_for(d), frozenset())["findings"]}
        assert st["ESXI-VM-GHI-PROTOCOL"] == "fail" and st["ESXI-VM-BIOS-BBS"] == "fail"
        # The 7.0 document stops at 8.4.24 and no longer carries the 6.7 VGA control
        # (8.4.26), so it is not scored there.
        assert "ESXI-VM-VGA-ONLY" not in st
        ten = R.rules_for(dump(ESXI_VERSION="VMware ESXi 9.0.0 build-24022510"))
        assert not {"ESXI-VM-AUTOLOGON", "ESXI-NTP", "ESXI-NON-ROOT-ADMIN"} & {r.id for r in ten}


class TestPrivacy:
    def test_vmx_lines_are_whitelisted(self):
        assert "guestinfo" not in COMMANDS["VMS"] and "isolation" in COMMANDS["VMS"]
        assert "grep -iE '^(" in COMMANDS["VMS"]

    def test_ssh_keys_are_counted_not_read(self):
        assert "grep -c" in COMMANDS["SSH_KEYS"]

    def test_snmp_communities_redacted(self):
        text = "   Communities: public, monitor-ro\n   Enable: true"
        assert redact(text) == "   Communities: *** (2)\n   Enable: true"
        assert redact("   Communities: \n   Enable: false") == "   Communities: \n   Enable: false"
        assert "communities = *** (2)" in evidence(redact(dump(SNMP=text)), "ESXI-3.6")


class TestTemplates:
    def test_every_rule_has_a_template(self):
        assert set(TEMPLATES.templates) == {r.id for r in R.all_rules()}
        assert len([t for t in TEMPLATES.templates.values() if not t.manual_only]) == 106
        for rid in ("ESXI-3.1", "ESXI-3.20", "ESXI-8.1",
                "ESXI-2.1", "ESXI-1.4", "ESXI-6.2.2"):
            assert TEMPLATES.templates[rid].manual_only, rid

    def test_the_audio_device_and_page_sharing_are_switched_off(self):
        """7.10 and 7.23 are Manual in the document because the VM owner decides
        whether the device or the sharing is needed - but the state is readable and
        the fix writes it. The evidence names the VMs either way."""
        for cid, needle in (("ESXI-7.10", "(sound|hdaudio)"), ("ESXI-7.23", "sched.mem.pshare.enable")):
            template = TEMPLATES.get(cid)
            assert template is not None and not template.manual_only, cid
            statement = TEMPLATES.statements(cid, {})[0]
            assert needle in statement, cid
            assert "FALSE" in statement, cid
            assert "PASS" in TEMPLATES.verify_statements(cid, {})[0], cid
        # Page sharing is on unless the key says otherwise, so a VM without the key
        # is reported too; audio is reported only when a device is switched on.
        vms = ("### web\nsound.present = \"TRUE\"\n### db\nsched.mem.pshare.enable = \"TRUE\"\n")
        assert "web" in evidence(dump(VMS=vms), "ESXI-7.10")
        assert "db" in evidence(dump(VMS=vms), "ESXI-7.23")

    def test_the_vlan_and_account_controls_take_their_value_from_the_operator(self):
        """5.9 and 5.10 act on a port group the host names, and the VLAN it
        belongs on is the operator's decision; NON-ROOT-ADMIN creates the
        account the operator wants, with the password they give."""
        assert TEMPLATES.missing("ESXI-5.9", {}) == ["PORTGROUP", "VLAN_ID"]
        assert TEMPLATES.missing("ESXI-5.10", {}) == ["PORTGROUP", "VLAN_ID"]
        stmt = TEMPLATES.statements("ESXI-5.10", {"PORTGROUP": "VM Network", "VLAN_ID": "110"})[0]
        assert "portgroup set -p 'VM Network' -v 110" in stmt
        assert TEMPLATES.missing("ESXI-NON-ROOT-ADMIN", {}) == ["ADMIN_USER", "ADMIN_PASSWORD"]
        assert not TEMPLATES.auto_fixable("ESXI-NON-ROOT-ADMIN")

    def test_a_nonpersistent_disk_becomes_persistent(self):
        template = TEMPLATES.get("ESXI-VM-NONPERSISTENT")
        assert not template.manual_only
        assert "nonpersistent" in template.statements[0]
        assert "persistent" in template.statements[0]
        assert "PASS" in template.verify_statements[0]

    def test_parameters(self):
        for rid in ("ESXI-2.4", "ESXI-3.9", "ESXI-5.6", "ESXI-5.7", "ESXI-5.8"):
            assert TEMPLATES.missing(rid, {}) == ["CONFIRM"], rid
        assert TEMPLATES.missing("ESXI-2.6", {}) == ["NTP_SERVERS"]
        assert TEMPLATES.missing("ESXI-4.2", {}) == ["SYSLOG_HOST"]
        for cid, t in TEMPLATES.templates.items():
            leftovers = {m for s in t.statements + t.verify_statements for m in PLACEHOLDER_RE.findall(s)}
            assert leftovers <= {"{" + p + "}" for p in t.parameters}, cid

    @pytest.mark.parametrize("cid, name, value", [
        ("ESXI-2.6", "NTP_SERVERS", "ntp1;reboot"), ("ESXI-2.6", "NTP_SERVERS", "a b"),
        ("ESXI-4.2", "SYSLOG_HOST", "syslog.corp:514"), ("ESXI-4.2", "SYSLOG_HOST", "ssl://x;reboot"),
    ])
    def test_unsafe_values_rejected(self, cid, name, value):
        assert TEMPLATES.validate(cid, {name: value})

    def test_safe_values_accepted(self):
        for cid in ("ESXI-2.6", "ESXI-4.2"):
            assert TEMPLATES.validate(cid, PARAMS) is None

    def test_scripts_parse(self):
        sh = shutil.which("busybox")
        cmd = [sh, "sh", "-n", "-c"] if sh else ["sh", "-n", "-c"]
        scripts = list(COMMANDS.values())
        for cid in TEMPLATES.templates:
            scripts += TEMPLATES.statements(cid, PARAMS) + TEMPLATES.verify_statements(cid, PARAMS)
        for script in scripts:
            p = subprocess.run(cmd + [script], capture_output=True, text=True)
            assert p.returncode == 0, (script, p.stderr)


# ── the module's scripts against the emulator ───────────────────────────

SHELL = ["busybox", "sh"] if shutil.which("busybox") else ["sh"]


class _LocalRunner:
    """Runs what SSHConnection would send over SSH, in a local shell whose
    PATH has the emulator's commands."""

    def __init__(self, root, env):
        self.root, self.env, self.ip = root, env, "10.10.0.50"

    def run_with_status(self, command, timeout=120):
        assert command.startswith("sh -c ")
        p = subprocess.run(SHELL + ["-c", fake_esxi.rewrite(command, self.root)], env=self.env, capture_output=True,
                           text=True, timeout=timeout)
        return p.stdout + p.stderr, p.returncode

    def send_command_with_status(self, *a, **kw):
        raise AssertionError("ESXi has no sudo")


@pytest.fixture
def emulated(tmp_path):
    env = fake_esxi.install(str(tmp_path))
    return SSHConnection(_LocalRunner(str(tmp_path), env), as_root=True)


class TestEmulator:
    def test_collection_matches_the_sample(self, emulated):
        d = collect(emulated)
        assert "Guest-Secret-7" not in d and "displayName" not in d and "uuid.bios" not in d
        assert "ssh-ed25519" not in d
        got = {f["id"]: (f["status"], f["evidence"]) for f in run(d)[0]["findings"]}
        want = {f["id"]: (f["status"], f["evidence"]) for f in run()[0]["findings"]}
        assert got == want

    def test_every_fix_applies_and_verifies(self, emulated):
        d = collect(emulated)
        before = run(d)[1]
        # Only the controls this host's document carries: the 6.7/7.0 document's own checks
        # (the .vmx settings, the legacy account and directory controls) are not scored on an
        # 8.0 host, so a fix for one has no rule here to be re-audited against.
        carried = {r.id for r in R.rules_for(d)}
        results = {cid: run_template(SPEC, emulated, cid, PARAMS) for cid, t in TEMPLATES.templates.items()
                   if not t.manual_only and cid in carried}
        # 2.4: esxcli refuses PartnerSupported while a community VIB is installed.
        assert not results.pop("ESXI-2.4")["success"]
        assert all(r["success"] for r in results.values()), {k: r for k, r in results.items() if not r["success"]}
        after = run(collect(emulated))[1]
        # A control the document calls Manual stays reported for review, so only
        # the automated ones can flip to pass.
        automated = {r.id for r in R.rules_for(d) if not r.manual} & set(results)
        assert all(after[cid] == "pass" for cid in automated), [cid for cid in automated if after[cid] != "pass"]
        assert after["ESXI-2.4"] == before["ESXI-2.4"] == "pass"
        # The three that stay failing have no fix this module may run: turning SSH off
        # would end the session the fix runs over, and lockdown mode is set from vCenter,
        # not from the host. Every other automated control flipped to pass.
        assert sorted(cid for cid, s in after.items() if s == "fail") == [
            "ESXI-3.1", "ESXI-3.20", "ESXI-3.21"]
        # A second run changes nothing and still verifies.
        again = {cid: run_template(SPEC, emulated, cid, PARAMS)["success"] for cid in results}
        assert all(again.values())

    def test_values_read_back(self, emulated):
        run_template(SPEC, emulated, "ESXI-2.6", PARAMS)
        run_template(SPEC, emulated, "ESXI-4.2", PARAMS)
        run_template(SPEC, emulated, "ESXI-3.9", PARAMS)
        d = collect(emulated)
        assert "Server: ntp1.corp.example.com, 10.10.0.5" in section(d, "NTP")
        assert R.adv(d, "/Syslog/global/logHost") == "ssl://syslog.corp.example.com:1514"
        assert R.adv(d, "/UserVars/ESXiShellTimeOut") == "3600"

    def test_verification_catches_a_switch_left_open(self, emulated):
        # Port group set fails for one group: the fix is not confirmed.
        emulated.execute("esxcli network vswitch standard portgroup policy security set -p 'Trunk-Monitor' "
                         "--allow-forged-transmits=false")
        verify = TEMPLATES.verify_statements("ESXI-5.6", PARAMS)[0]
        assert "FAIL" in emulated.run(verify)  # vSwitch1 and Backup Network still accept forged transmits
        assert run_template(SPEC, emulated, "ESXI-5.6", PARAMS)["success"]
        assert emulated.run(verify).strip() == "PASS"

    def test_backup_snapshot(self, emulated):
        text = SPEC.backup(emulated)
        for name in ("ADVANCED", "FIREWALL", "VSWITCH", "SERVICES"):
            assert f"##### {name} before hardening #####" in text
        assert "ssh-ed25519" in text  # root's public keys, so 5.5 can be undone

    def test_software(self, emulated):
        item = collect_software(emulated)
        assert (item["name"], item["version"], item["build"], item["kind"]) == (
            "VMware ESXi", "8.0.2", "22380479", "firmware")


# ── the connector ───────────────────────────────────────────────────────

class _Runner:
    answer = "VMware ESXi 8.0.2 build-22380479"
    fail_with = None

    def __init__(self, **kw):
        self.kw, self.ip, self.closed = kw, kw["ip"], False

    def connect(self):
        if self.fail_with:
            raise self.fail_with

    def run_with_status(self, command, timeout=120):
        return self.answer, 0

    def send_command_with_status(self, *a, **kw):
        raise AssertionError("ESXi has no sudo")

    def disconnect(self):
        self.closed = True


@pytest.fixture
def runner(monkeypatch):
    import app.modules.linux.common.fast_ssh_runner as m
    made = []

    class R_(_Runner):
        def __init__(self, **kw):
            super().__init__(**kw)
            made.append(self)

    monkeypatch.setattr(m, "HardeningSSHRunner", R_)
    return R_, made


class TestConnector:
    def test_fields(self):
        c = connectors.CONNECTORS["ssh_esxi"]
        assert isinstance(c, ESXiConnector) and "sudo_password" not in c.request_fields
        assert c.required_for_schedule == {"ssh_username", "ssh_password"}

    def test_opens_without_sudo(self, runner):
        cls, made = runner
        with ESXiConnector().open("10.10.0.50", {"ssh_password": "x"}) as conn:
            assert conn.run("true").startswith("VMware ESXi")
        assert made[0].kw["username"] == "root" and made[0].closed

    def test_not_esxi(self, runner):
        cls, made = runner
        cls.answer = "sh: vmware: not found"
        try:
            with pytest.raises(ConnectionError, match="not an ESXi host"):
                with ESXiConnector().open("10.10.0.51", {"ssh_username": "root", "ssh_password": "x"}):
                    pass
            assert made[0].closed
        finally:
            cls.answer = _Runner.answer

    def test_auth_failure(self, runner):
        from app.core.ssh_exceptions import SSHAuthenticationError
        cls, _made = runner
        cls.fail_with = SSHAuthenticationError("Authentication failed for root@10.10.0.52")
        try:
            with pytest.raises(PermissionError):
                with ESXiConnector().open("10.10.0.52", {"ssh_username": "root", "ssh_password": "bad"}):
                    pass
        finally:
            cls.fail_with = None


# ── through the engine and the database ─────────────────────────────────

@pytest.fixture
def ctx(monkeypatch):
    connection = db_engine.connect()
    trans = connection.begin()
    db = Session(bind=connection, join_transaction_mode="create_savepoint")
    u = User(username="esxi-tester", email="esxi-tester@example.com", hashed_password="x", role="admin")
    t = AssetType(type_name="Hypervisor (test)", category="server")
    db.add_all([u, t])
    db.flush()
    a = Asset(asset_name="ESX01", asset_type_id=t.id, ip_address="10.10.0.50", os_name="VMware ESXi 8.0")
    db.add(a)
    db.flush()
    sections = {**SECTIONS, "ADVANCED": advanced()}
    host = install(monkeypatch, FakeHost(esxi_commands(), sections, TEMPLATES, ip=a.ip_address),
                   connector_key="ssh_esxi", password_field="ssh_password", password="Esx-Pass-1")
    monkeypatch.setattr(SPEC, "save_software", None)
    try:
        yield db, u, a, host
    finally:
        db.close()
        trans.rollback()
        connection.close()


CREDS = {"ssh_username": "root", "ssh_password": "Esx-Pass-1"}


def test_audit_then_fix(ctx):
    db, user, asset, host = ctx
    session = BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, dict(CREDS))
    assert session.status == "completed" and session.device_type == DeviceType.ESXI
    assert session.passed_checks == 15 and session.failed_checks == 23
    out = BenchmarkHardeningService(SPEC).batch_execute_selected(db, session.id, asset.id, dict(CREDS), [
        {"check_id": "ESXI-3.8", "parameters": {}}, {"check_id": "ESXI-2.6", "parameters": {"NTP_SERVERS": "10.10.0.5"}},
        {"check_id": "ESXI-5.6", "parameters": {"CONFIRM": "yes"}}, {"check_id": "ESXI-3.1", "parameters": {}}],
        allow_without_auto_revert=True)
    assert out["successful"] == 3 and out["failed"] == 1
    rows = {r.check_number: r.status for r in db.query(AuditResult).filter_by(session_id=session.id)}
    assert rows["ESXI-3.8"] == rows["ESXI-2.6"] == rows["ESXI-5.6"] == CheckStatus.PASS
    assert rows["ESXI-3.1"] == CheckStatus.FAIL


def test_wrong_password_is_reported(ctx):
    db, user, asset, _host = ctx
    with pytest.raises(PermissionError):
        BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, {**CREDS, "ssh_password": "nope"})


def test_integration_and_classification():
    from app.core.target_catalog import target_for_device_type
    from app.modules.benchmark.registry import spec_map
    from app.modules.hardening.harden_all.families import get_family
    from app.modules.scheduling.audit_dispatch import REQUIRED_PARAMS, SUPPORTED_TECHNOLOGIES
    from app.utils.device_classification import family_matches, infer_device_family
    assert spec_map()["esxi"] is SPEC
    t = target_for_device_type("esxi")
    assert t.category == "platforms" and t.icon == "hypervisor" and t.connects_via == "SSH"
    fam = get_family(DeviceType.ESXI)
    assert {f.name for f in fam.credential_fields} == {"ssh_username", "ssh_password", "ssh_port"}
    assert "esxi" in SUPPORTED_TECHNOLOGIES and REQUIRED_PARAMS["esxi"] == {"ssh_username", "ssh_password"}

    def asset(name, os_name, model=None, type_name="Server"):
        return type("A", (), {"manufacturer": None, "os_name": os_name, "os_version": "", "model": model,
                              "asset_name": name, "asset_type": type("T", (), {"type_name": type_name})()})()
    assert infer_device_family(asset("esx01", "VMware ESXi 8.0.2")) == "esxi"
    assert infer_device_family(asset("host7", None, type_name="vSphere host")) == "esxi"
    # A virtual machine on ESXi is not the hypervisor.
    assert infer_device_family(asset("web01", "Ubuntu 24.04", model="VMware Virtual Platform")) == "linux"
    assert not family_matches("linux", "esxi")
