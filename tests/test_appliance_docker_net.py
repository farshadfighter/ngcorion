"""
Docker's internal address range on the appliance (appliance/ngcorion_appliance/dockernet.py).

Docker's defaults (docker0 172.17.0.0/16, the "app" network 172.18.0.0/16) swallowed the traffic to
company devices in those ranges: a discovery scan of 172.18.x.x found no open port and a WinRM audit
could not connect. The appliance gives Docker its own block (100.127.248.0/21) before Docker starts,
makes NGCorion's network again when it lies outside it, and lets the console choose another block.

Nothing here touches the machine: System gets a temporary root and a recording runner.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "appliance"))

from ngcorion_appliance import console as menu  # noqa: E402
from ngcorion_appliance import dockernet  # noqa: E402
from ngcorion_appliance.__main__ import main  # noqa: E402
from ngcorion_appliance.system import COMPOSE, System  # noqa: E402
from ngcorion_appliance.update import allowed  # noqa: E402

UNITS = ROOT / "appliance/rootfs/etc/systemd/system"


class Docker:
    """Stands in for subprocess.run: a Docker whose networks have the given subnets."""

    def __init__(self, app=("172.18.0.0/16",), bridge=("172.17.0.0/16",)):
        self.app, self.bridge = list(app), list(bridge)
        self.calls = []

    def __call__(self, args, input=None, capture_output=True, text=True, timeout=None):
        self.calls.append(list(args))
        if args[:3] == ["docker", "network", "inspect"]:
            subnets = self.app if args[3] == "app" else self.bridge
            if not subnets:
                return subprocess.CompletedProcess(args, 1, "", "Error: No such network")
            return subprocess.CompletedProcess(args, 0, " ".join(subnets) + " \n", "")
        if args[:3] == ["ip", "-4", "-j"]:
            return subprocess.CompletedProcess(args, 0, '[{"ifname":"ens192","addr_info":'
                                               '[{"local":"172.18.4.20","prefixlen":24}]}]', "")
        if args[:2] == ["docker", "inspect"]:
            return subprocess.CompletedProcess(args, 0, "healthy\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")


@pytest.fixture
def machine(tmp_path):
    docker = Docker()
    return System(root=str(tmp_path), runner=docker), docker, tmp_path


# ==================== the block ====================

def test_default_block_and_what_docker_is_told():
    assert dockernet.DEFAULT_BLOCK == "100.127.248.0/21"
    assert dockernet.plan(dockernet.DEFAULT_BLOCK) == {
        "bip": "100.127.248.1/24",
        "default-address-pools": [{"base": "100.127.249.0/24", "size": 24},
                                  {"base": "100.127.250.0/23", "size": 24},
                                  {"base": "100.127.252.0/22", "size": 24}],
    }


@pytest.mark.parametrize("block", ["100.127.248.0/21", "10.250.0.0/16", "192.168.240.0/21", "100.64.0.0/22", "100.127.248.0/21"])
def test_good_blocks(block):
    assert dockernet.validate_block(block) == block


@pytest.mark.parametrize("bad,why", [
    ("100.127.250.1/22", "first of the block"),           # not the network address
    ("8.8.8.0/22", "public"),
    ("10.0.0.0/8", "between /16 and /22"),
    ("10.1.1.0/24", "between /16 and /22"),
    ("fd00::/64", "IPv4"),
    ("nonsense", "network such as"),
])
def test_bad_blocks_are_explained(bad, why):
    with pytest.raises(ValueError, match=why):
        dockernet.validate_block(bad)


def test_a_block_on_the_appliances_own_network_is_refused():
    with pytest.raises(ValueError, match="own network"):
        dockernet.validate_block("192.168.8.0/21", ["192.168.10.20/24"])


# ==================== before Docker starts ====================

def test_daemon_json_is_written_and_other_settings_kept(machine):
    system, _, root = machine
    (root / "etc/docker").mkdir(parents=True)
    (root / "etc/docker/daemon.json").write_text('{"log-driver": "local", "bip": "172.17.0.1/16"}')
    assert dockernet.ensure_daemon_config(system) is True
    config = json.loads((root / "etc/docker/daemon.json").read_text())
    assert config["log-driver"] == "local"
    assert config["bip"] == "100.127.248.1/24"
    assert config["default-address-pools"][0] == {"base": "100.127.249.0/24", "size": 24}
    assert dockernet.ensure_daemon_config(system) is False          # nothing to change the next time


def test_a_broken_daemon_json_is_replaced(machine):
    system, _, root = machine
    (root / "etc/docker").mkdir(parents=True)
    (root / "etc/docker/daemon.json").write_text("{not json")
    assert dockernet.ensure_daemon_config(system) is True
    assert json.loads((root / "etc/docker/daemon.json").read_text())["bip"] == "100.127.248.1/24"


def test_the_chosen_block_is_used_and_a_damaged_setting_falls_back(machine):
    system, _, root = machine
    (root / "etc/ngcorion").mkdir(parents=True)
    (root / "etc/ngcorion/docker-network").write_text("10.250.0.0/16\n")
    assert dockernet.current_block(system) == "10.250.0.0/16"
    dockernet.ensure_daemon_config(system)
    assert json.loads((root / "etc/docker/daemon.json").read_text())["bip"] == "10.250.0.1/24"
    (root / "etc/ngcorion/docker-network").write_text("8.8.8.0/22\n")
    assert dockernet.current_block(system) == dockernet.DEFAULT_BLOCK


# ==================== before NGCorion starts ====================

def test_a_network_from_before_is_made_again(machine):
    system, docker, _ = machine                       # app on 172.18.0.0/16 (updated from 2.5.0)
    done = dockernet.recreate_if_outside(system)
    assert "172.18.0.0/16" in done and "100.127.248.0/21" in done
    assert COMPOSE + ["down", "--remove-orphans"] in docker.calls
    assert ["docker", "network", "rm", "app"] in docker.calls


def test_a_network_inside_the_block_is_left_alone(tmp_path):
    docker = Docker(app=["100.127.249.0/24"])
    assert dockernet.recreate_if_outside(System(root=str(tmp_path), runner=docker)) is None
    assert not any("down" in c for c in docker.calls)


def test_no_network_yet_is_left_alone(tmp_path):
    docker = Docker(app=[])
    assert dockernet.recreate_if_outside(System(root=str(tmp_path), runner=docker)) is None


def test_the_boot_commands_never_fail_a_start(machine, monkeypatch, capsys):
    system, _, root = machine
    monkeypatch.setattr("ngcorion_appliance.__main__.System", lambda: system)
    assert main(["docker-net"]) == 0
    assert json.loads((root / "etc/docker/daemon.json").read_text())["bip"] == "100.127.248.1/24"
    assert main(["docker-net-check"]) == 0
    assert "made again inside" in capsys.readouterr().out

    def broken():
        raise OSError("read-only file system")
    monkeypatch.setattr(dockernet, "ensure_daemon_config", lambda s: broken())
    assert main(["docker-net"]) == 0                   # reported, the start goes on


# ==================== the console ====================

def test_console_changes_the_block(machine):
    system, docker, root = machine
    from tests.test_appliance import Scripted
    console = Scripted(["10.250.0.0/16", "y"])
    menu._docker_net(console, system)
    assert (root / "etc/ngcorion/docker-network").read_text().strip() == "10.250.0.0/16"
    assert json.loads((root / "etc/docker/daemon.json").read_text())["bip"] == "10.250.0.1/24"
    order = [c for c in docker.calls if c[0] == "systemctl"]
    assert order == [["systemctl", "stop", "ngcorion.service"], ["systemctl", "restart", "docker.service"],
                     ["systemctl", "start", "ngcorion.service"]]
    assert any("172.17.0.0/16" in line for line in console.output)        # what it was is shown


def test_console_refuses_a_block_on_the_appliances_network_and_keeps_the_old(machine):
    system, docker, root = machine
    from tests.test_appliance import Scripted
    console = Scripted(["172.18.0.0/16", ""])                    # the appliance itself is 172.18.4.20
    menu._docker_net(console, system)
    assert any("own network" in line for line in console.output)
    assert not (root / "etc/ngcorion/docker-network").exists()
    assert not any(c[0] == "systemctl" for c in docker.calls)


def test_console_menu_offers_it_on_tty_and_over_ssh(machine):
    system = machine[0]
    for ssh in (False, True):
        assert ("Docker's internal address range", menu._docker_net) in menu.menu_items(system, ssh=ssh)


# ==================== systemd and the update package ====================

def test_the_unit_runs_before_docker_and_ngcorion_pulls_it_in():
    unit = (UNITS / "ngcorion-docker-net.service").read_text()
    assert re.search(r"^Before=.*docker\.service", unit, re.M)
    assert "ngcorion_appliance docker-net" in unit
    assert re.search(r"^RequiredBy=docker\.service", unit, re.M)
    ngc = (UNITS / "ngcorion.service").read_text()
    # an appliance updated from 2.5.0 never enabled the new unit: ngcorion.service brings it along
    assert re.search(r"^Wants=.*ngcorion-docker-net\.service", ngc, re.M)
    pre = [line for line in ngc.splitlines() if line.startswith("ExecStartPre=")]
    assert pre and pre[0].startswith("ExecStartPre=-") and "docker-net-check" in pre[0]


def test_an_update_package_may_carry_the_new_unit():
    assert allowed("rootfs/etc/systemd/system/ngcorion-docker-net.service") == "rootfs"
    assert allowed("rootfs/etc/systemd/system/ngcorion.service") == "rootfs"
    assert allowed("appliance/ngcorion_appliance/dockernet.py") == "opt"
    assert allowed("rootfs/etc/docker/daemon.json") is None      # written by the appliance, never a package


def test_a_new_appliance_is_built_on_the_block():
    script = (ROOT / "appliance/provision/20-ngcorion.sh").read_text()
    net = script.index("ngcorion_appliance docker-net")
    assert net < script.index("docker load")               # before any network or container exists
    assert "ngcorion-docker-net.service" in script.split("systemctl enable", 1)[1]
