"""The .vmx primitive: write a key, switch a device off, read it back.

The audit reads the .vmx file on the datastore, so the fix writes that file and
the verification reads the same one. The scripts are run for real against a
temporary file - the point is the shell, not the string.
"""
import subprocess

import pytest

from app.modules.esxi import vmx


def _run(script: str, root) -> str:
    # The module looks at the datastore; the test points the same glob at a
    # temporary directory laid out like one.
    result = subprocess.run(["bash", "-c", script.replace(vmx._FILES, f"{root}/*/*.vmx")],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def _vmx(tmp_path, name="vm01", text=""):
    path = tmp_path / name / f"{name}.vmx"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_a_missing_key_is_appended_quoted(tmp_path):
    path = _vmx(tmp_path)
    _run(vmx.set_key("isolation.tools.copy.disable", "TRUE"), tmp_path)
    assert 'isolation.tools.copy.disable = "TRUE"' in path.read_text()
    assert _run(vmx.check_key("isolation.tools.copy.disable", "TRUE"), tmp_path) == "PASS"


def test_an_existing_key_is_replaced_not_duplicated(tmp_path):
    path = _vmx(tmp_path, text='isolation.tools.copy.disable = "FALSE"\nmemSize = "4096"\n')
    _run(vmx.set_key("isolation.tools.copy.disable", "TRUE"), tmp_path)
    text = path.read_text()
    assert text.count("isolation.tools.copy.disable") == 1
    assert "memSize" in text


def test_a_wrong_value_reads_back_as_fail(tmp_path):
    _vmx(tmp_path, text='log.keepOld = "20"\n')
    assert _run(vmx.check_key("log.keepOld", "10"), tmp_path) == "FAIL"


def test_the_key_is_matched_without_regard_to_case(tmp_path):
    path = _vmx(tmp_path, text='MKS.ENABLE3D = "TRUE"\n')
    _run(vmx.set_key("mks.enable3d", "FALSE"), tmp_path)
    assert path.read_text().lower().count("mks.enable3d") == 1
    assert _run(vmx.check_key("mks.enable3d", "FALSE"), tmp_path) == "PASS"


def test_every_device_of_a_family_is_switched_off(tmp_path):
    path = _vmx(tmp_path, text='usb.present = "TRUE"\nusb_xhci.present = "TRUE"\nehci.present = "FALSE"\n'
                               'memSize = "4096"\n')
    _run(vmx.set_present_false("usb"), tmp_path)
    text = path.read_text()
    assert text.count('= "TRUE"') == 0
    assert 'ehci.present = "FALSE"' in text
    assert "memSize" in text
    assert _run(vmx.check_present_false("usb"), tmp_path) == "PASS"


def test_a_device_that_is_still_on_reads_back_as_fail(tmp_path):
    _vmx(tmp_path, text='serial0.present = "TRUE"\n')
    assert _run(vmx.check_present_false("serial"), tmp_path) == "FAIL"


def test_a_numbered_cd_drive_is_matched_by_family(tmp_path):
    path = _vmx(tmp_path, text='ide1:0.present = "TRUE"\nsata0:1.present = "TRUE"\n')
    _run(vmx.set_present_false("ide"), tmp_path)
    assert _run(vmx.check_present_false("ide"), tmp_path) == "PASS"
    assert path.read_text().count('"FALSE"') == 2


def test_an_unknown_device_family_is_refused():
    with pytest.raises(ValueError):
        vmx.set_present_false("floppy; rm -rf /")


def test_a_value_that_would_break_out_of_the_line_is_refused():
    with pytest.raises(ValueError):
        vmx.set_key("isolation.tools.copy.disable", 'TRUE"\nfoo = "bar')


def test_a_running_vm_is_reported_not_silently_written(tmp_path):
    """ESXi rewrites a running VM's .vmx on power-off, so the fix says which VMs it
    could not reach instead of reporting a clean run."""
    script = vmx.set_key("isolation.tools.copy.disable", "TRUE")
    assert "Powered on" in script
    assert "left for the next power-off" in script
