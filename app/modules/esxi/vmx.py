"""A key in a virtual machine's .vmx file.

The audit reads the .vmx on the datastore, so the fix writes the .vmx. The
value is `KEY = "VALUE"` on its own line, case-insensitive on the key.

A running VM is skipped. ESXi rewrites the .vmx from the VM's in-memory
configuration when the VM powers off, so an edit made while it runs is lost -
and, worse, the audit would read the edited file and report the VM as hardened
while it still runs the old setting. The fix says which VMs it skipped, and the
verification keeps reporting them until they are powered off and the fix is run
again.
"""

import re

KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}")
VALUE_RE = re.compile(r"""[A-Za-z0-9_.:/ -]{0,127}""")

# The VM list the audit reads: id, datastore, path.
_VMS = ("vim-cmd vmsvc/getallvms 2>/dev/null | tail -n +2 | "
        "sed -n 's/^\\([0-9][0-9]*\\) *\\(.*[^ ]\\) *\\[\\([^]]*\\)\\] \\([^ ]*\\.vmx\\).*/\\1|\\3|\\4/p'")

# Every .vmx the fix and the check look at, including a VM that is registered
# on no host anymore.
_FILES = "/vmfs/volumes/*/*/*.vmx /vmfs/volumes/*/*.vmx"


def _check(key, value):
    if not KEY_RE.fullmatch(key):
        raise ValueError(f"invalid .vmx key {key!r}")
    if not VALUE_RE.fullmatch(value):
        raise ValueError(f"value {value!r} cannot be written to a .vmx file")
    return key


def _bre(key: str) -> str:
    """The key as a basic regular expression, with its dots literal."""
    return re.escape(key)


def set_key(key: str, value: str) -> str:
    _check(key, value)
    line = f'{key} = "{value}"'
    return (
        f'line={_sh(line)}; '
        f"for f in {_FILES}; do [ -f \"$f\" ] || continue; "
        f"if grep -qi {_sh('^[[:space:]]*' + _bre(key) + '[[:space:]]*=')} \"$f\"; then "
        f"sed -i {_sh('s|^[[:space:]]*' + _bre(key) + '[[:space:]]*=.*|' + line + '|I')} \"$f\"; "
        f"else printf '%s\\n' \"$line\" >> \"$f\"; fi; done; "
        # A running VM's file is rewritten when it powers off, so the edit is
        # reported rather than made silently and lost.
        "on=''; "
        f"for row in $({_VMS}); do "
        "id=${row%%|*}; rest=${row#*|}; ds=${rest%%|*}; path=${rest#*|}; "
        "vim-cmd vmsvc/power.getstate \"$id\" 2>/dev/null | tail -1 | grep -q 'Powered on' || continue; "
        "on=\"$on $path\"; done; "
        "[ -z \"$on\" ] && echo APPLIED || echo \"APPLIED; powered on, so left for the next power-off:$on\""
    )


def check_key(key: str, value: str) -> str:
    _check(key, value)
    pattern = f'^[[:space:]]*{_bre(key)}[[:space:]]*=[[:space:]]*"{value}"'
    return (
        f"r=PASS; n=0; for f in {_FILES}; do [ -f \"$f\" ] || continue; n=$((n+1)); "
        f"grep -qi {_sh(pattern)} \"$f\" || r=FAIL; done; "
        "[ \"$n\" -gt 0 ] && echo \"$r\" || echo PASS"
    )


def _sh(text: str) -> str:
    """Single-quote for the shell; a single quote in the text ends and resumes."""
    return "'" + text.replace("'", "'\\''") + "'"


# A device family and the .vmx keys that turn it on. The device number differs
# per VM, so the key is matched by family rather than by name.
DEVICES = {
    "pciPassthru": r"pciPassthru[0-9]+",
    "usb": r"(usb|usb_xhci|ehci)",
    "sound": r"(sound|hdaudio)",
    "serial": r"serial[0-9]*",
    "parallel": r"parallel[0-9]*",
    "ide": r"(ide|sata)[0-9]+:[0-9]+",
    "floppy": r"floppy[0-9]*",
}


def set_present_false(family: str) -> str:
    """Switch off every device of one family, whatever number it carries."""
    if family not in DEVICES:
        raise ValueError(f"unknown device family {family!r}")
    pattern = DEVICES[family] + r"\.present[[:space:]]*="
    return (
        f"for f in {_FILES}; do [ -f \"$f\" ] || continue; "
        f"sed -i -E '/^{pattern}/ s/=.*/= \"FALSE\"/' \"$f\"; done; echo APPLIED"
    )


def check_present_false(family: str) -> str:
    """PASS when no device of the family is switched on in any .vmx."""
    if family not in DEVICES:
        raise ValueError(f"unknown device family {family!r}")
    on = DEVICES[family] + r'\.present[[:space:]]*=[[:space:]]*"(TRUE|1|YES)"'
    return (
        f"r=PASS; for f in {_FILES}; do [ -f \"$f\" ] || continue; "
        f"grep -qiE {_sh('^' + on)} \"$f\" && r=FAIL; done; echo $r"
    )


# A disk's mode is per disk: scsi0:0.mode, scsi1:2.mode, ... The number differs
# per VM, so the line is matched by its shape, not by a key the caller names.
_NONPERSISTENT = r'^[[:space:]]*scsi[0-9]+:[0-9]+\.mode[[:space:]]*=[[:space:]]*"nonpersistent"'


def set_disks_persistent() -> str:
    """Turn every nonpersistent disk of every VM into a persistent one.

    A guest that was started with a nonpersistent disk loses everything it
    wrote when it powers off; the disk stays as it was at power-on. That is
    sometimes deliberate (a demo, a test rig), which is why the fix has to be
    asked for.
    """
    return (
        f"n=0; for f in {_FILES}; do [ -f \"$f\" ] || continue; "
        f"c=$(grep -ciE {_sh(_NONPERSISTENT)} \"$f\"); [ \"$c\" -gt 0 ] || continue; "
        f"sed -i -E {_sh(_NONPERSISTENT + ' s/\"nonpersistent\"/\"persistent\"/I')} \"$f\"; "
        "n=$((n+c)); done; "
        "on=''; "
        f"for row in $({_VMS}); do "
        "id=${row%%|*}; rest=${row#*|}; ds=${rest%%|*}; path=${rest#*|}; "
        f"grep -qiE {_sh(_NONPERSISTENT)} \"/vmfs/volumes/$ds/$path\" 2>/dev/null || continue; "
        "vim-cmd vmsvc/power.getstate \"$id\" 2>/dev/null | tail -1 | grep -q 'Powered on' || continue; "
        "on=\"$on $path\"; done; "
        "echo \"APPLIED $n disk(s); powered on, so left for the next power-off:$on\""
    )


def check_disks_persistent() -> str:
    return (
        f"r=PASS; for f in {_FILES}; do [ -f \"$f\" ] || continue; "
        f"grep -qiE {_sh(_NONPERSISTENT)} \"$f\" && r=FAIL; done; echo $r"
    )
