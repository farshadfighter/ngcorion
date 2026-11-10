"""
Entry point on the appliance (ngcorion-console.service runs it on tty1).

    python3 -m ngcorion_appliance console
    python3 -m ngcorion_appliance growdisk    (ngcorion-growdisk.service, at every boot)
    python3 -m ngcorion_appliance ssh-console (the SSH session: sshd ForceCommand, via sudo)
    python3 -m ngcorion_appliance updater     (ngcorion-updater.service: installs software updates)

On a machine that is not configured yet it first looks for vCenter OVF
properties and, when they are complete, configures itself unattended;
otherwise the first-start questions are asked. Then the console menu.
"""
import os
import sys

from . import console, ovf, wizard
from .system import CommandFailed, System


def first_boot(con: wizard.Console, system: System) -> None:
    document = ovf.read_environment()
    props = ovf.parse(document) if document else {}
    if ovf.complete(props):
        con.say("Configuring from the OVF properties set in vCenter...")
        try:
            nics = system.interfaces() or ["eth0"]
            settings, password = ovf.to_settings(props, nics[0])
            wizard.apply(system, settings, password, say=con.say)
            con.say("Configured from the OVF properties.")
            return
        except (CommandFailed, ValueError) as exc:
            con.say(f"  ! The OVF properties could not be applied: {exc}")
            con.say("  Continuing with the questions on this console.\n")
    while not wizard.run(con, system):
        if not con.confirm("Run the first-start setup again?"):
            return


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    command = args[0] if args else "console"
    if command == "growdisk":
        try:
            print(System().grow_disk())
        except CommandFailed as exc:
            print(f"The disk could not be grown: {exc}", file=sys.stderr)
            return 1
        return 0
    if command == "updater":
        from .update import Updater
        Updater().run_forever()
        return 0
    if command == "ssh-console":
        # SSH_CONNECTION ("client port server port") is kept by sudo for this command only
        # (/etc/sudoers.d/ngcorion-ssh); it only labels the log lines.
        client = (os.environ.get("SSH_CONNECTION") or "").split(" ")[0]
        console.run_ssh(wizard.Console(), System(), client)
        return 0
    if command != "console":
        print("usage: python3 -m ngcorion_appliance console|growdisk|ssh-console|updater", file=sys.stderr)
        return 2
    con, system = wizard.Console(), System()
    if not system.configured():
        try:
            first_boot(con, system)
        except (KeyboardInterrupt, EOFError):
            con.say("")
    console.run(con, system)
    return 0


if __name__ == "__main__":
    sys.exit(main())
