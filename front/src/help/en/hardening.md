# Run hardening

**Applies secure settings on the device**, with a command preview, a backup before the change and verification after it. Run it only with the organisation's change approval (e.g. an approved change request).

## Two ways

| Option | When |
|---|---|
| Fix all section | An asset not audited yet: first an audit, then hardening of every CIS benchmark section |
| Fix Unsuccessful section | An audited asset: the failed controls of that audit (the usual way) |

## Steps (Fix Unsuccessful section)

1. "Fix Unsuccessful section" → "Next" → the asset's audit session.
2. **Review:** tick the controls to fix. Controls with no automatic fix (e.g. settings only possible through GPO) are left out.
3. **Parameters:** give a value to controls that "Needs parameters" (password length, syslog server address …). A blank optional field means the CIS default.
4. **Credentials:** used for this run only, never stored.
5. Write **why** the change is being applied and pick the **undo window** (10 minutes by
   default). The configuration is always saved first; there is no option to skip it.
6. **"Preview Commands":** the exact commands, without connecting or changing anything. Read them.
7. **"Apply Hardening"**.

## Result

| Result | Meaning |
|---|---|
| Fixed | The commands ran without error **and** verification confirmed the change |
| Failed | A command failed or verification did not see the change; read the output |
| Skipped | Could not be fixed automatically, or was not selected |

After hardening, **audit the asset again**.

## Automatic rollback

Every run happens inside a dead-man switch, in a fixed order that cannot be skipped:

1. The current configuration is saved.
2. The device's own rollback is armed.
3. The changes are applied but **not saved on the device**.
4. The session is dropped and reopened, to prove the access is still there.
5. Only then are the changes saved and the timer released.

If the fresh session cannot be made, or the run stops with an error, the device goes back to its
previous configuration **by itself**. When several checks run together and only one fails
verification, the verified fixes stay and that one is recorded as failed. A change that closes SSH or the management access is
therefore taken back without anyone having to reach the device.

| Family | Automatic rollback |
|---|---|
| Cisco IOS | `configure terminal revert timer` (needs the `archive` feature on the device) |
| FortiGate | `cfg-save revert` |
| Linux, Apache, MongoDB | a timer on the host that restores the files; it survives the SSH session ending |
| Windows Server | the `secedit` file is kept on the host and a detached process restores the security policy after the window |
| nginx | the same host timer, over `/etc/nginx`; checked with `nginx -t` before the reload |
| SQL Server | the `sp_configure` values are captured before the change and replayed on failure. **Note:** SQL Server has no timer of its own, so this is a revert on failure, not a dead-man switch |
| IIS | **no** — its changes are `appcmd` and registry settings, which the policy snapshot does not cover |
| ESXi and the other benchmark families (Active Directory, DHCP, DNS, Docker, Kubernetes, MySQL, Sophos) | not yet |

> **The rule:** a family without a rollback does not run unless the operator ticks "I understand
> and want to run it". This is a default, not a list of exceptions: a family that gains a guard is
> allowed automatically.

> If `archive` is not configured on a switch or router, IOS cannot roll back on its own and the
> run stops. Configure `archive` and `path` on the device to enable it.

## Reverted runs

A run that did not go back succeeded; a run that did appears in the list as "Reverted", with the
reason. Look into every "Reverted" run: it usually means the change touched management access.

> The dead-man switch runs on the device's own operating system. A power failure or a system that
> does not boot defeats it; for that case only the console, iLO/iDRAC or a virtual-machine
> snapshot helps.


## Example

`fw-edge`, the control locking the admin account after failed sign-ins. Parameters: threshold `3` and duration `60` seconds. Preview:

```
config system global
 set admin-lockout-threshold 3
 set admin-lockout-duration 60
end
```

## Take care

> Some settings (restricting SSH, sign-in policies) can cut your or NGCorion's access. Read the preview with that in mind and keep another way in (a console). On vital devices, run controls one at a time or in small groups, not "Harden All Failed Checks". For ESXi, the SSH service must be on during the run.

## Common problems

| Situation | Fix |
|---|---|
| Everything "Failed" | Check the credentials or the sudo/enable access |
| SSH access lost after the fix | Sign in from a console; if you took a backup, restore it from [Device Backups](/backup) |
| The next audit still shows a failure | Read the command output; some changes need a service restart |

## Read more

- [Hardening overview](/hardening/overview) · [Device Backups](/backup)
- User guide, section 8 · Training course, lesson 6
