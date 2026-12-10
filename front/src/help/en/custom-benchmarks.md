# Organisation benchmarks

A national or sector requirement often asks for checks the standard benchmark does not carry. Here the organisation writes them itself: a **benchmark** belongs to one device family and holds **checks**, and each check is one regular expression over one section the audit already collects. They are scored, filtered by level and reported next to the standard checks, exactly like a CIS or STIG control.

## Create a benchmark

1. Click "New benchmark".
2. **Name** it after the requirement it comes from (e.g. "National firewall baseline"), and write the **version** if the requirement has one.
3. Pick the **device family** the checks belong to - the audit's own device type, such as `linux` or `windows_server`. A benchmark applies to that family only.
4. "Create". The benchmark appears with no checks yet.

## Add a check

1. Under the benchmark, fill the "Add check" form.
2. **Check id** is yours to choose: letters, digits, dot, dash and underscore (e.g. `ORG-1.2`). It appears in the report and in the remediation list.
3. **Title** is the sentence the operator reads in the report.
4. **Section (collected)** is the section of the audit dump the pattern is searched in - an upper-case token such as `SSHD`, `K8S_RBAC`, `SERVICES`. The section must be one that family's module already collects; a section that was not collected is reported as **not evaluated**, never as compliant.
5. **Pattern (regular expression)** is searched inside that section, case-insensitively and line by line.
6. **Compliant when** is either "pattern present" or "pattern absent" - the two judgments that cover a national requirement without writing code.
7. **Severity / level** decide where the check sits in the score and in the level filter, as for a standard control.
8. "Add check".

## Example

A requirement says the SSH banner must name the organisation. The Linux module already collects `SSHD`:

- Check id: `ORG-2.1` · Title: "The SSH banner names the organisation"
- Section: `SSHD` · Pattern: `^Banner /etc/issue\.net$` · Compliant when: pattern present
- Severity: medium · Level: L1

A second requirement forbids empty passwords, so its check is the same shape with "pattern absent" over the pattern that would find one.

## Active or inactive

A benchmark can be switched off instead of deleted. An inactive benchmark adds no rules to a new audit; the audits already run keep their results. Deleting a benchmark deletes its checks with it, and asks first.

## How a check is scored

- It becomes a normal rule of that family, so it counts in the session score, in the level filter and in the report like any standard control.
- Its evidence is the matching line of the collected section, so the operator sees what the pattern found.
- It has **no automatic fix**: a custom check is audit-only, and remediation stays with the operator.
- A pattern that is not a valid regular expression is refused when it is saved, not at audit time.

## Who does what?

| Action | Who |
|---|---|
| View the benchmarks | Audit "read" permission |
| Create, change, deactivate or delete a benchmark or a check | Audit "write" permission |

## Take care

> Write the section name exactly as the module collects it. A wrong name is not an error at save time - the check simply reports "not evaluated" in every audit, which looks like a gap in the device rather than a mistake in the check.

- Keep one benchmark per requirement, so that a change to the requirement is one edit and its history stays readable.
- Prefer a narrow pattern over a broad one: a pattern that matches too much marks a non-compliant device compliant.

## Common problems

| Situation | Cause |
|---|---|
| Every result says "not evaluated" | The section name is not one the module collects, or the device did not answer that part of the audit. |
| A check is missing from the report | Its benchmark is inactive, or its level is filtered out in the audit form. |
| "The pattern is not a valid regular expression" | The pattern does not compile; the message from the engine names the position. |
| "The section name must be an upper-case token" | The section name has lower-case letters, spaces or a dash. |

## Read more

- [Auditing](/audit) (where the checks are scored)
- [Benchmark policy](/remediation/policy) (for a standard control the organisation does not need)
