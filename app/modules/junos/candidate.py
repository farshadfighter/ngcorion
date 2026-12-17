"""Exclusive Junos transactions and guarded rollback to a run's baseline."""

import re
from contextlib import contextmanager

from .collect import rejected

_ROW = re.compile(r"(?m)^\s*(\d+)\s+(\d{4}-\d{2}-\d{2}\s+\d\d:\d\d:\d\d[^\n]*)$")
_PENDING = re.compile(r"confirm(?:ed)?\s+rollback|rollback\s+in\s+\d|commit confirmed", re.I)
_ERROR_PATTERN = r"(?im)^\s*(?:error:|fatal:|syntax error|unknown command|permission denied)"


def history(cli, *, config_mode=False):
    out = cli.send_command(("run " if config_mode else "") + "show system commit",
                           read_timeout=90, cmd_verify=False) or ""
    if rejected(out) or _PENDING.search(out):
        raise RuntimeError("Junos commit history is unavailable or a confirmed commit is pending")
    rows = list(_ROW.finditer(out))
    if not rows or [int(row[1]) for row in rows] != list(range(len(rows))):
        raise RuntimeError("Junos did not return recognizable commit history")
    return [(row[2].strip(), out[row.end():rows[i + 1].start() if i + 1 < len(rows) else len(out)].strip())
            for i, row in enumerate(rows)]


def rollback_index(rows, baseline, tag):
    matches = [i for i, row in enumerate(rows) if row == baseline]
    if len(matches) != 1 or any(comment != tag for _, comment in rows[:matches[0]]):
        raise RuntimeError("Junos commit history changed outside this run or the baseline is no longer available")
    return matches[0]


@contextmanager
def _exclusive(cli):
    dirty = False
    try:
        entered = cli.config_mode(config_command="configure exclusive")
        if rejected(entered) or not re.search(r"(?im)^\s*entering configuration mode\b", entered or ""):
            raise RuntimeError("Junos did not acknowledge exclusive configuration mode")
        if not cli.check_config_mode():
            raise RuntimeError("Junos is not in configuration mode")
        comparison = cli.send_command("show | compare", read_timeout=90, cmd_verify=False)
        if comparison is None or comparison.strip():
            raise RuntimeError("Junos candidate is not clean")
        dirty = True
        yield
    except Exception:
        if dirty:
            try:
                cli.send_command("rollback 0", read_timeout=90, cmd_verify=False)
            except Exception:
                pass
        raise
    finally:
        if cli.check_config_mode():
            cli.exit_config_mode()


def _commit(cli, tag):
    output = cli.commit(comment=tag, read_timeout=180)
    if rejected(output) or not re.search(r"(?im)^\s*commit complete\s*$", output or ""):
        raise RuntimeError("Junos did not confirm the commit")


def _stage(cli, lines):
    output = cli.send_config_set(lines, enter_config_mode=False, exit_config_mode=False,
                                 read_timeout=180, error_pattern=_ERROR_PATTERN)
    if output is None or rejected(output) or re.search(r"(?im)^\s*warning:.*(?:not found|does not exist)", output):
        raise RuntimeError("Junos rejected the candidate configuration")


def apply_candidate(cli, block, baseline, tag):
    from .hardening import FIXES

    if block not in FIXES.values() or not baseline or not tag:
        raise RuntimeError("Junos requires an approved fix and an armed rollback baseline")
    try:
        with _exclusive(cli):
            rollback_index(history(cli, config_mode=True), baseline, tag)
            _stage(cli, [block])
            _commit(cli, tag)
    except Exception as exc:
        raise RuntimeError("Junos candidate configuration or commit failed") from exc
    return "Junos configuration committed"


def revert_candidate(cli, baseline, tag):
    with _exclusive(cli):
        index = rollback_index(history(cli, config_mode=True), baseline, tag)
        if index:
            _stage(cli, [f"rollback {index}"])
            _commit(cli, f"rollback-{tag}")
