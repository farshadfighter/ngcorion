"""A start-up setting in an option file: write it, remove it, read it back.

MySQL, MariaDB and PostgreSQL all take some settings only at start-up. The fix for
one of those is a line in an option file, so it is verified by reading that line
back, not by asking the running server: a setting that is written and not yet
applied is a correct fix with a restart pending, and reporting it FAIL would call
a good run bad. The template that uses it sets `requires_restart` and says so.

The file list each module passes is the same list its own collect step reads, so a
fix removes the key from exactly the files the audit saw it in.

The server treats `-` and `_` in an option name as the same character and ignores
case, so every pattern here matches both separators and either case. A value may
still be a `{PARAM}` placeholder when the statement is built: it is substituted,
and validated, before the run reaches the shell.
"""

import re

NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
VALUE_RE = re.compile(r"[A-Za-z0-9_./:=+@%~,-]{0,255}")
PATH_RE = re.compile(r"/[A-Za-z0-9_./-]{1,255}")
PLACEHOLDER_RE = re.compile(r"\{[A-Z][A-Z0-9_]*\}")


def _check(value: str, pattern, what: str) -> str:
    if PLACEHOLDER_RE.fullmatch(value):
        return value
    if not pattern.fullmatch(value):
        raise ValueError(f"{what} {value!r} cannot be written to an option file")
    return value


def _name_pattern(name: str) -> str:
    """The option name as a regular expression: `-` and `_` are the same to the
    server, and its option parser does not care about case."""
    return "".join("[_-]" if ch in "_-" else re.escape(ch) for ch in name)


def set_option(path: str, name: str, value: str, section: str = "mysqld") -> str:
    """Make `name = value` the last word on that key in `path`.

    The key is dropped from the file first, so a second run replaces the line
    instead of appending a duplicate that a later reader would have to pick from.
    """
    _check(path, PATH_RE, "path")
    _check(name, NAME_RE, "option")
    _check(value, VALUE_RE, "value")
    _check(section, NAME_RE, "section")
    directory = path.rsplit("/", 1)[0]
    return (
        f"mkdir -p '{directory}'; F='{path}'; touch \"$F\"; "
        f"sed -i -E '/^[[:space:]]*{_name_pattern(name)}[[:space:]]*=/Id' \"$F\"; "
        f"grep -qiE '^[[:space:]]*\\[{section}\\]' \"$F\" || printf '[{section}]\\n' >> \"$F\"; "
        f"printf '{name} = {value}\\n' >> \"$F\""
    )


def check_option(path: str, name: str, value: str) -> str:
    """Print PASS when the file's last value for the key is `value`."""
    _check(path, PATH_RE, "path")
    _check(name, NAME_RE, "option")
    _check(value, VALUE_RE, "value")
    return (
        f"F='{path}'; E=$(printf '%s' '{value}' | tr '[:upper:]' '[:lower:]'); "
        f"V=$(sed -n -E 's/^[[:space:]]*{_name_pattern(name)}[[:space:]]*=[[:space:]]*//Ip' "
        f"\"$F\" 2>/dev/null | tail -1 | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]'); "
        "[ \"$V\" = \"$E\" ] && echo PASS || echo FAIL"
    )


def remove_option(files: str, name: str) -> str:
    """Delete every line that sets `name` (bare, `= value`, or the `loose-` form)
    from each of the option files in `files`, and leave the files otherwise alone."""
    _check(name, NAME_RE, "option")
    return (
        f"for F in {files}; do [ -f \"$F\" ] || continue; "
        f"sed -i -E '/^[[:space:]]*(loose-)?{_name_pattern(name)}"
        "([[:space:]]*=|[[:space:]]*$)/Id' \"$F\"; done; true"
    )


def absent_option(files: str, name: str) -> str:
    """Print PASS when no option file in `files` sets `name` any more."""
    _check(name, NAME_RE, "option")
    return (
        f"if grep -qE '^[[:space:]]*(loose-)?{_name_pattern(name)}"
        f"([[:space:]]*=|[[:space:]]*$)' {files} 2>/dev/null; "
        "then echo FAIL; else echo PASS; fi"
    )
