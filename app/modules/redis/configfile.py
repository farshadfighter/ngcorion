"""A directive in redis.conf: write it, remove it, read it back.

Some settings cannot be changed while the server runs. `rename-command` is read
once at start-up, `loadmodule` decides what code the server contains, and the TLS
files have to exist before the port opens. Those are fixed by editing the
configuration file and restarting, and they are verified by reading the file
back - not by asking the running server, which still holds the old value until
the restart. A setting that is written and not yet applied is a correct fix with
a restart pending; reporting it FAIL would call a good run bad.

A redis.conf line is `name value`, space separated, with `#` starting a comment.
"""

import re

NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
# Paths, quoted empty strings, protocol lists, key patterns: the values redis.conf
# holds. No newline, so a value cannot start a second directive.
VALUE_RE = re.compile(r"""[A-Za-z0-9_./:=,~*+@%\[\]" -]{0,255}""")
PATH_RE = re.compile(r"/[A-Za-z0-9_./-]{1,255}")
PLACEHOLDER_RE = re.compile(r"\{[A-Z][A-Z0-9_]*\}")

# The file the running server was started with is on its command line; the
# packaged default is the fallback. Writing to a guessed path would leave the
# fix in a file nothing reads.
DISCOVER = "$conf"
CONF_FIND = ("F=$(ps -o args= -C redis-server 2>/dev/null | tr ' ' '\\n' | "
             "grep -m1 -E '^/.*\\.conf$'); [ -n \"$F\" ] || F=/etc/redis/redis.conf; ")


def _check(value, pattern, what):
    if PLACEHOLDER_RE.fullmatch(value):
        return value
    if not pattern.fullmatch(value):
        raise ValueError(f"{what} {value!r} cannot be written to redis.conf")
    return value


def _name_pattern(name):
    """Redis option names may be written with `-` or `_`; match both."""
    return "".join("[_-]" if ch in "_-" else re.escape(ch) for ch in name)


def _file(path):
    """A shell fragment that leaves the file in `$F`."""
    if path == DISCOVER:
        return CONF_FIND
    _check(path, PATH_RE, "path")
    return f"F='{path}'; "


def _prepare(path):
    return _file(path) + 'mkdir -p "$(dirname "$F")"; touch "$F"; '


def set_directive(path, name, value):
    _check(name, NAME_RE, "directive")
    _check(value, VALUE_RE, "value")
    return (
        _prepare(path)
        + f"sed -i -E '/^[[:space:]]*{_name_pattern(name)}([[:space:]]|$)/Id' \"$F\"; "
        + f"printf '{name} {value}\\n' >> \"$F\""
    )


def check_directive(path, name, value):
    # The value is held in a shell variable rather than pasted next to the
    # comparison, so a placeholder keeps its case for the renderer to fill.
    _check(name, NAME_RE, "directive")
    _check(value, VALUE_RE, "value")
    return (
        _file(path) + f"E='{value}'; "
        f"V=$(sed -n -E 's/^[[:space:]]*{_name_pattern(name)}[[:space:]]+//Ip' "
        "\"$F\" 2>/dev/null | tail -1 | sed -E 's/[[:space:]]+$//'); "
        "[ \"$V\" = \"$E\" ] && echo PASS || echo FAIL"
    )


def remove_directive(path, name):
    _check(name, NAME_RE, "directive")
    return (
        _file(path) + '[ -f "$F" ] || exit 0; '
        f"sed -i -E '/^[[:space:]]*{_name_pattern(name)}([[:space:]]|$)/Id' \"$F\"; true"
    )


def absent_directive(path, name):
    _check(name, NAME_RE, "directive")
    return (
        _file(path)
        + f"if grep -qE '^[[:space:]]*{_name_pattern(name)}([[:space:]]|$)' \"$F\" 2>/dev/null; "
        "then echo FAIL; else echo PASS; fi"
    )


def set_subdirective(path, name, key, value):
    """A directive that repeats once per key, as `rename-command CONFIG ""` does:
    writing the key again replaces its line instead of adding a second one."""
    _check(name, NAME_RE, "directive")
    _check(key, NAME_RE, "key")
    _check(value, VALUE_RE, "value")
    return (
        _prepare(path)
        + f"sed -i -E '/^[[:space:]]*{_name_pattern(name)}[[:space:]]+{key}"
          "([[:space:]]|$)/Id' \"$F\"; "
        + f"printf '{name} {key} {value}\\n' >> \"$F\""
    )


def check_subdirective(path, name, key, value):
    _check(name, NAME_RE, "directive")
    _check(key, NAME_RE, "key")
    _check(value, VALUE_RE, "value")
    return (
        _file(path) + f"E='{value}'; "
        f"V=$(sed -n -E 's/^[[:space:]]*{_name_pattern(name)}[[:space:]]+{key}[[:space:]]+//Ip' "
        "\"$F\" 2>/dev/null | tail -1 | sed -E 's/[[:space:]]+$//'); "
        "[ \"$V\" = \"$E\" ] && echo PASS || echo FAIL"
    )


def count_directives(path, name, at_least):
    _check(name, NAME_RE, "directive")
    return (
        _file(path)
        + f"N=$(grep -cE '^[[:space:]]*{_name_pattern(name)}([[:space:]]|$)' \"$F\" 2>/dev/null); "
        f"[ \"${{N:-0}}\" -ge {int(at_least)} ] && echo PASS || echo FAIL"
    )
