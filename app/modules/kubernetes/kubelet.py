"""The kubelet configuration file, as the fixes edit it and read it back.

kubeadm writes a YAML file of nested blocks (``authentication.anonymous.enabled``,
``authorization.mode``) and top-level scalars (``readOnlyPort``). The node carries
python3 but usually no YAML library, so the editor and the reader walk the file's
block structure by indentation - the structure a YAML parser reads.

The editor sets one key without touching its siblings: a missing block is
created, a key that is already there is replaced in place, and the rest of the
file is left as the kubelet wrote it. Every write keeps the previous file, and
the caller restarts the kubelet and puts it back when the kubelet does not come
up.
"""

EDIT = r'''
import os, shutil, sys
path = sys.argv[1]
pairs = [p.split("=", 1) for p in sys.argv[2:]]

def build(indent, parts, value):
    if len(parts) == 1:
        return [" " * indent + parts[0] + ": " + value]
    out = [" " * indent + parts[0] + ":"]
    for k, part in enumerate(parts[1:]):
        last = k == len(parts) - 2
        out.append(" " * (indent + 2 * (k + 1)) + part + (": " + value if last else ":"))
    return out

def end_of_block(lines, i, indent):
    j = i + 1
    while j < len(lines):
        s = lines[j]
        if not s.strip():
            j += 1
            continue
        if len(s) - len(s.lstrip()) <= indent:
            break
        j += 1
    return j

def put(lines, start, end, indent, parts, value):
    for i in range(start, end):
        s = lines[i]
        if not s.strip() or s.lstrip().startswith("#"):
            continue
        if len(s) - len(s.lstrip()) != indent:
            continue
        if not s.strip().startswith(parts[0] + ":"):
            continue
        rest = s.strip()[len(parts[0]) + 1:].strip()
        if len(parts) == 1:
            lines[i] = " " * indent + parts[0] + ": " + value
        elif rest:
            lines[i:i + 1] = build(indent, parts, value)
        else:
            put(lines, i + 1, end_of_block(lines, i, indent), indent + 2, parts[1:], value)
        return
    at = end
    while at > start and not lines[at - 1].strip():
        at -= 1
    lines[at:at] = build(indent, parts, value)

lines = open(path).read().split("\n")
for key, value in pairs:
    put(lines, 0, len(lines), 0, key.split("."), value)
if not os.path.exists(path + ".ngcorion-orig"):
    shutil.copy2(path, path + ".ngcorion-orig")
shutil.copy2(path, path + ".ngcorion-prev")
with open(path + ".ngcorion-new", "w") as fh:
    fh.write("\n".join(lines))
os.chmod(path + ".ngcorion-new", os.stat(path).st_mode & 0o7777)
os.replace(path + ".ngcorion-new", path)
'''

READ = r'''
import sys
lines = open(sys.argv[1]).read().split("\n")

def end_of_block(i, indent):
    j = i + 1
    while j < len(lines):
        s = lines[j]
        if not s.strip():
            j += 1
            continue
        if len(s) - len(s.lstrip()) <= indent:
            break
        j += 1
    return j

def find(start, end, indent, parts):
    for i in range(start, end):
        s = lines[i]
        if not s.strip() or s.lstrip().startswith("#"):
            continue
        if len(s) - len(s.lstrip()) != indent:
            continue
        if not s.strip().startswith(parts[0] + ":"):
            continue
        rest = s.strip()[len(parts[0]) + 1:].strip()
        if len(parts) == 1:
            return rest
        if rest:
            return None
        return find(i + 1, end_of_block(i, indent), indent + 2, parts[1:])
    return None

bad = 0
for pair in sys.argv[2:]:
    key, expected = pair.split("=", 1)
    value = find(0, len(lines), 0, key.split("."))
    if value is None or value.strip() != expected.strip():
        bad += 1
sys.exit(1 if bad else 0)
'''

# A flag the kubelet reads from its own command line: kubeadm keeps them in
# this file, and a drop-in of the unit may carry more.
FLAGS_FILE = "/var/lib/kubelet/kubeadm-flags.env"

REMOVE_FLAG = r'''
import os, re, shutil, sys
flag = sys.argv[1]
# The flag follows a space in kubeadm-flags.env and may follow the '=' of an
# Environment= line in a unit drop-in; both forms are removed with their value.
# The value stops at a quote, so the closing quote of the assignment survives.
pattern = re.compile(r"(?<![^\s=\"])--" + re.escape(flag) + r"(?:=[^\s\"]+|\s+[^\s\"]+)?\s*")
for path in sys.argv[2:]:
    if not os.path.isfile(path):
        continue
    text = open(path).read()
    new = pattern.sub("", text)
    if new == text:
        continue
    if not os.path.exists(path + ".ngcorion-orig"):
        shutil.copy2(path, path + ".ngcorion-orig")
    with open(path, "w") as fh:
        fh.write(new)
    print("edited " + path)
'''

RESTART = (
    "systemctl daemon-reload; systemctl restart kubelet; sleep 10; "
    "if ! systemctl is-active --quiet kubelet; then cp -p \"$f.ngcorion-prev\" \"$f\"; systemctl restart kubelet; "
    "echo 'the kubelet did not come back with the new setting; the previous configuration was restored' >&2; exit 1; fi"
)


def quote(text: str) -> str:
    """Single-quote for the shell; a single quote in the text ends and resumes."""
    return "'" + text.replace("'", "'\\''") + "'"


def edit(path_expr: str, pairs) -> str:
    """Shell statement that sets keys of the kubelet config file (``("a.b", "c")``)."""
    args = " ".join(quote(f"{k}={v}") for k, v in pairs)
    return (f"f={path_expr}; [ -f \"$f\" ] || {{ echo \"kubelet config file $f not found\" >&2; exit 1; }}; "
            "command -v python3 >/dev/null 2>&1 || { echo 'python3 is needed to edit the kubelet config' >&2; exit 1; }; "
            f"python3 - \"$f\" {args} <<'PY'\n{EDIT.strip()}\nPY\n" + RESTART)


def check(path_expr: str, pairs) -> str:
    """Verify statement for ``edit``: every key reads back, and the kubelet is running."""
    args = " ".join(quote(f"{k}={v}") for k, v in pairs)
    return (f"f={path_expr}; [ -f \"$f\" ] || {{ echo FAIL; exit 0; }}; "
            f"python3 - \"$f\" {args} <<'PY' || {{ echo FAIL; exit 0; }}\n{READ.strip()}\nPY\n"
            "systemctl is-active --quiet kubelet && echo PASS || echo FAIL")


def remove_flag(paths_expr: str, flag: str) -> str:
    """Shell statement that takes ``--flag`` out of the files the kubelet starts with."""
    return (f"command -v python3 >/dev/null 2>&1 || {{ echo 'python3 is needed to edit the kubelet flags' >&2; exit 1; }}; "
            f"python3 - {quote(flag)} {paths_expr} <<'PY'\n{REMOVE_FLAG.strip()}\nPY\n"
            "f=/var/lib/kubelet/kubeadm-flags.env; " + RESTART)
