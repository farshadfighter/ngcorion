"""Pull each recommendation's title, audit text and remediation text out of a CIS PDF's text dump.

A recommendation starts with a heading line (number + title, with the Automated/Manual
marker sometimes wrapped onto the next line) and is followed by "Profile Applicability:".
Everything is joined into one string per field so a wrapped line does not lose text.
"""
import json, re, sys, pathlib

TAIL = re.compile(r"(\d+(?:\.\d+)+)\s+([A-Z][^\n]{3,200}?)\s*\((Automated|Manual)\)\s*$")
STOP = re.compile(r"^(Profile Applicability|Description|Rationale|Impact|Audit|Remediation|"
                  r"Default Value|References|CIS Controls|Additional Information|Notes?)\s*:", re.I)


def controls(path):
    lines = pathlib.Path(path).read_text(errors="ignore").splitlines()
    anchors = [i for i, l in enumerate(lines) if "Profile Applicability" in l]
    out = []
    for n, a in enumerate(anchors):
        window = " ".join(l.strip() for l in lines[max(0, a - 4):a])
        m = TAIL.search(window)
        if not m:
            continue
        end = anchors[n + 1] if n + 1 < len(anchors) else len(lines)
        body = lines[a + 1:end]
        fields = {"audit": [], "remediation": []}
        field = None
        for line in body:
            s = line.strip()
            mm = STOP.match(s)
            if mm:
                field = mm.group(1).lower()
                continue
            if field in fields and s:
                fields[field].append(s)
        out.append({
            "section": m.group(1),
            "title": m.group(2).strip(),
            "kind": m.group(3),
            "audit": " ".join(fields["audit"])[:1800],
            "remediation": " ".join(fields["remediation"])[:1400],
        })
    return out


if __name__ == "__main__":
    print(json.dumps(controls(sys.argv[1]), indent=1, ensure_ascii=False))
