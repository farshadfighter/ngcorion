"""Extract the control list of one CIS benchmark PDF-to-text dump.

Usage: python3 -I extract_all.py <file.txt> <out.json>

Anchors on "Profile Applicability", reads the control number, title and
(Automated|Manual) marker from the four lines above it, the Level from the
lines below, and the Audit/Remediation fields up to the next anchor.
"""
import json
import re
import sys

TAIL = re.compile(r"(\d+(?:\.\d+)+)\s+([A-Z][^\n]{3,240}?)\s*\((Automated|Manual)\)\s*$")
FIELD = re.compile(r"^(Audit|Remediation|Description|Rationale|Impact|Default Value|"
                   r"References|CIS Controls|Additional Information|Notes?|Profile Applicability)\s*:?",
                   re.I)


def extract(path):
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    anchors = [i for i, line in enumerate(lines) if "Profile Applicability" in line]
    rows = []
    for pos, anchor in enumerate(anchors):
        window = " ".join(lines[max(0, anchor - 4):anchor])
        m = TAIL.search(window)
        if not m:
            continue
        end = anchors[pos + 1] if pos + 1 < len(anchors) else len(lines)
        block = lines[anchor + 1:end]
        level = ""
        for line in block[:12]:
            s = line.strip()
            if not s:
                continue
            if s.lower().startswith(("description", "rationale", "impact", "audit", "remediation")):
                break
            if re.search(r"Level\s*\d", s, re.I):
                level = s
                break
        fields, current = {}, None
        for line in block:
            s = line.strip()
            fm = FIELD.match(s)
            if fm:
                current = fm.group(1).lower()
                fields[current] = s[fm.end():].strip()
                continue
            if current:
                fields[current] += "\n" + line
        rows.append({
            "section": m.group(1),
            "title": m.group(2).strip(),
            "kind": m.group(3),
            "level": "L2" if re.search(r"Level\s*2", level, re.I) else ("L1" if level else ""),
            "audit": fields.get("audit", "").strip(),
            "remediation": fields.get("remediation", "").strip(),
        })
    return rows


if __name__ == "__main__":
    rows = extract(sys.argv[1])
    with open(sys.argv[2], "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=0)
    print(len(rows), "controls ->", sys.argv[2])
    for r in rows:
        print(r["section"], r["level"] or "?", r["kind"][:4], r["title"][:80])
