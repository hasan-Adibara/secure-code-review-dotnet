#!/usr/bin/env python3
# LAB-ONLY: reviews C# and config fixture files you write yourself (in the
# lab). No compilation, no execution of the reviewed code -- this is the
# static-triage half of a .NET secure code review: find the oldest utility
# class, read every trust root it touches.
#
# What it proves: the standing critical classes (BinaryFormatter/NetDataContract
# deserialization, legacy ViewState with static machineKey, crypto shortcuts)
# are greppable with high precision when the review keys on trust roots rather
# than function names. The script walks the fixture, flags sinks, and prints
# each finding with the trust-root question the reviewer must answer.
#
# Expected output shape:
#   [sink  ] fixture/Util.cs:14  BinaryFormatter.Deserialize  trust root:
#            where do the bytes come from? -> CRITICAL if client-supplied
#   [config] fixture/web.config:8  static machineKey -> ViewState forgery if
#            the file ever leaves this machine -> CRITICAL
#   [crypto] fixture/Util.cs:22  MD5 used for password hashing -> replace
#   [summary] 3 files: 3 findings (2 CRITICAL, 1 HIGH), review the trust roots

import os
import re
import sys

SINKS = [
    ("deserialization", re.compile(
        r"(BinaryFormatter|NetDataContractSerializer|LosFormatter)"
        r"[\s\S]{0,120}?\.Deserialize\s*\(")),
    ("viewstate-config", re.compile(
        r"<machineKey[^>]*validationKey=\"[0-9A-Fa-f]+\"")),
    ("crypto-shortcut", re.compile(r"\bMD5\.Create\(\)|\bDES\.Create\(\)")),
    ("sql-concat", re.compile(r'"\s*\+\s*\w+\s*\+\s*"\s*SELECT|SELECT.*"\s*\+')),
]
SEVERITY = {
    "deserialization": "CRITICAL",
    "viewstate-config": "CRITICAL",
    "crypto-shortcut": "HIGH",
    "sql-concat": "HIGH",
}
QUESTION = {
    "deserialization": "where do the bytes come from? -> CRITICAL if client-supplied",
    "viewstate-config": "ViewState forgery if the file ever leaves this machine -> CRITICAL",
    "crypto-shortcut": "replace with a modern primitive",
    "sql-concat": "parameterize the command",
}


def scan_file(path):
    text = open(path, encoding="ascii").read()
    out = []
    for kind, rx in SINKS:
        for m in rx.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            out.append((kind, path, line))
    return out


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "fixture"
    findings = []
    for dirpath, _dirs, names in os.walk(root):
        for name in sorted(names):
            if not name.endswith((".cs", ".config")):
                continue
            findings.extend(scan_file(os.path.join(dirpath, name)))
    counts = {}
    for kind, path, line in findings:
        counts[kind] = counts.get(kind, 0) + 1
        print("[%-16s] %s:%d  %s" % (SEVERITY[kind].lower(), path, line, kind))
        print("   trust root: %s" % QUESTION[kind])
    crit = sum(counts.get(k, 0) for k in ("deserialization",
                                          "viewstate-config"))
    print("[summary] %d finding(s) (%d CRITICAL); review every trust root"
          % (len(findings), crit))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
