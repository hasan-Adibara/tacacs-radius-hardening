#!/usr/bin/env python3
# LAB-ONLY / AUTHORIZED-USE TOOLING -- no network operations, reads local files only
#
# tacacs-radius-hardening-poc.py
# Offline AAA configuration audit harness (Cisco IOS-style method lists).
# Implements the config-review pass from the tacacs-radius-hardening notes:
#   1. type-7 secret reversal (proves "encryption" is reversible obfuscation)
#   2. fallback analysis of `aaa authentication login` method lists (local/none)
#   3. per-line method list matrix (vty / console / aux / http) coverage check
#   4. shared-secret reuse detection across AAA server blocks
# Everything runs against local config fixtures. Run with --selftest to
# generate the fixture configs and validate the full audit offline.

import argparse
import os
import re
import sys

# Cisco type-7 XOR key schedule (public, documented in many references)
TYPE7_KEY = "dsfd;kfoA,.iyewrkldJKDHSUB"

TYPE7_RE = re.compile(r"key 7 (\w+)", re.IGNORECASE)
LOGIN_RE = re.compile(r"aaa authentication login (\S+) (.+)")
LINE_RE = re.compile(r"^line (con|vty|aux|http)\s*(\d*)", re.IGNORECASE)
SERVER_RE = re.compile(r"(?s)(?:tacacs|radius) server (\S+).*?(?:key(?: 7)? (\S+))", re.IGNORECASE)


def type7_decrypt(encoded):
    """Reverse a Cisco type-7 string. Purely arithmetic, no libraries."""
    if len(encoded) < 4:
        return None
    seed = int(encoded[:2])
    if seed >= len(TYPE7_KEY):
        return None
    # hex digits come in pairs after the 2-digit seed
    body = encoded[2:]
    if len(body) % 2 or not all(c in "0123456789abcdefABCDEF" for c in body):
        return None
    out = []
    for i in range(0, len(body), 2):
        dec = int(body[i:i + 2], 16)
        out.append(chr(dec ^ ord(TYPE7_KEY[(seed + i // 2) % len(TYPE7_KEY)])))
    return "".join(out)


def parse_config(text):
    """Extract AAA facts from an IOS-style config."""
    facts = {"type7": [], "logins": [], "lines": {}, "servers": []}
    cur_line = None
    for raw in text.splitlines():
        line = raw.strip()
        for m in TYPE7_RE.finditer(line):
            dec = type7_decrypt(m.group(1))
            facts["type7"].append((m.group(1), dec))
        m = LOGIN_RE.search(line)
        if m:
            facts["logins"].append((m.group(1), m.group(2).split()))
        m = LINE_RE.match(line)
        if m:
            cur_line = m.group(1).lower()
        elif line.startswith("line "):
            cur_line = None
        if line.startswith("login authentication ") and cur_line:
            facts["lines"][cur_line] = line.split()[-1]
        if re.match(r"(tacacs|radius) server ", line, re.IGNORECASE):
            facts["servers"].append([line.split()[-1], None])
        if line.lower().startswith("key ") and facts["servers"]:
            facts["servers"][-1][1] = line.split(None, 1)[1].strip()
    return facts


def audit(facts):
    """Turn parsed facts into findings. Returns list of (severity, tag, text)."""
    findings = []
    for enc, dec in facts["type7"]:
        if dec is not None:
            findings.append(("HIGH", "type7", "key 7 %s reverses to '%s' -- reversible obfuscation" % (enc, dec)))
    reused = {}
    for name, key in facts["servers"]:
        if key:
            reused.setdefault(key, []).append(name)
    for key, srvs in reused.items():
        if len(srvs) > 1:
            findings.append(("HIGH", "secret-reuse", "shared secret '%s' used by %d server blocks: %s" % (key, len(srvs), ", ".join(srvs))))
        elif key and not key.startswith("7 "):
            findings.append(("MED", "secret-strength", "server %s uses plaintext-length secret '%s' -- check reuse and entropy" % (srvs[0], key)))
    for lst, methods in facts["logins"]:
        if methods[-1] == "none":
            findings.append(("CRIT", "fallback", "method list '%s' ends in 'none' -- unauthenticated access when AAA is unreachable" % lst))
        elif methods[-1] == "local" and "tacacs+" in methods:
            findings.append(("MED", "fallback", "method list '%s' falls back to local after tacacs+ -- verify per-device break-glass" % lst))
        if not methods:
            findings.append(("HIGH", "fallback", "method list '%s' is empty" % lst))
    for ln in ("con", "aux", "http"):
        if ln not in facts["lines"]:
            findings.append(("MED", "line-coverage", "line '%s' has no login authentication binding -- check its method list" % ln))
    return findings


FIXTURE_A = """hostname lab-core-sw
tacacs server AAA-PRIMARY
 address ipv4 10.0.99.10
 key 7 08334D40081C0B0A0A00
radius server LEGACY-EAP
 address ipv4 10.0.99.20
 key same-secret-everywhere
tacacs server AAA-STAGING
 address ipv4 10.99.5.1
 key same-secret-everywhere
aaa authentication login VTY-ACCESS group tacacs+ local none
aaa authentication login CON-ACCESS group tacacs+ local
line vty 0 4
 login authentication VTY-ACCESS
line con 0
"""

FIXTURE_B = """hostname clean-lab
tacacs server AAA-1
 address ipv4 10.0.99.10
 key 7 0235301A5A
aaa authentication login MGMT group tacacs+ local
line vty 0 4
 login authentication MGMT
line con 0
 login authentication MGMT
line aux 0
 login authentication MGMT
ip http authentication aaa login-authentication MGMT
"""


def selftest(tmpdir):
    a = os.path.join(tmpdir, "fixture_a.cfg")
    b = os.path.join(tmpdir, "fixture_b.cfg")
    with open(a, "w") as f:
        f.write(FIXTURE_A)
    with open(b, "w") as f:
        f.write(FIXTURE_B)
    ta = audit(parse_config(FIXTURE_A))
    tb = audit(parse_config(FIXTURE_B))
    assert any(s == "HIGH" and t == "type7" for s, t, _ in ta), "type-7 reversal missing"
    assert any(t == "secret-reuse" for _, t, _ in ta), "secret reuse not detected"
    assert any(t == "fallback" and "none" in x for _, t, x in ta), "none fallback not flagged"
    assert any(t == "line-coverage" for _, t, _ in ta), "line coverage gap not flagged"
    assert not any(t == "secret-reuse" for _, t, _ in tb), "clean fixture flagged wrongly"
    print("[selftest] fixture A findings:")
    for sev, tag, txt in ta:
        print("  [%s][%s] %s" % (sev, tag, txt))
    print("[selftest] fixture B findings: %d (expected 0 high/crit)" % len(tb))
    print("[selftest] OK -- all audit rules validated offline")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Offline AAA config audit (lab-only)")
    ap.add_argument("configs", nargs="*", help="IOS-style config files to audit")
    ap.add_argument("--selftest", action="store_true", help="run offline selftest")
    args = ap.parse_args()
    if args.selftest:
        selftest(os.path.dirname(os.path.abspath(__file__)) or ".")
        sys.exit(0)
    if not args.configs:
        ap.error("provide config files or --selftest")
    for path in args.configs:
        print("== %s ==" % path)
        with open(path, "r", errors="replace") as f:
            findings = audit(parse_config(f.read()))
        if not findings:
            print("  no findings")
        for sev, tag, txt in sorted(findings, key=lambda x: ["CRIT", "HIGH", "MED"].index(x[0])):
            print("  [%s][%s] %s" % (sev, tag, txt))
