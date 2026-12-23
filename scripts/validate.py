#!/usr/bin/env python3
"""Strict format check for the generated Zeek Input framework files. Usage: validate.py DIR

Checks what Zeek's ASCII reader needs: an exact "#fields<TAB>column" header, one
non-empty value per line, each value valid and canonical for its Zeek type
(addr, subnet, string), no duplicates, LF line endings, a trailing newline, and
row counts that agree with SYNC_INFO.json. Exits non-zero on any problem.
"""
import ipaddress
import json
import re
import sys
from pathlib import Path

SCHEMA = {  # file -> (column, type)
    "protonvpn_ips.tsv": ("ip", "addr"),
    "protonvpn_ip_ranges.tsv": ("net", "subnet"),
    "protonvpn_entry_ips.tsv": ("ip", "addr"),
    "protonvpn_entry_ip_ranges.tsv": ("net", "subnet"),
    "protonvpn_subdomains.tsv": ("host", "string"),
}
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def check_file(path: Path, col: str, ztype: str) -> tuple[list[str], int]:
    errors: list[str] = []
    raw = path.read_bytes()
    if b"\r" in raw: errors.append("contains CR characters")
    if not raw.endswith(b"\n"): errors.append("missing trailing newline")
    lines = raw.decode("utf-8").split("\n")[:-1]
    if not lines or lines[0] != f"#fields\t{col}": errors.append(f"first line is not '#fields<TAB>{col}'")
    seen = set()
    for i, ln in enumerate(lines[1:], start=2):
        if ln == "" or "\t" in ln or ln != ln.strip():
            errors.append(f"line {i}: must be one non-empty value with no tabs or padding"); continue
        try:
            if ztype == "addr": ok = ipaddress.ip_address(ln).compressed == ln
            elif ztype == "subnet": ok = ipaddress.ip_network(ln, strict=True).compressed == ln
            else: ok = bool(HOST_RE.match(ln))
        except ValueError:
            ok = False
        if not ok: errors.append(f"line {i}: bad {ztype} value {ln!r}")
        if ln in seen: errors.append(f"line {i}: duplicate {ln}")
        seen.add(ln)
    return errors[:20], max(0, len(lines) - 1)


def check_enrichment(root: Path) -> tuple[list[str], int]:
    """enrichment_proton.tsv: ip, source, machine_type; must equal the union of the exit and entry IP files."""
    name = "enrichment_proton.tsv"
    errors: list[str] = []
    raw = (root / name).read_bytes()
    if b"\r" in raw: errors.append("contains CR characters")
    if not raw.endswith(b"\n"): errors.append("missing trailing newline")
    lines = raw.decode("utf-8").split("\n")[:-1]
    if not lines or lines[0] != "#fields\tip\tsource\tmachine_type": errors.append("bad header line")
    def ips(f): return {x for x in (root / f).read_text().split("\n")[1:] if x}
    ex, en = ips("protonvpn_ips.tsv"), ips("protonvpn_entry_ips.tsv")
    seen = {}
    for i, ln in enumerate(lines[1:], start=2):
        parts = ln.split("\t")
        if len(parts) != 3 or not all(parts):
            errors.append(f"line {i}: need exactly 3 non-empty columns"); continue
        ip, src, kind = parts
        try: ok = ipaddress.ip_address(ip).compressed == ip
        except ValueError: ok = False
        if not ok: errors.append(f"line {i}: bad ip {ip!r}")
        if src != "protonvpn": errors.append(f"line {i}: source must be protonvpn")
        want = "entry+exit" if ip in ex and ip in en else "exit" if ip in ex else "entry" if ip in en else None
        if kind != want: errors.append(f"line {i}: {ip} is {kind!r}, expected {want!r}")
        if ip in seen: errors.append(f"line {i}: duplicate {ip}")
        seen[ip] = kind
    if set(seen) != ex | en: errors.append(f"IP set differs from the exit and entry lists by {len(set(seen) ^ (ex | en))} addresses")
    return errors[:20], max(0, len(lines) - 1)


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    bad = 0; counts = {}
    for name, (col, ztype) in SCHEMA.items():
        p = root / name
        if not p.exists():
            print(f"FAIL {name}: missing"); bad += 1; continue
        errs, n = check_file(p, col, ztype); counts[name] = n
        print(("FAIL " if errs else "PASS ") + f"{name}: {n} rows ({ztype})")
        for e in errs: print("   ", e); bad += 1
    if (root / "enrichment_proton.tsv").exists():
        errs, n = check_enrichment(root); counts["enrichment_proton.tsv"] = n
        print(("FAIL " if errs else "PASS ") + f"enrichment_proton.tsv: {n} rows")
        for e in errs: print("   ", e); bad += 1
    else:
        print("FAIL enrichment_proton.tsv: missing"); bad += 1
    info = root / "SYNC_INFO.json"
    if info.exists():
        for name, n in json.loads(info.read_text())["rows"].items():
            if counts.get(name) != n:
                print(f"FAIL SYNC_INFO.json says {name}={n} but file has {counts.get(name)}"); bad += 1
    print("RESULT", "FAIL" if bad else "PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
