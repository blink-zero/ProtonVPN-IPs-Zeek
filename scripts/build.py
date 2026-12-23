#!/usr/bin/env python3
"""Convert the tn3w/ProtonVPN-IPs lists into Zeek Input framework TSV files.

Usage: build.py --upstream DIR --out DIR [--force]

DIR for --upstream is a checkout of https://github.com/tn3w/ProtonVPN-IPs.
Each upstream list becomes one tab-separated file: a "#fields<TAB>column" header
line, then one value per line. Zeek's ASCII reader matches columns by name and takes
the types from the reading script's record, so the files hold only the key column.
It also writes enrichment_proton.tsv, one merged row per exit or entry IP (ip, source, machine_type), ready to be
used as an enrichment file. Output is deterministic (no timestamps), so a file only changes when its data does.
Standard library only.
"""
import argparse
import datetime
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

UPSTREAM_URL = "https://github.com/tn3w/ProtonVPN-IPs"

# output file -> (upstream file, column name, Zeek type, minimum plausible rows)
FILES = {
    "protonvpn_ips.tsv": ("protonvpn_ips.txt", "ip", "addr", 200),
    "protonvpn_ip_ranges.tsv": ("protonvpn_ip_ranges.txt", "net", "subnet", 100),
    "protonvpn_entry_ips.tsv": ("protonvpn_entry_ips.txt", "ip", "addr", 300),
    "protonvpn_entry_ip_ranges.tsv": ("protonvpn_entry_ip_ranges.txt", "net", "subnet", 100),
    "protonvpn_subdomains.tsv": ("protonvpn_subdomains.json", "host", "string", 300),
}

HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def read_text_list(path: Path) -> list[str]:
    return [ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def canon(ztype: str, raw: str):
    """Return (sort_key, canonical_text) or None when the entry is invalid."""
    raw = raw.strip()
    try:
        if ztype == "addr":
            a = ipaddress.ip_address(raw)
            return (a.version, int(a)), a.compressed
        if ztype == "subnet":
            n = ipaddress.ip_network(raw, strict=True)
            return (n.version, int(n.network_address), n.prefixlen), n.compressed
        host = raw.lower().rstrip(".")
        if HOST_RE.match(host):
            return (host,), host
    except ValueError:
        pass
    return None


def load(upstream: Path, outname: str):
    fname, col, ztype, minimum = FILES[outname]
    p = upstream / fname
    raws = json.loads(p.read_text()) if fname.endswith(".json") else read_text_list(p)
    seen, bad = {}, []
    for raw in raws:
        c = canon(ztype, str(raw))
        if c is None:
            bad.append(raw)
        else:
            seen[c[1]] = c[0]
    if bad and len(bad) > max(3, len(raws) // 100):
        sys.exit(f"::error::{fname}: {len(bad)} of {len(raws)} entries are invalid (first: {bad[:3]}); refusing to publish")
    rows = [text for text, _ in sorted(seen.items(), key=lambda kv: kv[1])]
    if len(rows) < minimum:
        sys.exit(f"::error::{fname}: only {len(rows)} entries, expected at least {minimum}; upstream looks broken")
    return rows, len(bad)


def render(col: str, rows: list[str]) -> str:
    return "\n".join([f"#fields\t{col}", *rows]) + "\n"


ENRICH = "enrichment_proton.tsv"
ENRICH_HEADER = "#fields\tip\tsource\tmachine_type"


def merged_enrichment(exit_ips: list[str], entry_ips: list[str]) -> list[str]:
    """One row per IP for hosts_data style enrichment: ip, source, machine_type (exit, entry or entry+exit)."""
    ex, en = set(exit_ips), set(entry_ips)
    rows = []
    for ip in sorted(ex | en, key=lambda t: (ipaddress.ip_address(t).version, int(ipaddress.ip_address(t)))):
        kind = "entry+exit" if ip in ex and ip in en else "exit" if ip in ex else "entry"
        rows.append(f"{ip}\tprotonvpn\t{kind}")
    return rows


def previous_count(path: Path) -> int:
    return max(0, len(path.read_text().splitlines()) - 1) if path.exists() else 0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--force", action="store_true", help="publish even if a list shrank by more than 40%%")
    a = ap.parse_args()

    data, dropped = {}, {}
    for out in FILES:
        data[out], dropped[out] = load(a.upstream, out)
    for out, rows in data.items():
        before = previous_count(a.out / out)
        if before and len(rows) < before * 0.6 and not a.force:
            sys.exit(f"::error::{out} would shrink from {before} to {len(rows)} rows (>40%); use force to publish")
    enrich = merged_enrichment(data["protonvpn_ips.tsv"], data["protonvpn_entry_ips.tsv"])
    before = previous_count(a.out / ENRICH)
    if before and len(enrich) < before * 0.6 and not a.force:
        sys.exit(f"::error::{ENRICH} would shrink from {before} to {len(enrich)} rows (>40%); use force to publish")
    for out, rows in data.items():
        (a.out / out).write_text(render(FILES[out][1], rows))
    (a.out / ENRICH).write_text("\n".join([ENRICH_HEADER, *enrich]) + "\n")

    git = lambda *x: subprocess.run(["git", "-C", str(a.upstream), *x], capture_output=True, text=True).stdout.strip()
    info = {
        "upstream": UPSTREAM_URL,
        "upstream_commit": git("rev-parse", "HEAD"),
        "upstream_commit_date": datetime.datetime.fromtimestamp(int(git("log", "-1", "--format=%ct") or 0), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rows": {**{out: len(rows) for out, rows in data.items()}, ENRICH: len(enrich)},
        "invalid_entries_skipped": {k: v for k, v in dropped.items() if v},
    }
    (a.out / "SYNC_INFO.json").write_text(json.dumps(info, indent=2) + "\n")
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
