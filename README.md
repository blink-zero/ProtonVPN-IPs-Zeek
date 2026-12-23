# ProtonVPN-IPs-Zeek

[tn3w/ProtonVPN-IPs](https://github.com/tn3w/ProtonVPN-IPs) republished as **Zeek Input framework TSV files**.
A GitHub Action re-syncs it every 24 hours. This repo only syncs and converts; it contains no Zeek scripts.

This is an unofficial derivative. It is not affiliated with Proton AG or with the upstream author.
All the data comes from the upstream repository (Apache-2.0, see `NOTICE`).

## Files

Raw URLs: `https://raw.githubusercontent.com/blink-zero/ProtonVPN-IPs-Zeek/main/<file>`

One file per upstream list, same names, each a `#fields` header line and then one value per line. `enrichment_proton.tsv` is the one derived file.

| File | Column | Zeek type | Contents |
|------|--------|-----------|----------|
| `protonvpn_ips.tsv` | `ip` | `addr` | exit IPs the API advertises |
| `protonvpn_ip_ranges.tsv` | `net` | `subnet` | the /24 of every advertised IPv4, **use this to detect exit traffic** |
| `protonvpn_entry_ips.tsv` | `ip` | `addr` | entry IPs, the address a client connects to |
| `protonvpn_entry_ip_ranges.tsv` | `net` | `subnet` | routed prefixes holding an entry IP (wide, expect co-tenancy) |
| `protonvpn_subdomains.tsv` | `host` | `string` | ProtonVPN server hostnames |
| `enrichment_proton.tsv` | `ip`, `source`, `machine_type` | `addr`, strings | one merged row per exit or entry IP, for host-enrichment packages (see below) |

`SYNC_INFO.json` records the upstream commit the files were built from and the row counts.

Values are canonical (compressed IPv6, lower-case hostnames), de-duplicated and sorted, and the files carry
no timestamps, so a file only changes when its data changes. Upstream's `.json` copies and the 2 MB `protonvpn_logicals.json` are not converted.

See the upstream README for why exit coverage is by /24 and the over-coverage trade-off that comes with it.

## enrichment_proton.tsv

A ready-made host list for enrichment packages that read a `#fields<TAB>ip<TAB>...` file. Columns:
`ip` (exit and entry IPs, exact addresses), `source` (always `protonvpn`) and `machine_type`
(`exit`, `entry`, or `entry+exit` when an IP is in both lists). Each IP appears once, so there is no
exit-versus-entry clash when it is the only file that holds Proton IPs. Subnets and hostnames are not included.

## Using the files in Zeek

Read a file with the Zeek Input framework. The column name in the `#fields` line must match the
record field name:

```zeek
type Idx: record { net: subnet; };
global exit_ranges: set[subnet];

event zeek_init()
    {
    Input::add_table([$source="protonvpn_ip_ranges.tsv", $name="protonvpn",
                      $idx=Idx, $destination=exit_ranges, $mode=Input::REREAD]);
    }
```

An address is a member of a `set[subnet]` when it falls inside any of its prefixes, so
`some_addr in exit_ranges` works directly.

Keep the files fresh with a daily download, for example:

```sh
for f in protonvpn_ips protonvpn_ip_ranges protonvpn_entry_ips protonvpn_entry_ip_ranges protonvpn_subdomains; do
  curl -fsSL -o "/opt/zeek/share/zeek/site/protonvpn/$f.tsv.new" \
    "https://raw.githubusercontent.com/blink-zero/ProtonVPN-IPs-Zeek/main/$f.tsv" &&
  mv "/opt/zeek/share/zeek/site/protonvpn/$f.tsv.new" "/opt/zeek/share/zeek/site/protonvpn/$f.tsv"
done
```

## How the sync works

`.github/workflows/sync.yml` runs daily at 06:00 UTC (and on demand):

1. clones upstream,
2. `scripts/build.py` converts the lists. It refuses to publish if upstream looks broken: more than 1% of
   entries invalid, a list below a sanity minimum, or a list shrinking by more than 40% (override with the
   `force` input when you run it by hand),
3. `scripts/validate.py` re-checks every output file: the exact header, one valid canonical value per line
   for its type, no duplicates, LF endings, and row counts that match `SYNC_INFO.json`,
4. commits only if something changed. If nothing changes for 45 days it adds an empty keepalive commit,
   because GitHub disables scheduled workflows on repositories with 60 days of no activity.

The output was tested against Zeek 8.0.12: all five files load through `Input::add_table` into typed sets
with sizes equal to the row counts, address-in-subnet and IPv6 lookups match, and edits to the files
(a line added, a line removed) are picked up with `Input::REREAD`.

## Licence

Apache-2.0, as upstream. See `LICENSE` and `NOTICE`.
