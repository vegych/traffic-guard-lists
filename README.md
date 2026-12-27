# traffic-guard-lists (personal mirror, filtered)

Daily-updated, filtered copies of traffic-guard scanner lists.

## Lists

- `public/antiscanner.list` — the current [AntiScanner](https://github.com/zakachkin/AntiScanner)
  gist ([sngvy/blacklist.txt](https://gist.github.com/sngvy/07cee7ac810c9d222fbebddff8c1d1b8)),
  filtered to **RKN-related sections only** — organisations that hunt VPN/proxy servers
  and feed them to Roskomnadzor's blocking system:
  - `FGUP "GRCHC" / CyberOK` — ГРЧЦ (RKN's radio frequency centre, the main VPN hunter)
  - `Roskomnadzor (historical networks; unverified current use)`
  - `ESPD (RSNet)` — Russian state network (Federal Guard Service orgs)
  - `Reported Russian scanners` — `83.219.138.16/28` (TIS Dialog / FGUP Ohrana MVD RF,
    top scanner source in [ntc.party 26712](https://ntc.party/t/26712)) and `83.237.30.242/32`
  - `Malicious activity` — 9 IPv6 hosts that probed an unpublished AWG address
    ([ntc.party 25993/102](https://ntc.party/t/25993/102))
- `public/scanners.list` — the same gist filtered to known internet-wide scanner
  organisations: Censys, Shodan, ONYPHE, Recyber, Driftnet, Netlas, ZoomEye,
  Shadowserver, Rapid7 Sonar, Palo Alto Xpanse, LeakIX, Academic/Internet Census,
  plus `extra/scanners.txt` (NET-1-65, SBA Research, PFCLOUD-UG and a few scanner
  `/32` hosts). ~773 entries.
- `public/all.list` — combined list for a single `-u` URL = **all lists**
  (`antiscanner.list` + `scanners.list` + `skipa.list` + `government_networks.list`),
  deduplicated (~3683 entries). Each group is preceded by `# Section` comments with a
  short description of what it is (traffic-guard ignores `#` lines, so comments are
  safe); the bulky per-AS comments of `government_networks.list` stay only in that file.
- `public/government_networks.list` — [shadow-netlab/traffic-guard-lists](https://github.com/shadow-netlab/traffic-guard-lists)
  with **EdgeCenter LLC** networks removed (added upstream on 2026-03-02, blocking whole
  hosting ranges such as `37.9.36.0/22`).
- `public/skipa.list` — shadow-netlab copy (fully contained in the old AntiScanner extract).

The huge cloud-scanner fleets (BinaryEdge, Stretchoid, Hunter.how, 360 Quake, FOFA) and
other sections (VK LLC, Group-IB, F6 Security, Nessly Group, reported scanners, etc.) are
intentionally **excluded** from both lists. To change this, edit
`ANTISCANNER_KEEP_SECTIONS` / `SCANNER_KEEP_SECTIONS` in `scripts/update_lists.py`.

## Usage

```bash
sudo traffic-guard full \
  -u https://raw.githubusercontent.com/vegych/traffic-guard-lists/main/public/all.list \
  --enable-logging
```

If you also want the government networks (without EdgeCenter), add:

```bash
  -u https://raw.githubusercontent.com/vegych/traffic-guard-lists/main/public/government_networks.list
```

## How it works

- `.github/workflows/update.yml` runs daily at 03:23 UTC and on manual dispatch (and on
  pushes touching `scripts/`, `exclude/`, the workflow itself).
- `scripts/update_lists.py` downloads the sources, filters them, validates the result
  (every line parses as CIDR, EdgeCenter is checked, minimum entry counts) and writes
  `public/`.
- `exclude/cidrs.txt` — optional exact CIDRs dropped from every list. Empty by default;
  contains the 52 `SELECTEL-NET` /32 addresses from the GRCHC section commented out.
- `extra/cidrs.txt` — extra CIDRs appended to `antiscanner.list` / `all.list`. Currently
  `46.228.0.232/29` (RDAP: `ROSKOMNADZOR-NET`, taken from the `ipset_minimal.txt` list
  at assets.pizdos.org).
- `extra/scanners.txt` — extra scanner CIDRs appended to `scanners.list` / `all.list`
  (NET-1-65 `80.82.65.0/24`, SBA Research `81.16.152.0/24`, PFCLOUD-UG `204.76.203.0/24`
  and single scanner hosts).

## Notes

- `file://` URLs do not work in traffic-guard (it uses HTTP GET only); these raw GitHub
  URLs do.
- traffic-guard only downloads lists when `full` is run — re-run it to pick up updates.
- Lists are unofficial; use at your own risk.
