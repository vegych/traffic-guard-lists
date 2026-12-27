# traffic-guard-lists (personal mirror, filtered)

Daily-updated, filtered copies of traffic-guard scanner lists.

## Lists

- `public/antiscanner.list` — the current [AntiScanner](https://github.com/zakachkin/AntiScanner)
  gist ([sngvy/blacklist.txt](https://gist.github.com/sngvy/07cee7ac810c9d222fbebddff8c1d1b8)),
  filtered to **basic RKN sections only** — organisations that hunt VPN/proxy servers
  and feed them to Roskomnadzor's blocking system:
  - `FGUP "GRCHC" / CyberOK` — ГРЧЦ (RKN's radio frequency centre, the main VPN hunter)
  - `Roskomnadzor (historical networks; unverified current use)`
- `public/all.list` — combined list for a single `-u` URL; currently equals
  `antiscanner.list` (~164 entries: GRCHC/CyberOK + RKN + `46.228.0.232/29`).
- `public/government_networks.list` — optional: [shadow-netlab/traffic-guard-lists](https://github.com/shadow-netlab/traffic-guard-lists)
  with **EdgeCenter LLC** networks removed (added upstream on 2026-03-02, blocking whole
  hosting ranges such as `37.9.36.0/22`). Not included in `all.list`.
- `public/skipa.list` — optional: shadow-netlab copy (fully contained in the old
  AntiScanner extract). Not included in `all.list`.

Global commercial scanners (BinaryEdge, Stretchoid, Hunter.how, 360 Quake, FOFA, Shodan,
Censys, Shadowserver, LeakIX, ...) and other sections (ESPD/RSNet, VK LLC, Group-IB,
F6 Security, Nessly Group, reported scanners, etc.) are intentionally **excluded**.
To change this, edit `ANTISCANNER_KEEP_SECTIONS` in `scripts/update_lists.py`
(e.g. add `"ESPD"` to bring back the RSNet state network).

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
- `exclude/cidrs.txt` — optional exact CIDRs dropped from every list. Currently drops
  `178.178.207.0/24` (MegaFon mobile APN `APN-RKN-SF-Plan` — shaky RKN attribution,
  possible false positive for MegaFon mobile clients); also contains the 52
  `SELECTEL-NET` /32 addresses from the GRCHC section commented out.
- `extra/cidrs.txt` — extra CIDRs appended to `antiscanner.list` / `all.list`. Currently
  `46.228.0.232/29` (RDAP: `ROSKOMNADZOR-NET`, taken from the `ipset_minimal.txt` list
  at assets.pizdos.org).

## Notes

- `file://` URLs do not work in traffic-guard (it uses HTTP GET only); these raw GitHub
  URLs do.
- traffic-guard only downloads lists when `full` is run — re-run it to pick up updates.
- Lists are unofficial; use at your own risk.
