# traffic-guard-lists (personal mirror, filtered)

Daily-updated mirror of traffic-guard scanner lists:

- `antiscanner.list` — the current [AntiScanner](https://github.com/zakachkin/AntiScanner) list
  (upstream gist [sngvy/blacklist.txt](https://gist.github.com/sngvy/07cee7ac810c9d222fbebddff8c1d1b8),
  ~22.5k entries, including internet-wide scanners like BinaryEdge, Stretchoid, Hunter.how,
  360 Quake, FOFA, Shodan, Censys, etc.). The `shadow-netlab` mirror only has an old
  165-entry extract of it.
- `government_networks.list` — copy of [shadow-netlab/traffic-guard-lists](https://github.com/shadow-netlab/traffic-guard-lists)
  with **EdgeCenter LLC** networks removed (added upstream on 2026-03-02, blocking whole
  hosting ranges such as `37.9.36.0/22`).
- `skipa.list` — copy of the shadow-netlab list (fully contained in `antiscanner.list`).
- `all.list` — combined deduplicated list for a single `-u` URL.

The upstream list added EdgeCenter (AS210756, AS207059, AS201589, AS202422) networks on
2026-03-02, which blocks whole hosting ranges (e.g. `37.9.36.0/22`) and breaks connectivity
to/from servers hosted there.

## Usage

Recommended — one combined list (`antiscanner.list` + filtered `government_networks.list`,
unique CIDRs, no comments):

```bash
sudo traffic-guard full \
  -u https://raw.githubusercontent.com/vegych/traffic-guard-lists/main/public/all.list \
  --enable-logging
```

Same thing with separate lists (drop-in replacement for the upstream URLs):

```bash
sudo traffic-guard full \
  -u https://raw.githubusercontent.com/vegych/traffic-guard-lists/main/public/antiscanner.list \
  -u https://raw.githubusercontent.com/vegych/traffic-guard-lists/main/public/government_networks.list \
  -u https://raw.githubusercontent.com/vegych/traffic-guard-lists/main/public/skipa.list \
  --enable-logging
```

`skipa.list` is fully contained in `antiscanner.list` (upstream data), so it can be omitted.

## How it works

- `.github/workflows/update.yml` runs daily at 03:23 UTC and on manual dispatch.
- `scripts/update_lists.py` downloads the upstream lists, drops every block of
  `government_networks.list` announced by the excluded ASNs / mentioned orgs, validates
  the result (all lines parse as CIDR, no EdgeCenter left) and writes `public/`.
- `public/all.list` — combined deduplicated list (single `-u` URL).
- `exclude/cidrs.txt` — optional exact CIDRs dropped from every list. Empty by default;
  contains the 52 `SELECTEL-NET` /32 addresses from `antiscanner.list` commented out.

## Notes

- `file://` URLs do not work in traffic-guard (it uses HTTP GET only); these raw GitHub
  URLs do.
- traffic-guard only downloads lists when `full` is run — re-run it to pick up updates.
- Lists are unofficial; use at your own risk.
