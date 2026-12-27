#!/usr/bin/env python3
"""Build filtered copies of traffic-guard scanner lists.

Sources:
  * antiscanner.list - the current AntiScanner gist (sngvy), filtered to the
    RKN / VPN-hunting related sections only (GRCHC/CyberOK, Roskomnadzor,
    ESPD/RSNet, Reported Russian scanners, Malicious activity). Global internet
    scanners and other sections are dropped here.
  * scanners.list - the same gist, filtered to known internet-wide scanner
    organisations (Censys, ONYPHE, Recyber, Driftnet, Shodan, Netlas, ZoomEye,
    Shadowserver, Rapid7 Sonar, Palo Alto Xpanse, LeakIX, Academic/Internet
    Census) plus a few verified extra CIDRs from extra/scanners.txt.
    The huge cloud-scanner fleets (BinaryEdge, Stretchoid, Hunter.how, 360
    Quake, FOFA) are intentionally not included.
  * government_networks.list - shadow-netlab/traffic-guard-lists with whole
    EdgeCenter LLC blocks removed.
  * skipa.list - shadow-netlab copy (kept for compatibility, optional).
  * all.list - combined list for a single traffic-guard -u URL =
    antiscanner.list + scanners.list (unique CIDRs, no comments).

Optionally drops exact CIDRs listed in exclude/cidrs.txt.
"""

from __future__ import annotations

import ipaddress
import re
import sys
import urllib.request
from pathlib import Path

UPSTREAM_BASE = (
    "https://raw.githubusercontent.com/shadow-netlab/"
    "traffic-guard-lists/refs/heads/main/public"
)
# Real AntiScanner list: zakachkin/AntiScanner's AntiScanner.sh points here.
# The gist is grouped into sections by comment headers ("# Owner / Source").
ANTISCANNER_URL = (
    "https://gist.githubusercontent.com/sngvy/"
    "07cee7ac810c9d222fbebddff8c1d1b8/raw/blacklist.txt"
)
# Only these sections of the AntiScanner gist go to antiscanner.list
# (case-insensitive substring match against the section comment line):
#   - FGUP "GRCHC" / CyberOK     - RKN's radio control centre (main VPN hunter)
#   - Roskomnadzor               - RKN's own historical networks
#   - ESPD (RSNet)               - Russian state network (Federal Guard Service orgs)
#   - Reported Russian scanners  - 83.219.138.16/28 (TIS Dialog / FGUP Ohrana MVD RF,
#                                  top hit source per ntc.party thread 26712) and 83.237.30.242
#   - Malicious activity         - 9 IPv6 hosts caught probing an unpublished AWG address
#                                  (OVH + 2a00:65e0:...), see ntc.party thread 25993/102
ANTISCANNER_KEEP_SECTIONS = (
    "GRCHC",
    "Roskomnadzor",
    "ESPD",
    "Reported Russian scanners",
    "Malicious activity",
)
# Sections of the same gist that go to scanners.list: known internet-wide
# scanners (compact set, no giant fleets).
SCANNER_KEEP_SECTIONS = (
    "Censys",
    "ONYPHE",
    "Recyber",
    "Driftnet",
    "Shodan",
    "Netlas",
    "ZoomEye",
    "Shadowserver",
    "Rapid7 Sonar",
    "Palo Alto Xpanse",
    "LeakIX",
    "Academic / Internet Census",
)

LIST_FILES = ("antiscanner.list", "scanners.list", "government_networks.list", "skipa.list")
# Files merged into all.list.
COMBINED_FILES = ("antiscanner.list", "scanners.list")

# government_networks.list: blocks announced by these ASNs are dropped entirely.
EXCLUDED_ASNS = {"AS210756", "AS207059", "AS201589", "AS202422"}
# ...and any block whose comment header mentions one of these (case-insensitive).
EXCLUDED_ORG_SUBSTRINGS = ("edgecenter",)

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "public"
CIDR_EXCLUDE_FILE = ROOT / "exclude" / "cidrs.txt"
EXTRA_CIDR_FILE = ROOT / "extra" / "cidrs.txt"
EXTRA_SCANNER_FILE = ROOT / "extra" / "scanners.txt"
MIN_ENTRIES = {
    "antiscanner.list": 100,
    "scanners.list": 100,
    "government_networks.list": 1000,
    "skipa.list": 100,
    "all.list": 100,
}


def source_url(name: str) -> str:
    if name in ("antiscanner.list", "scanners.list"):
        return ANTISCANNER_URL
    return f"{UPSTREAM_BASE}/{name}"


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "tg-lists-filter/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8")


def split_blocks(text: str) -> list[str]:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    blocks = [b.strip("\n") for b in re.split(r"\n\s*\n", text)]
    return [b for b in blocks if b.strip()]


def header_mentions_excluded(block: str) -> bool:
    for line in block.splitlines():
        if not line.startswith("#"):
            break
        low = line.lower()
        if any(org in low for org in EXCLUDED_ORG_SUBSTRINGS):
            return True
        if line.startswith("# Networks announced by"):
            asns = set(re.findall(r"AS\d+", line))
            if asns & EXCLUDED_ASNS:
                return True
    return False


def filter_gist_sections(raw: str, keep_keys: tuple[str, ...]) -> tuple[str, list[str], int]:
    """Keep only the gist sections whose comment header matches keep_keys."""
    sections: list[tuple[str, list[str]]] = []
    header: str | None = None
    items: list[str] = []
    for line in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        t = line.strip()
        if not t:
            continue
        if t.startswith("#"):
            if header is not None:
                sections.append((header, items))
            header, items = t, []
        else:
            items.append(t)
    if header is not None:
        sections.append((header, items))

    kept_names: list[str] = []
    kept_blocks: list[str] = []
    seen: set[str] = set()
    dropped = 0
    for sec_header, sec_items in sections:
        if any(key.lower() in sec_header.lower() for key in keep_keys):
            kept_names.append(sec_header.lstrip("# ").strip())
            lines = [sec_header]
            for item in sec_items:
                if item not in seen:
                    seen.add(item)
                    lines.append(item)
            kept_blocks.append("\n".join(lines))
        else:
            dropped += len(sec_items)

    return "\n\n".join(kept_blocks) + "\n", kept_names, dropped


def load_excluded_cidrs() -> set[str]:
    if not CIDR_EXCLUDE_FILE.exists():
        return set()
    result: set[str] = set()
    for line in CIDR_EXCLUDE_FILE.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            ipaddress.ip_network(line, strict=False)  # fail early on typos
            result.add(line)
    return result


def load_extra_file(path: Path) -> list[str]:
    """Extra CIDRs appended to a list (one per line, # starts a comment)."""
    if not path.exists():
        return []
    result: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            ipaddress.ip_network(line, strict=False)  # fail early on typos
            if line not in result:
                result.append(line)
    return result


def append_extras(out_text: str, extras: list[str], label: str) -> tuple[str, int]:
    present = set(entries(out_text))
    added = [c for c in extras if c not in present]
    if added:
        out_text += f"\n# Extra (see {label})\n" + "\n".join(added) + "\n"
    return out_text, len(added)


def drop_exact_cidrs(text: str, excluded: set[str]) -> tuple[str, int]:
    kept: list[str] = []
    removed = 0
    for line in text.splitlines():
        if line.strip() in excluded:
            removed += 1
            continue
        kept.append(line)
    return "\n".join(kept) + "\n", removed


def entries(text: str) -> list[str]:
    return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]


def validate(name: str, text: str) -> None:
    items = entries(text)
    if len(items) < MIN_ENTRIES[name]:
        raise SystemExit(f"{name}: suspiciously few entries ({len(items)})")
    for item in items:
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise SystemExit(f"{name}: invalid CIDR {item!r}: {exc}") from exc
    if name == "government_networks.list":
        low = text.lower()
        if "edgecenter" in low:
            raise SystemExit("government_networks.list: EdgeCenter entries leaked through")
        for line in text.splitlines():
            if line.startswith("# Networks announced by"):
                if set(re.findall(r"AS\d+", line)) & EXCLUDED_ASNS:
                    raise SystemExit(f"government_networks.list: excluded ASN leaked: {line}")


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    excluded_cidrs = load_excluded_cidrs()
    extra_cidrs = load_extra_file(EXTRA_CIDR_FILE)
    extra_scanners = load_extra_file(EXTRA_SCANNER_FILE)
    outputs: dict[str, str] = {}

    for name in LIST_FILES:
        raw = fetch(source_url(name))
        extra = ""

        if name in ("antiscanner.list", "scanners.list"):
            keep_keys = (
                ANTISCANNER_KEEP_SECTIONS if name == "antiscanner.list" else SCANNER_KEEP_SECTIONS
            )
            out_text, kept_names, dropped_entries = filter_gist_sections(raw, keep_keys)
            extra = (
                f", dropped {dropped_entries} entries"
                f" (kept sections: {', '.join(kept_names)})"
            )
            if name == "antiscanner.list":
                out_text, added = append_extras(out_text, extra_cidrs, "extra/cidrs.txt")
                if added:
                    extra += f", +{added} extra CIDRs from extra/cidrs.txt"
            else:
                out_text, added = append_extras(out_text, extra_scanners, "extra/scanners.txt")
                if added:
                    extra += f", +{added} extra CIDRs from extra/scanners.txt"
        elif name == "government_networks.list":
            kept: list[str] = []
            dropped: list[str] = []
            for block in split_blocks(raw):
                (dropped if header_mentions_excluded(block) else kept).append(block)
            dropped_entries = sum(len(entries(b)) for b in dropped)
            extra = f", dropped {len(dropped)} blocks / {dropped_entries} entries (EdgeCenter)"
            out_text = "\n\n".join(kept) + "\n"
        else:
            out_text = raw if raw.endswith("\n") else raw + "\n"

        if excluded_cidrs:
            out_text, removed = drop_exact_cidrs(out_text, excluded_cidrs)
            if removed:
                extra += f", dropped {removed} CIDRs from exclude/cidrs.txt"

        validate(name, out_text)
        outputs[name] = out_text
        (OUT_DIR / name).write_text(out_text, encoding="utf-8", newline="\n")
        print(f"{name}: {len(entries(out_text))} entries{extra}")

    # Combined list for a single -u URL: unique CIDRs, no comments.
    combined: list[str] = []
    seen: set[str] = set()
    for name in COMBINED_FILES:
        for item in entries(outputs[name]):
            if item not in seen:
                seen.add(item)
                combined.append(item)
    combined_text = "\n".join(combined) + "\n"
    validate("all.list", combined_text)
    (OUT_DIR / "all.list").write_text(combined_text, encoding="utf-8", newline="\n")
    print(f"all.list: {len(combined)} entries (combined: {', '.join(COMBINED_FILES)})")

    return 0


if __name__ == "__main__":
    sys.exit(main())
