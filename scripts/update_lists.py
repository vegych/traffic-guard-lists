#!/usr/bin/env python3
"""Build filtered copies of traffic-guard scanner lists.

Sources:
  * antiscanner.list - the current AntiScanner gist (sngvy), filtered to the
    basic RKN sections only (GRCHC/CyberOK, Roskomnadzor). Global internet
    scanners (Shodan, BinaryEdge, Stretchoid, Censys, ...) and other sections
    (ESPD/RSNet, VK LLC, ...) are dropped.
  * government_networks.list - shadow-netlab/traffic-guard-lists with whole
    EdgeCenter LLC blocks removed.
  * skipa.list - shadow-netlab copy (kept for compatibility, optional).
  * all.list - combined list for a single traffic-guard -u URL; currently it
    contains only the RKN-related scanners from antiscanner.list.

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
# Only these sections of the AntiScanner gist are kept (case-insensitive
# substring match against the section comment line):
#   - FGUP "GRCHC" / CyberOK     - RKN's radio control centre (main VPN hunter)
#   - Roskomnadzor               - RKN's own historical networks
# ESPD (RSNet) / VK LLC / global scanners and other sections are dropped:
# basic GRCHC + RKN is enough. Add "ESPD" here to bring the state network back.
ANTISCANNER_KEEP_SECTIONS = ("GRCHC", "Roskomnadzor")

LIST_FILES = ("antiscanner.list", "government_networks.list", "skipa.list")
# Files merged into all.list.
COMBINED_FILES = ("antiscanner.list",)

# government_networks.list: blocks announced by these ASNs are dropped entirely.
EXCLUDED_ASNS = {"AS210756", "AS207059", "AS201589", "AS202422"}
# ...and any block whose comment header mentions one of these (case-insensitive).
EXCLUDED_ORG_SUBSTRINGS = ("edgecenter",)

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "public"
CIDR_EXCLUDE_FILE = ROOT / "exclude" / "cidrs.txt"
EXTRA_CIDR_FILE = ROOT / "extra" / "cidrs.txt"
MIN_ENTRIES = {
    "antiscanner.list": 100,
    "government_networks.list": 1000,
    "skipa.list": 100,
    "all.list": 100,
}


def source_url(name: str) -> str:
    if name == "antiscanner.list":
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


def filter_antiscanner(raw: str) -> tuple[str, list[str], int]:
    """Keep only the RKN-related sections of the AntiScanner gist."""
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
        if any(key.lower() in sec_header.lower() for key in ANTISCANNER_KEEP_SECTIONS):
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


def load_extra_cidrs() -> list[str]:
    """Extra CIDRs appended to antiscanner.list (and therefore all.list)."""
    if not EXTRA_CIDR_FILE.exists():
        return []
    result: list[str] = []
    for line in EXTRA_CIDR_FILE.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            ipaddress.ip_network(line, strict=False)  # fail early on typos
            if line not in result:
                result.append(line)
    return result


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
    extra_cidrs = load_extra_cidrs()
    outputs: dict[str, str] = {}

    for name in LIST_FILES:
        raw = fetch(source_url(name))
        extra = ""

        if name == "antiscanner.list":
            out_text, kept_names, dropped_entries = filter_antiscanner(raw)
            extra = (
                f", dropped {dropped_entries} entries"
                f" (kept sections: {', '.join(kept_names)})"
            )
            present = set(entries(out_text))
            added = [c for c in extra_cidrs if c not in present]
            if added:
                out_text += "\n# Extra (see extra/cidrs.txt)\n" + "\n".join(added) + "\n"
                extra += f", +{len(added)} extra CIDRs from extra/cidrs.txt"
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
