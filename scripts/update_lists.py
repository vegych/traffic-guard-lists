#!/usr/bin/env python3
"""Build filtered copies of shadow-netlab/traffic-guard-lists.

Downloads the upstream lists, removes whole blocks (paragraphs) announced by
excluded organisations/ASNs from government_networks.list and writes the
result to public/. Optionally drops exact CIDRs listed in exclude/cidrs.txt.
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
# Real AntiScanner list: zakachkin/AntiScanner's AntiScanner.sh points here since
# 2026-12. The shadow-netlab mirror (antiscanner.list, 165 entries) is just an old
# extract of it; the gist currently has ~22.5k entries.
ANTISCANNER_URL = (
    "https://gist.githubusercontent.com/sngvy/"
    "07cee7ac810c9d222fbebddff8c1d1b8/raw/blacklist.txt"
)
LIST_FILES = ("antiscanner.list", "government_networks.list", "skipa.list")

# government_networks.list: blocks announced by these ASNs are dropped entirely.
EXCLUDED_ASNS = {"AS210756", "AS207059", "AS201589", "AS202422"}
# ...and any block whose comment header mentions one of these (case-insensitive).
EXCLUDED_ORG_SUBSTRINGS = ("edgecenter",)

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "public"
CIDR_EXCLUDE_FILE = ROOT / "exclude" / "cidrs.txt"
MIN_ENTRIES = {
    "antiscanner.list": 5000,
    "government_networks.list": 1000,
    "skipa.list": 100,
    "all.list": 5000,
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
    outputs: dict[str, str] = {}

    for name in LIST_FILES:
        raw = fetch(source_url(name))
        extra = ""

        if name == "government_networks.list":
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

    # Combined list for a single -u URL: all unique CIDRs, no comments.
    combined: list[str] = []
    seen: set[str] = set()
    for name in LIST_FILES:
        for item in entries(outputs[name]):
            if item not in seen:
                seen.add(item)
                combined.append(item)
    combined_text = "\n".join(combined) + "\n"
    validate("all.list", combined_text)
    (OUT_DIR / "all.list").write_text(combined_text, encoding="utf-8", newline="\n")
    print(f"all.list: {len(combined)} entries (combined, unique)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
