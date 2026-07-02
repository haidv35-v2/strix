#!/usr/bin/env python3
"""Regenerate ``strix/tools/reporting/vrt_data.py`` from a Bugcrowd VRT JSON.

Usage::

    curl -sSL -A "Mozilla/5.0" \
      https://bugcrowd.com/vulnerability-rating-taxonomy/1.19.json \
      -o scripts/vrt.json
    python scripts/gen_vrt.py scripts/vrt.json

The VRT is a tree of category > subcategory > variant nodes. Leaf nodes carry
an integer ``priority`` (1-5, where 1 = P1/Critical). Parent/"varies" nodes
have ``priority: null``; we resolve those to the MOST SEVERE (lowest-numbered)
descendant priority so a less-specific category still yields a defensible
rating. Output maps a normalized name-path to ``(priority, canonical_path)``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def seg(s: str) -> str:
    s = s.lower()
    for ch in "()[]/,.:-'\"":
        s = s.replace(ch, " ")
    return " ".join(s.split())


def build(content: list[dict]) -> dict[str, tuple[int, str]]:
    entries: dict[str, tuple[int, str]] = {}

    def walk(node: dict, names: list[str]) -> list[int]:
        path = names + [node["name"]]
        own = node.get("priority")
        descendants: list[int] = []
        for child in node.get("children") or []:
            descendants += walk(child, path)
        mine = [own] if isinstance(own, int) else []
        collected = mine + descendants
        effective = own if isinstance(own, int) else (min(collected) if collected else None)
        if effective is not None:
            norm = " > ".join(seg(x) for x in path)
            canonical = " > ".join(path)
            if norm not in entries or effective < entries[norm][0]:
                entries[norm] = (effective, canonical)
        return collected

    for cat in content:
        walk(cat, [])
    return entries


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: gen_vrt.py <vrt.json>", file=sys.stderr)
        return 2
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    release = str(data.get("metadata", {}).get("release_date", ""))[:10]
    entries = build(data["content"])

    out = Path(__file__).resolve().parent.parent / "strix" / "tools" / "reporting" / "vrt_data.py"
    lines = [
        '"""Bugcrowd Vulnerability Rating Taxonomy — GENERATED, do not edit by hand.',
        "",
        "Source: https://bugcrowd.com/vulnerability-rating-taxonomy/1.19.json",
        f"Release: {release}",
        "",
        "Regenerate with scripts/gen_vrt.py after downloading a newer VRT JSON.",
        'Maps a normalized VRT category name-path to its Bugcrowd priority (1-5,',
        'where a parent/"varies" node takes the most-severe descendant priority).',
        '"""',
        "",
        "from __future__ import annotations",
        "",
        f'VRT_RELEASE = "{release}"',
        'VRT_VERSION = "1.19"',
        "",
        "# normalized_name_path -> (priority, canonical_name_path)",
        "VRT_PRIORITIES: dict[str, tuple[int, str]] = {",
    ]
    lines.extend(f"    {k!r}: ({p}, {c!r})," for k, (p, c) in sorted(entries.items()))
    lines.append("}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(entries)} entries, VRT release {release})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
