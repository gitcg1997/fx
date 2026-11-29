"""Region statistics for a drcov text log from the 霸王 sample.

Usage:
    python drcov_stats.py <drcov.*.proc.log> --base 0x1d500000

Prints per-segment block counts for the manual-mapped image, the covered RVA
range, and the nearest covered basic block to each decision-point RVA.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REGIONS = [
    ("text", 0x1000, 0x35000),
    ("net", 0x69000, 0xA0000),
    ("engine", 0xA6000, 0x1450000),
    ("vm", 0x1450000, 0x3182000),
]
TARGETS = {
    "recv_ret": 0x75C6E,
    "msgbox_ret": 0x142D64A,
    "msgbox_call": 0x142D644,
    "spin": 0x11E2DCB,
}
MOD_RE = re.compile(r"^module\[\s*(\d+)\]:\s*0x([0-9a-fA-F]+),\s*(\d+)")


def load(path: Path) -> tuple[dict[int, int], list[tuple[int, int]]]:
    mod_base: dict[int, int] = {}
    blocks: list[tuple[int, int]] = []      # (start, size)
    in_table = False
    for ln in path.read_text("utf-8", errors="replace").splitlines():
        if ln.startswith("Module Table:"):
            in_table = True
            continue
        if ln.startswith("Columns:"):
            continue
        if ln.startswith("BB Table:"):
            in_table = False
            continue
        if in_table and ln.strip() and ln.lstrip()[0].isdigit():
            p = [x.strip() for x in ln.split(",")]
            try:
                mod_base[int(p[0])] = int(p[2], 16)
            except (ValueError, IndexError):
                pass
            continue
        m = MOD_RE.match(ln)
        if m:
            blocks.append((mod_base.get(int(m.group(1)), 0)
                           + int(m.group(2), 16), int(m.group(3))))
    return mod_base, blocks


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("log", type=Path)
    ap.add_argument("--base", required=True, help="image base, hex")
    ap.add_argument("--nearest", type=int, default=6)
    args = ap.parse_args()
    base = int(args.base, 16)

    _, blocks = load(args.log)
    image_blocks = sorted((s, sz) for s, sz in blocks
                          if base <= s < base + 0x3185000)
    image = [s for s, _ in image_blocks]
    print(f"total bbs={len(blocks):,} in_image={len(image_blocks):,} base=0x{base:x}")
    if not image:
        print("no blocks inside the image range")
        return 1

    rvas = [s - base for s in image]
    print(f"covered rva range: 0x{min(rvas):x} .. 0x{max(rvas):x}")
    for name, lo, hi in REGIONS:
        n = sum(1 for r in rvas if lo <= r < hi)
        print(f"  {name:<7} 0x{lo:07x}..0x{hi:07x}  {n:>8,} bbs")

    # count blocks per 64 KiB page to show where execution concentrates
    pages: dict[int, int] = {}
    for r in rvas:
        pages[r & ~0xFFFF] = pages.get(r & ~0xFFFF, 0) + 1
    print("\ntop 12 64KiB pages:")
    for pg, n in sorted(pages.items(), key=lambda kv: -kv[1])[:12]:
        print(f"  0x{pg:08x}  {n:>6,}")

    import bisect
    print("\nnearest covered block to each target (RVA):")
    for name, t in TARGETS.items():
        spans = [s - base for s, sz in image_blocks if s <= base + t < s + sz]
        i = bisect.bisect_left(rvas, t)
        cands = rvas[max(0, i - 1):i + 1]
        if spans:
            print(f"  {name:<11} 0x{t:x}  HIT by block 0x{spans[0]:x}")
            continue
        if not cands:
            print(f"  {name:<11} 0x{t:x}  (no blocks)")
            continue
        near = min(cands, key=lambda r: abs(r - t))
        print(f"  {name:<11} 0x{t:x}  nearest=0x{near:x} "
              f"delta={near - t:+#x}  hit=no")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
