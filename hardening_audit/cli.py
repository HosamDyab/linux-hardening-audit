"""Command line entry point."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .checks import FAIL, SKIP, WEIGHT, run, score
from .system import System


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="linux-hardening-audit", description="Read-only security audit. Run as root for full coverage.",
        epilog="Exit codes: 0 no failed check with severity high, 1 at least one.")
    parser.add_argument("--root", type=Path, default=Path("/"), help="audit a mounted system instead of this one")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--all", action="store_true", help="also list passed checks")
    args = parser.parse_args(argv)

    results = run(System(args.root))
    if args.json:
        print(json.dumps({"score": score(results), "results": [r.to_dict() for r in results]}, indent=2))
    else:
        failed = sorted((r for r in results if r.status == FAIL), key=lambda r: (-WEIGHT[r.severity], r.id))
        for r in failed:
            print(f"FAIL {r.severity.upper():<7}{r.id}  {r.title}\n     found: {r.detail}\n     fix:   {r.fix}")
        for r in results:
            if r.status == SKIP or (args.all and r.status != FAIL):
                print(f"{r.status.upper():<5}{'':<7}{r.id}  {r.title}  ({r.detail})")
        skipped = sum(r.status == SKIP for r in results)
        print(f"\nScore {score(results)}/100, {len(failed)} failed, {skipped} skipped, {len(results)} checks")
    return int(any(r.status == FAIL and r.severity == "high" for r in results))
