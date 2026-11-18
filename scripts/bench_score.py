#!/usr/bin/env python3
"""Score an Aegis JSON report against a benchmark answer key (e.g. benchmarks/pygoat.json).

Usage (from the directory that contains the benchmark checkout):
    aegis scan pygoat --no-llm --format json --output pygoat.json
    python <aegis>/scripts/bench_score.py <aegis>/benchmarks/pygoat.json pygoat.json \\
        --prefix pygoat/

Detection-only recall: an item counts as found when any report finding overlaps any of its
locations. It does not judge triage verdicts. Never imports or runs the benchmark code.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _findings_by_file(report: dict[str, Any], prefix: str) -> dict[str, list[tuple[int, int]]]:
    by_file: dict[str, list[tuple[int, int]]] = {}
    for finding in report.get("findings", []):
        loc = finding["location"]
        path = str(loc["file"]).removeprefix(prefix)
        by_file.setdefault(path, []).append((int(loc["start_line"]), int(loc["end_line"])))
    return by_file


def _found(item: dict[str, Any], by_file: dict[str, list[tuple[int, int]]]) -> bool:
    for loc in item["locations"]:
        start, end = loc["lines"]
        for f_start, f_end in by_file.get(loc["file"], []):
            if f_start <= end and start <= f_end:
                return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("key", type=Path, help="Benchmark answer key JSON")
    parser.add_argument("report", type=Path, help="Aegis JSON report")
    parser.add_argument("--prefix", default="", help="Path prefix to strip from report paths")
    args = parser.parse_args(argv)

    key = json.loads(args.key.read_text(encoding="utf-8"))
    report = json.loads(args.report.read_text(encoding="utf-8"))
    by_file = _findings_by_file(report, args.prefix)

    items = key["items"]
    found = [item for item in items if _found(item, by_file)]
    print(f"{key['name']} @ {key['commit']}")
    for item in items:
        mark = "x" if item in found else " "
        print(f"  [{mark}] {item['id']:<20} {item['cwe']:<9} {item['title']}")
    pct = 100 * len(found) / len(items) if items else 0.0
    print(
        f"Recall: {len(found)}/{len(items)} ({pct:.0f}%)  |  report findings: "
        f"{len(report.get('findings', []))}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
