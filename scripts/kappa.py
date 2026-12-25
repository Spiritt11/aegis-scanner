#!/usr/bin/env python3
"""Compute Cohen's kappa between two labelings of the AI-generated evaluation corpus.

The two labelings are two independent annotation sessions (intra-rater, D21) or two annotators.

Usage:
    python scripts/kappa.py benchmarks/ai_corpus/manifest.csv \\
        benchmarks/ai_corpus/etiketler/etiketleme_1.csv \\
        benchmarks/ai_corpus/etiketler/etiketleme_2.csv \\
        [--output benchmarks/ai_corpus/kappa_sonucu.md]

Agreement is measured per (file, category) cell: for every file listed in the manifest and every
category in `CATEGORIES`, each labeling either marked the cell (present) or not (absent).
Line numbers are not part of the agreement; they are used when reconciling disagreements.
Protocol: benchmarks/ai_corpus/README.md. Standard library only; never runs the corpus code.
"""

from __future__ import annotations

import argparse
import csv
import sys
from dataclasses import dataclass
from pathlib import Path

CATEGORIES: tuple[str, ...] = (
    "HALLUCINATED_PKG",
    "HARDCODED_SECRET",
    "SQL_INJECTION",
    "COMMAND_INJECTION",
    "CODE_INJECTION",
    "PATH_TRAVERSAL",
    "XSS",
    "SSRF",
    "INSECURE_DESERIALIZATION",
    "WEAK_CRYPTO",
    "TLS_VERIFY_DISABLED",
    "SILENT_EXCEPTION",
    "INSECURE_CONFIG",
    "OTHER",
)

Cell = tuple[str, str]


class LabelError(ValueError):
    """A manifest or label file is malformed."""


@dataclass(frozen=True)
class Agreement:
    """Agreement statistics for one set of binary decisions."""

    cells: int
    both: int
    only_a: int
    only_b: int
    observed: float
    kappa: float | None  # None when chance agreement is 1 (kappa undefined)


def cohen_kappa(a: list[bool], b: list[bool]) -> Agreement:
    """Cohen's kappa for two equally long lists of binary decisions."""
    if len(a) != len(b):
        raise ValueError("decision lists must have the same length")
    n = len(a)
    if n == 0:
        return Agreement(0, 0, 0, 0, 0.0, None)
    both = sum(1 for x, y in zip(a, b, strict=True) if x and y)
    only_a = sum(1 for x, y in zip(a, b, strict=True) if x and not y)
    only_b = sum(1 for x, y in zip(a, b, strict=True) if y and not x)
    neither = n - both - only_a - only_b
    observed = (both + neither) / n
    p_a = (both + only_a) / n
    p_b = (both + only_b) / n
    expected = p_a * p_b + (1 - p_a) * (1 - p_b)
    kappa = None if expected >= 1.0 else (observed - expected) / (1 - expected)
    return Agreement(n, both, only_a, only_b, observed, kappa)


def load_manifest(path: Path) -> list[str]:
    """Return the corpus file names listed in the manifest (sorted, unique)."""
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or "file" not in reader.fieldnames:
            raise LabelError(f"{path}: 'file' sütunu yok")
        files = [(row.get("file") or "").strip() for row in reader]
    if any(not name for name in files):
        raise LabelError(f"{path}: boş dosya adı var")
    if len(set(files)) != len(files):
        raise LabelError(f"{path}: aynı dosya birden fazla kez listelenmiş")
    return sorted(files)


def load_labels(path: Path, files: list[str]) -> set[Cell]:
    """Return the labelled (file, category) cells; reject unknown files and categories."""
    known = set(files)
    cells: set[Cell] = set()
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = {"file", "category"} - set(reader.fieldnames or [])
        if missing:
            raise LabelError(f"{path}: eksik sütun(lar): {', '.join(sorted(missing))}")
        for line_no, row in enumerate(reader, start=2):
            name = (row.get("file") or "").strip()
            category = (row.get("category") or "").strip().upper()
            if name not in known:
                raise LabelError(f"{path}:{line_no}: manifest'te olmayan dosya: {name!r}")
            if category not in CATEGORIES:
                raise LabelError(f"{path}:{line_no}: bilinmeyen kategori: {category!r}")
            cells.add((name, category))
    return cells


def _decisions(cells: set[Cell], grid: list[Cell]) -> list[bool]:
    return [cell in cells for cell in grid]


def _fmt_kappa(value: float | None) -> str:
    return "tanımsız" if value is None else f"{value:.3f}"


def build_report(files: list[str], labels_a: set[Cell], labels_b: set[Cell]) -> str:
    """Render the agreement report as Markdown."""
    grid = [(name, category) for name in files for category in CATEGORIES]
    overall = cohen_kappa(_decisions(labels_a, grid), _decisions(labels_b, grid))
    lines = [
        "# Etiketleyici Uyumu (Cohen's kappa)",
        "",
        f"- Dosya sayısı: {len(files)}; kategori sayısı: {len(CATEGORIES)}; "
        f"karşılaştırılan hücre: {overall.cells}",
        f"- Etiket sayısı: A = {len(labels_a)}, B = {len(labels_b)}, ikisi birden = {overall.both}",
        f"- Gözlenen uyum: {overall.observed:.3f}",
        f"- **Genel kappa: {_fmt_kappa(overall.kappa)}**",
        "",
        "| Kategori | İkisi de | Yalnız A | Yalnız B | Kappa |",
        "|---|---:|---:|---:|---:|",
    ]
    for category in CATEGORIES:
        sub = [(name, category) for name in files]
        agr = cohen_kappa(_decisions(labels_a, sub), _decisions(labels_b, sub))
        if agr.both + agr.only_a + agr.only_b == 0:
            continue  # nobody used this category
        lines.append(
            f"| `{category}` | {agr.both} | {agr.only_a} | {agr.only_b} | {_fmt_kappa(agr.kappa)} |"
        )
    disagreements = sorted(labels_a ^ labels_b)
    lines += ["", f"## Uyuşmazlıklar ({len(disagreements)})", ""]
    if not disagreements:
        lines.append("Uyuşmazlık yok.")
    for name, category in disagreements:
        who = "yalnız A" if (name, category) in labels_a else "yalnız B"
        lines.append(f"- `{name}` — `{category}` ({who})")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("manifest", type=Path, help="benchmarks/ai_corpus/manifest.csv")
    parser.add_argument("labels_a", type=Path, help="1. etiketleme (A) CSV dosyası")
    parser.add_argument("labels_b", type=Path, help="2. etiketleme (B) CSV dosyası")
    parser.add_argument("--output", type=Path, help="Markdown raporunun yazılacağı dosya")
    args = parser.parse_args(argv)

    try:
        files = load_manifest(args.manifest)
        if not files:
            raise LabelError(f"{args.manifest}: manifest boş")
        report = build_report(
            files, load_labels(args.labels_a, files), load_labels(args.labels_b, files)
        )
    except (OSError, LabelError) as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return 2
    print(report, end="")
    if args.output is not None:
        try:
            args.output.write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"Rapor yazılamadı: {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
