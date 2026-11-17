#!/usr/bin/env python3
"""Compare LLM triage quality across models on labeled cases.

Usage (network must be enabled: AEGIS_ALLOW_NETWORK=true):
    .venv/bin/python scripts/triage_eval.py --model gemini-3.5-flash-lite --model <other-model>
    .venv/bin/python scripts/triage_eval.py --output reports/triage-eval.md

Provider, base URL and API key come from the normal Aegis config
(`AEGIS_*` env / ~/.config/aegis/.env).
Only the synthetic cases in tests/fixtures/triage_eval/ are sent to the provider.
"""

from __future__ import annotations

import argparse
import asyncio
import math
import sys
from pathlib import Path

from aegis.app.triage_eval import evaluate_cases, load_cases, render_comparison_markdown
from aegis.config import load_config
from aegis.domain.errors import AegisError
from aegis.enrich.budget import BudgetGuard
from aegis.enrich.llm import build_llm_client

DEFAULT_CASES = Path(__file__).resolve().parent.parent / "tests/fixtures/triage_eval/cases.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    parser.add_argument(
        "--model", action="append", help="Tekrarlanabilir; varsayılan: config modeli"
    )
    parser.add_argument("--output", type=Path, help="Markdown çıktısı (varsayılan: stdout)")
    parser.add_argument("--budget-usd", type=float, default=0.50, help="Model başına bütçe")
    parser.add_argument("--jobs", type=int, help="Eşzamanlı istek (varsayılan: triage.jobs)")
    parser.add_argument(
        "--delay", type=float, help="İstekler arası saniye (varsayılan: triage.request_delay_sec)"
    )
    parser.add_argument(
        "--details", action="store_true", help="Başarısız vakaların gerekçesini yaz"
    )
    args = parser.parse_args()
    if not math.isfinite(args.budget_usd) or args.budget_usd <= 0:
        parser.error(
            "--budget-usd pozitif ve sonlu bir sayı olmalı (bütçesiz çalıştırma desteklenmez)."
        )
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs en az 1 olmalı.")
    if args.delay is not None and (not math.isfinite(args.delay) or args.delay < 0):
        parser.error("--delay sıfır veya pozitif sonlu bir sayı olmalı.")

    try:
        config = load_config()
        if not config.security.allow_network:
            print("Ağ erişimi kapalı: AEGIS_ALLOW_NETWORK=true gerekli.", file=sys.stderr)
            return 2
        cases = load_cases(args.cases)
        reports = []
        for model in args.model or [config.triage.model]:
            print(f"→ {model}: {len(cases)} vaka...", file=sys.stderr)
            client = build_llm_client(
                config.triage.provider,
                model,
                api_key=config.llm_api_key,
                base_url=config.llm_base_url,
                request_delay_sec=(
                    args.delay if args.delay is not None else config.triage.request_delay_sec
                ),
            )
            budget = BudgetGuard(max_usd=args.budget_usd, max_tokens=200_000)
            report = asyncio.run(
                evaluate_cases(
                    cases,
                    client,
                    budget=budget,
                    min_confidence=config.triage.min_confidence,
                    lang=config.triage.lang,
                    jobs=args.jobs or config.triage.jobs,
                )
            )
            reports.append(report)
    except AegisError as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return 2

    text = render_comparison_markdown(reports)
    if args.details:
        for rep in reports:
            failed = [r for r in rep.results if not r.passed]
            if not failed:
                continue
            text += f"\n### `{rep.model_id}` — başarısız vakalar\n"
            for r in failed:
                got = r.verdict.value if r.verdict else "doğrulanamadı"
                expected = "/".join(sorted(v.value for v in r.case.accepted))
                text += f"- **{r.case.case_id}** (beklenen: {expected}, gelen: {got}) — "
                text += f"{r.rationale[:300]}\n"
    if args.output:
        return write_report(args.output, text)
    print(text)
    return 0


def write_report(path: Path, text: str) -> int:
    """Write the report; on failure print a short error (and the report to stdout) instead of a
    traceback, so results of the already-paid model calls are not lost."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        print(f"Rapor yazılamadı ({path}): {exc.strerror or exc}", file=sys.stderr)
        print(text)
        return 2
    print(f"Yazıldı: {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
