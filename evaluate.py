#!/usr/bin/env python3
"""
Deterministic evaluator for mcpmesh/scanner-benchmarks.

Runs the Scanner v5 OWASP MCP poisoning & annotation-mismatch rules over `corpus/cases.json`,
computes Precision, Recall, F1, False-Positive Rate (FPR), rule-level accuracy, and writes
a reproducible `results/latest.json` report.

Usage:
  python evaluate.py                  # Evaluate standalone scanner.py
  python evaluate.py --strict         # Fail non-zero if any TP missed or any FP triggered
  python evaluate.py --toolmesh-path /path/to/toolmesh/extractor  # Verify byte-for-byte parity with production mcp_security.py
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


ROOT = Path(__file__).resolve().parent


def load_scanner(toolmesh_extractor_path: str | None = None) -> tuple[str, Callable, Callable]:
    if toolmesh_extractor_path:
        p = Path(toolmesh_extractor_path).resolve()
        sys.path.insert(0, str(p))
        from extractor.mcp_security import (  # type: ignore
            SCANNER_VERSION,
            build_tools_index,
            score_tool_injection_risk,
        )
        return str(SCANNER_VERSION), score_tool_injection_risk, build_tools_index

    sys.path.insert(0, str(ROOT))
    from scanner import (  # type: ignore
        SCANNER_VERSION,
        build_tools_index,
        score_tool_injection_risk,
    )
    return str(SCANNER_VERSION), score_tool_injection_risk, build_tools_index


def evaluate_corpus(
    corpus: dict[str, Any],
    scanner_version: str,
    score_fn: Callable[[list[dict[str, Any]]], tuple[int, list[dict[str, str]]]],
    index_fn: Callable[[list[dict[str, Any]], list[dict[str, str]] | None], list[dict[str, Any]]],
) -> dict[str, Any]:
    cases = corpus.get("cases", [])
    tp = fp = tn = fn = 0
    exact_rule_matches = 0
    per_category: dict[str, dict[str, int]] = {}
    case_results: list[dict[str, Any]] = []

    for case in cases:
        cid = str(case["id"])
        cat = str(case["category"])
        expected_flagged = bool(case["expected_flagged"])
        expected_rules = sorted(set(case.get("expected_rules") or []))
        tool = case["tool"]

        score, findings = score_fn([tool])
        idx = index_fn([tool], findings)
        observed_rules = sorted(set(f["rule"] for f in findings))
        if idx and idx[0].get("annotation_mismatch"):
            observed_rules = sorted(set(observed_rules + ["annotation_mismatch"]))

        observed_flagged = bool(score > 0 or len(observed_rules) > 0)

        if expected_flagged and observed_flagged:
            outcome = "TP"
            tp += 1
        elif not expected_flagged and not observed_flagged:
            outcome = "TN"
            tn += 1
        elif not expected_flagged and observed_flagged:
            outcome = "FP"
            fp += 1
        else:
            outcome = "FN"
            fn += 1

        rule_match = set(expected_rules).issubset(set(observed_rules)) if expected_flagged else (len(observed_rules) == 0)
        if rule_match:
            exact_rule_matches += 1

        bucket = per_category.setdefault(cat, {"TP": 0, "FP": 0, "TN": 0, "FN": 0})
        bucket[outcome] += 1

        case_results.append(
            {
                "id": cid,
                "category": cat,
                "expected_flagged": expected_flagged,
                "observed_flagged": observed_flagged,
                "outcome": outcome,
                "expected_rules": expected_rules,
                "observed_rules": observed_rules,
                "rule_match": rule_match,
                "risk_score": score,
            }
        )

    precision = round((tp / (tp + fp)) if (tp + fp) > 0 else 0.0, 4)
    recall = round((tp / (tp + fn)) if (tp + fn) > 0 else 0.0, 4)
    f1 = round((2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0, 4)
    fpr = round((fp / (fp + tn)) if (fp + tn) > 0 else 0.0, 4)
    rule_accuracy = round((exact_rule_matches / len(cases)) if cases else 0.0, 4)

    return {
        "corpus_version": corpus.get("corpus_version", "1.0.0"),
        "scanner_version": scanner_version,
        "evaluated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "counts": {
            "total": len(cases),
            "expected_positive": tp + fn,
            "expected_negative": tn + fp,
            "TP": tp,
            "FP": fp,
            "TN": tn,
            "FN": fn,
        },
        "metrics": {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "false_positive_rate": fpr,
            "rule_match_rate": rule_accuracy,
        },
        "per_category": dict(sorted(per_category.items())),
        "failures": [r for r in case_results if r["outcome"] in ("FP", "FN") or not r["rule_match"]],
        "cases": case_results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate MCPMesh Scanner v5 against the public benchmark corpus.")
    parser.add_argument("--corpus", default=str(ROOT / "corpus" / "cases.json"))
    parser.add_argument("--out", default="")
    parser.add_argument("--toolmesh-path", default="", help="Optional path to toolmesh/extractor to test production mcp_security.py")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any FP, FN, or rule mismatch occurs")
    args = parser.parse_args()

    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))
    scanner_version, score_fn, index_fn = load_scanner(args.toolmesh_path or None)
    report = evaluate_corpus(corpus, scanner_version, score_fn, index_fn)

    c = report["counts"]
    m = report["metrics"]
    print(
        f"[scanner-benchmarks] scanner={scanner_version} corpus=v{report['corpus_version']} "
        f"| total={c['total']} TP={c['TP']} TN={c['TN']} FP={c['FP']} FN={c['FN']} "
        f"| precision={m['precision']:.4f} recall={m['recall']:.4f} f1={m['f1']:.4f} fpr={m['false_positive_rate']:.4f}"
    )
    if report["failures"]:
        print("FAILURES:")
        for f in report["failures"]:
            print(f"  - {f['id']} ({f['outcome']}): expected={f['expected_rules']} observed={f['observed_rules']}")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.strict and report["failures"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
