"""Automated Ablation Evaluation Runner for Smart Security Analyzer.

Compares three pipeline configurations on benchmarks/dataset.json:
  1. System A: ast_only    (Stage 1 AST static scanner only)
  2. System B: ast_llm     (Stage 1 AST + Stage 3 LLM Judge, RAG disabled)
  3. System C: ast_rag_llm (Stage 1 AST + Stage 2 FastEmbed RAG + Stage 3 LLM Judge)

Saves intermediate per-sample predictions to benchmarks/results_cache.json
for resumability and outputs benchmarks/ablation_results.json and
benchmarks/ablation_table.md.
"""

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.analyzer import SecurityAgent
from agent.factory import SUPPORTED_PROVIDERS
from parser.scanner import scan_project
from rag.retriever import format_context_for_prompt, retrieve_security_context

BENCHMARKS_DIR = PROJECT_ROOT / "benchmarks"
DATASET_PATH = BENCHMARKS_DIR / "dataset.json"
CACHE_PATH = BENCHMARKS_DIR / "results_cache.json"
RESULTS_JSON_PATH = BENCHMARKS_DIR / "ablation_results.json"
RESULTS_MD_PATH = BENCHMARKS_DIR / "ablation_table.md"

SYSTEM_MODES = ("ast_only", "ast_llm", "ast_rag_llm")


def load_cache(cache_path: Path) -> Dict[str, Any]:
    if cache_path.exists():
        try:
            return json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def save_cache(cache_path: Path, cache_data: Dict[str, Any]) -> None:
    cache_path.write_text(json.dumps(cache_data, indent=2), encoding="utf-8")


def evaluate_sample(
    sample: Dict[str, Any],
    mode: str,
    agent: Optional[SecurityAgent],
    top_k: int = 2,
) -> Dict[str, Any]:
    """Run a single benchmark sample through the specified pipeline mode."""
    sample_path = PROJECT_ROOT / sample["file"]
    t0 = time.perf_counter()

    scan_report = scan_project(str(sample_path))
    findings = scan_report["findings"]

    if mode == "ast_only":
        prediction = "TRUE_POSITIVE" if findings else "FALSE_POSITIVE"
        latency = round(time.perf_counter() - t0, 4)
        return {
            "id": sample["id"],
            "cwe_id": sample["cwe_id"],
            "ground_truth": sample["ground_truth"],
            "prediction": prediction,
            "ast_findings_count": len(findings),
            "latency_seconds": latency,
        }

    # For ast_llm and ast_rag_llm: if AST found nothing, sample is FALSE_POSITIVE
    if not findings:
        latency = round(time.perf_counter() - t0, 4)
        return {
            "id": sample["id"],
            "cwe_id": sample["cwe_id"],
            "ground_truth": sample["ground_truth"],
            "prediction": "FALSE_POSITIVE",
            "ast_findings_count": 0,
            "latency_seconds": latency,
        }

    # Evaluate all AST findings for this sample; TRUE_POSITIVE if any is judged TP
    verdicts: List[str] = []
    for finding in findings:
        finding.setdefault("cwe_id", finding.get("cwe") or sample["cwe_id"])
        if mode == "ast_llm":
            rag_context = "No external RAG context provided (ablation mode: ast_llm)."
        else:
            chunks = retrieve_security_context(finding, top_k=top_k)
            rag_context = format_context_for_prompt(chunks)

        ai_result = agent.run_analysis(finding=finding, rag_results=rag_context)
        verdicts.append(ai_result.get("verdict", "UNKNOWN"))

    prediction = "TRUE_POSITIVE" if "TRUE_POSITIVE" in verdicts else "FALSE_POSITIVE"
    latency = round(time.perf_counter() - t0, 4)
    return {
        "id": sample["id"],
        "cwe_id": sample["cwe_id"],
        "ground_truth": sample["ground_truth"],
        "prediction": prediction,
        "ast_findings_count": len(findings),
        "verdicts": verdicts,
        "latency_seconds": latency,
    }


def compute_metrics(records: List[Dict[str, Any]], fp_ast: int) -> Dict[str, Any]:
    tp = sum(1 for r in records if r["ground_truth"] == "TRUE_POSITIVE" and r["prediction"] == "TRUE_POSITIVE")
    fp = sum(1 for r in records if r["ground_truth"] == "FALSE_POSITIVE" and r["prediction"] == "TRUE_POSITIVE")
    tn = sum(1 for r in records if r["ground_truth"] == "FALSE_POSITIVE" and r["prediction"] == "FALSE_POSITIVE")
    fn = sum(1 for r in records if r["ground_truth"] == "TRUE_POSITIVE" and r["prediction"] == "FALSE_POSITIVE")

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fprr = ((fp_ast - fp) / fp_ast * 100.0) if fp_ast > 0 else 0.0
    avg_latency = sum(r["latency_seconds"] for r in records) / len(records) if records else 0.0

    return {
        "samples": len(records),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "fprr_percent": round(fprr, 2),
        "avg_latency_seconds": round(avg_latency, 4),
    }


def format_markdown_table(summary: Dict[str, Dict[str, Any]], provider: str, model: str) -> str:
    lines = [
        f"# Ablation Evaluation Results (`{provider}` / `{model}`)",
        "",
        "| System | Mode | TP | FP | TN | FN | Precision | Recall | F1-Score | FPRR (%) | Avg Latency (s) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    labels = {
        "ast_only": "System A (AST-Only)",
        "ast_llm": "System B (AST + LLM)",
        "ast_rag_llm": "System C (AST + RAG + LLM)",
    }
    for mode in SYSTEM_MODES:
        m = summary[mode]
        lines.append(
            f"| {labels[mode]} | `{mode}` | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | "
            f"{m['precision']:.4f} | {m['recall']:.4f} | {m['f1_score']:.4f} | "
            f"{m['fprr_percent']:.2f}% | {m['avg_latency_seconds']:.4f} |"
        )
    lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Automated Ablation Evaluation Runner (AST-Only vs AST+LLM vs AST+RAG+LLM)"
    )
    parser.add_argument(
        "--provider",
        choices=list(SUPPORTED_PROVIDERS),
        default="mock",
        help="LLM provider for Systems B and C (default: mock)",
    )
    parser.add_argument("--model", default=None, help="Optional model override")
    parser.add_argument("--api-key", default=None, help="Optional runtime BYOK API key")
    parser.add_argument("--base-url", default=None, help="Optional custom OpenAI-compatible base URL")
    parser.add_argument("--top-k", type=int, default=2, help="RAG top-k chunks for System C (default: 2)")
    parser.add_argument("--limit", type=int, default=None, help="Evaluate only first N samples")
    parser.add_argument("--reset-cache", action="store_true", help="Ignore existing results_cache.json")
    args = parser.parse_args()

    dataset = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    if args.limit is not None:
        dataset = dataset[: args.limit]

    try:
        agent = SecurityAgent(
            provider_name=args.provider,
            api_key=args.api_key,
            model=args.model,
            base_url=args.base_url,
        )
    except ValueError as e:
        print(f"[!] Configuration Error: {e}", file=sys.stderr)
        sys.exit(1)

    active_provider = getattr(agent.llm, "provider_name", args.provider)
    active_model = getattr(agent.llm, "model", args.model or "default")

    cache = {} if args.reset_cache else load_cache(CACHE_PATH)
    run_key = f"{active_provider}:{active_model}:k={args.top_k}"
    if run_key not in cache:
        cache[run_key] = {mode: {} for mode in SYSTEM_MODES}

    print(f"[*] Running Ablation Evaluation on {len(dataset)} sample(s)")
    print(f"[*] Provider: {active_provider} | Model: {active_model} | top_k: {args.top_k}\n")

    mode_records: Dict[str, List[Dict[str, Any]]] = {}

    for mode in SYSTEM_MODES:
        print(f"--- Evaluating Mode: {mode} ---")
        mode_cache = cache[run_key].setdefault(mode, {})
        records: List[Dict[str, Any]] = []

        for idx, sample in enumerate(dataset, 1):
            sid = sample["id"]
            if sid in mode_cache:
                rec = mode_cache[sid]
            else:
                rec = evaluate_sample(sample, mode=mode, agent=agent, top_k=args.top_k)
                mode_cache[sid] = rec
                save_cache(CACHE_PATH, cache)
                status = "OK" if rec["prediction"] == rec["ground_truth"] else "MISMATCH"
                print(
                    f"  [{idx}/{len(dataset)}] {sid}: GT={rec['ground_truth']} "
                    f"Pred={rec['prediction']} ({status}, {rec['latency_seconds']}s)"
                )
            records.append(rec)

        mode_records[mode] = records
        print(f"  Completed {mode}: {len(records)} sample(s)\n")

    fp_ast = sum(
        1
        for r in mode_records["ast_only"]
        if r["ground_truth"] == "FALSE_POSITIVE" and r["prediction"] == "TRUE_POSITIVE"
    )

    summary = {
        mode: compute_metrics(mode_records[mode], fp_ast=fp_ast)
        for mode in SYSTEM_MODES
    }

    ablation_payload = {
        "metadata": {
            "provider": active_provider,
            "model": active_model,
            "top_k": args.top_k,
            "total_samples": len(dataset),
        },
        "metrics": summary,
        "per_sample": mode_records,
    }
    RESULTS_JSON_PATH.write_text(json.dumps(ablation_payload, indent=2), encoding="utf-8")

    md_table = format_markdown_table(summary, provider=active_provider, model=active_model)
    RESULTS_MD_PATH.write_text(md_table, encoding="utf-8")

    print("=" * 95)
    print(md_table)
    print("=" * 95)
    print(f"[+] Saved JSON results to: {RESULTS_JSON_PATH}")
    print(f"[+] Saved Markdown table to: {RESULTS_MD_PATH}")
    print(f"[+] Saved sample cache to: {CACHE_PATH}")


if __name__ == "__main__":
    main()
