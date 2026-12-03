"""Smart Security Analyzer - End-to-End Orchestrator Pipeline.

Connects:
  1. Stage 1: AST Static Scanner (parser.scanner)
  2. Stage 2: RAG Security Knowledge Retriever (rag.retriever)
  3. Stage 3: BYOK Multi-Provider LLM Security Judge (agent.analyzer)
"""

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from agent.analyzer import SecurityAgent
from agent.factory import SUPPORTED_PROVIDERS
from parser.scanner import scan_project
from rag.retriever import format_context_for_prompt, retrieve_security_context


def load_findings_from_json(json_path: Path) -> List[Dict[str, Any]]:
    """Load AST findings from a JSON file (supports raw list or report dict)."""
    with json_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, list):
        return data
    if isinstance(data, dict) and "findings" in data:
        return data["findings"]
    if isinstance(data, dict) and "results" in data:
        return data["results"]
    raise ValueError(
        f"Unexpected JSON format in {json_path}. Expected a list or object with 'findings'/'results' key."
    )


def _determine_mode(scan_only: bool, no_rag: bool) -> str:
    if scan_only:
        return "ast_only"
    if no_rag:
        return "ast_llm"
    return "ast_rag_llm"


def main():
    parser = argparse.ArgumentParser(
        description="Smart Security Analyzer - Automated SAST Scanner with RAG & BYOK AI Verification"
    )
    parser.add_argument(
        "--input", "-i",
        dest="target",
        required=True,
        help="Path to Python file, project directory to scan, or JSON file containing AST findings",
    )
    parser.add_argument(
        "--output", "-o",
        default="ai_report.json",
        help="Path to save the final report (default: ai_report.json)",
    )
    parser.add_argument(
        "--provider",
        choices=list(SUPPORTED_PROVIDERS),
        default="groq",
        help="LLM provider to use for Stage 3 AI Judge (default: groq)",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="Runtime BYOK API key override (takes precedence over .env/environment variables)",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Runtime model name override for the selected provider",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Optional custom OpenAI-compatible base URL (for local/self-hosted or custom endpoints)",
    )
    parser.add_argument(
        "--top-k",
        type=int,
        default=3,
        help="Number of relevant security knowledge chunks to retrieve per finding (default: 3)",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Shortcut for --provider mock (offline deterministic mode without API keys)",
    )
    parser.add_argument(
        "--no-rag",
        action="store_true",
        help="Disable Stage 2 RAG retrieval (AST + LLM ablation mode)",
    )
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Only run Stage 1 AST static scanner (AST-only ablation mode)",
    )
    args = parser.parse_args()

    target_path = Path(args.target).resolve()
    if not target_path.exists():
        print(f"[!] Error: Target path does not exist: {target_path}", file=sys.stderr)
        sys.exit(1)

    mode = _determine_mode(args.scan_only, args.no_rag)
    provider_name = "mock" if args.mock else args.provider

    start_time = time.time()
    findings: List[Dict[str, Any]] = []

    # Stage 1: Resolve findings (run AST scanner if file/dir, load if JSON)
    if target_path.suffix.lower() == ".json":
        print(f"[*] Loading findings from JSON: {target_path}")
        findings = load_findings_from_json(target_path)
        print(f"[*] Loaded {len(findings)} finding(s) from JSON.")
    else:
        print(f"[*] Running Stage 1 AST static scanner on: {target_path}")
        scan_report = scan_project(str(target_path))
        findings = scan_report["findings"]
        print(f"[*] Scanned {scan_report['files_scanned']} file(s) in {scan_report['elapsed_seconds']}s.")
        print(f"[*] AST Scanner identified {len(findings)} potential security finding(s).")

    output_path = Path(args.output).resolve()

    if args.scan_only:
        elapsed_total = round(time.time() - start_time, 2)
        report = {
            "metadata": {
                "mode": mode,
                "provider": None,
                "model": None,
                "target": str(target_path),
                "total_findings": len(findings),
                "elapsed_seconds": elapsed_total,
            },
            "results": findings,
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"[+] Scan-only ({mode}) complete. Saved {len(findings)} finding(s) to '{output_path}'.")
        return

    # Initialize Stage 3 AI Judge (with clean error handling for missing BYOK credentials)
    try:
        agent = SecurityAgent(
            provider_name=provider_name,
            api_key=args.api_key,
            model=args.model,
            base_url=args.base_url,
        )
    except ValueError as e:
        print(f"\n[!] Configuration Error: {e}", file=sys.stderr)
        sys.exit(1)

    active_provider = getattr(agent.llm, "provider_name", provider_name)
    active_model = getattr(agent.llm, "model", args.model)

    if not findings:
        elapsed_total = round(time.time() - start_time, 2)
        print("[+] No security findings detected. Pipeline complete!")
        empty_report = {
            "metadata": {
                "mode": mode,
                "provider": active_provider,
                "model": active_model,
                "target": str(target_path),
                "total_findings": 0,
                "true_positives": 0,
                "false_positives": 0,
                "elapsed_seconds": elapsed_total,
            },
            "results": [],
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(empty_report, f, indent=2)
        return

    rag_status = "DISABLED (--no-rag)" if args.no_rag else f"ENABLED (top_k={args.top_k})"
    print(f"\n[*] Mode: {mode} | Provider: {active_provider} | Model: {active_model} | RAG: {rag_status}")
    print(f"[*] Evaluating {len(findings)} finding(s):\n")
    print("=" * 75)

    final_results = []
    tp_count = 0
    fp_count = 0

    for idx, finding in enumerate(findings, 1):
        # Normalize finding dictionary keys across modules
        finding_id = finding.get("id") or finding.get("finding_id") or f"VULN-{idx:03d}"
        finding["id"] = finding_id

        cwe = finding.get("cwe") or finding.get("cwe_id") or "UNKNOWN"
        finding["cwe"] = cwe
        finding["cwe_id"] = cwe

        file_loc = finding.get("file", "unknown")
        line_num = finding.get("line", "?")
        category = finding.get("category", "Security Hotspot")
        sink = finding.get("sink", "")

        print(f"[{idx}/{len(findings)}] Evaluating {finding_id}: {category} ({cwe}) at {file_loc}:{line_num}")
        print(f"      Sink: {sink} | Code: {finding.get('code', '').strip()[:60]}")

        # Stage 2: RAG Context Retrieval (skipped in --no-rag ablation mode)
        if args.no_rag:
            retrieved_chunks = []
            rag_context_str = "No external RAG context provided (ablation mode: ast_llm)."
            print("      -> RAG skipped (--no-rag ablation mode)")
        else:
            try:
                retrieved_chunks = retrieve_security_context(finding, top_k=args.top_k)
                rag_context_str = format_context_for_prompt(retrieved_chunks)
                print(f"      -> Retrieved {len(retrieved_chunks)} RAG knowledge chunk(s)")
            except Exception as e:
                print(f"      [!] Warning: RAG retrieval failed: {e}. Using fallback context.")
                retrieved_chunks = []
                rag_context_str = finding.get("context", "")

        # Stage 3: LLM Judge Verdict
        try:
            ai_verdict = agent.run_analysis(finding=finding, rag_results=rag_context_str)
        except Exception as e:
            print(f"      [!] Error during AI analysis: {e}")
            ai_verdict = {
                "verdict": "ERROR",
                "confidence": 0.0,
                "severity": finding.get("severity_hint", "UNKNOWN"),
                "vulnerability": category,
                "cwe": cwe,
                "explanation": f"AI Judge failed with exception: {e}",
                "recommendation": "Manual security review required.",
            }

        verdict_str = ai_verdict.get("verdict", "UNKNOWN")
        confidence = ai_verdict.get("confidence", 0.0)
        severity = ai_verdict.get("severity", "MEDIUM")

        if verdict_str == "TRUE_POSITIVE":
            tp_count += 1
            print(f"      -> VERDICT: [TRUE POSITIVE] (Confidence: {confidence}, Severity: {severity})")
        elif verdict_str == "FALSE_POSITIVE":
            fp_count += 1
            print(f"      -> VERDICT: [FALSE POSITIVE] (Confidence: {confidence})")
        else:
            print(f"      -> VERDICT: [{verdict_str}]")

        final_results.append({
            "scanner_data": finding,
            "rag_context": retrieved_chunks,
            "ai_analysis": ai_verdict,
        })
        print()

    print("=" * 75)
    elapsed_total = round(time.time() - start_time, 2)

    final_report = {
        "metadata": {
            "mode": mode,
            "provider": active_provider,
            "model": active_model,
            "target": str(target_path),
            "total_findings": len(findings),
            "true_positives": tp_count,
            "false_positives": fp_count,
            "elapsed_seconds": elapsed_total,
        },
        "results": final_results,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(final_report, f, indent=2)

    print("\n" + "=" * 75)
    print("PIPELINE EXECUTION SUMMARY")
    print("=" * 75)
    print(f"Mode:               {mode}")
    print(f"Provider / Model:   {active_provider} / {active_model}")
    print(f"Target:             {target_path}")
    print(f"Total Findings:     {len(findings)}")
    print(f"True Positives:     {tp_count}")
    print(f"False Positives:    {fp_count}")
    print(f"Execution Time:     {elapsed_total}s")
    print(f"Full Report Saved:  {output_path}")
    print("=" * 75 + "\n")


if __name__ == "__main__":
    main()
