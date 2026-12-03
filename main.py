"""Smart Security Analyzer - End-to-End Orchestrator Pipeline.

Connects:
  1. Stage 1: AST Static Scanner (parser.scanner)
  2. Stage 2: RAG Security Knowledge Retriever (rag.retriever)
  3. Stage 3: LLM Security Judge (agent.analyzer)
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import List, Dict, Any

from parser.scanner import scan_project
from rag.retriever import retrieve_security_context, format_context_for_prompt
from agent.analyzer import SecurityAgent


def load_findings_from_json(json_path: Path) -> List[Dict[str, Any]]:
    """Load AST findings from a JSON file (supports raw list or scanner report dict)."""
    with json_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, list):
        return data
    elif isinstance(data, dict) and "findings" in data:
        return data["findings"]
    else:
        raise ValueError(f"Unexpected JSON format in {json_path}. Expected a list or object with 'findings' key.")


def main():
    parser = argparse.ArgumentParser(
        description="Smart Security Analyzer - Automated SAST Scanner with RAG & AI Verification"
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
        help="Path to save the AI Judge final report (default: ai_report.json)",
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
        help="Force using the deterministic Mock LLM provider (offline mode without API keys)",
    )
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Only run Stage 1 AST static scanner without invoking Stage 2 RAG or Stage 3 AI Judge",
    )
    args = parser.parse_args()

    target_path = Path(args.target).resolve()
    if not target_path.exists():
        print(f"[!] Error: Target path does not exist: {target_path}", file=sys.stderr)
        sys.exit(1)

    if args.mock:
        os.environ["LLM_PROVIDER"] = "mock"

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

    if args.scan_only:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(findings, f, indent=2)
        print(f"[+] Scan-only complete. Saved {len(findings)} finding(s) to '{args.output}'.")
        return

    if not findings:
        print("[+] No security findings detected. Pipeline complete!")
        empty_report: List[Dict[str, Any]] = []
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(empty_report, f, indent=2)
        return

    # Stage 2 & 3: RAG Retrieval + AI Judge Analysis
    print(f"\n[*] Initializing Stage 3 AI Judge (Provider: {os.getenv('LLM_PROVIDER', 'auto')})...")
    agent = SecurityAgent()

    final_report = []
    tp_count = 0
    fp_count = 0

    print(f"[*] Evaluating {len(findings)} finding(s) with RAG context retrieval (top_k={args.top_k}):\n")
    print("=" * 75)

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

        # Stage 2: RAG Context Retrieval
        try:
            retrieved_chunks = retrieve_security_context(finding, top_k=args.top_k)
            rag_context_str = format_context_for_prompt(retrieved_chunks)
            print(f"      ↳ Retrieved {len(retrieved_chunks)} RAG knowledge chunk(s)")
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
            print(f"      ↳ VERDICT: [TRUE POSITIVE] (Confidence: {confidence}, Severity: {severity})")
        elif verdict_str == "FALSE_POSITIVE":
            fp_count += 1
            print(f"      ↳ VERDICT: [FALSE POSITIVE] (Confidence: {confidence})")
        else:
            print(f"      ↳ VERDICT: [{verdict_str}]")

        final_report.append({
            "scanner_data": finding,
            "rag_context": retrieved_chunks,
            "ai_analysis": ai_verdict,
        })
        print()

    print("=" * 75)
    elapsed_total = round(time.time() - start_time, 2)

    # Save final report to JSON
    output_path = Path(args.output).resolve()
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(final_report, f, indent=2)

    print("\n" + "=" * 75)
    print("PIPELINE EXECUTION SUMMARY")
    print("=" * 75)
    print(f"Target:             {target_path}")
    print(f"Total Findings:     {len(findings)}")
    print(f"True Positives:     {tp_count}")
    print(f"False Positives:    {fp_count}")
    print(f"Execution Time:     {elapsed_total}s")
    print(f"Full Report Saved:  {output_path}")
    print("=" * 75 + "\n")


if __name__ == "__main__":
    main()
