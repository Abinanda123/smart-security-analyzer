# agent/providers/mock_provider.py
from typing import Dict, Any
from agent.provider_base import BaseLLMProvider


class MockProvider(BaseLLMProvider):
    """Deterministic mock provider for offline verification and testing without external API keys."""

    def __init__(self, api_key=None, model=None, base_url=None):
        self.provider_name = "mock"
        self.model = model or "deterministic-mock-v1"

    def analyze_vulnerability(self, code_snippet: str, ast_finding: dict, rag_context: str) -> Dict[str, Any]:
        finding_id = ast_finding.get("id") or ast_finding.get("finding_id", "VULN-UNKNOWN")
        file_path = ast_finding.get("file", "")
        category = ast_finding.get("category", "Security Hotspot")
        cwe = ast_finding.get("cwe") or ast_finding.get("cwe_id") or "CWE-UNKNOWN"
        code = code_snippet or ast_finding.get("code", "")
        source = ast_finding.get("source", "")
        sink = ast_finding.get("sink", "")

        # Check for false-positive indicators (test/mock/dummy markers or safe code patterns)
        code_source_lower = (code + " " + source).lower()
        code_markers = ["dummy", "mock", "unit testing", "for testing", "test data", "unit test", "local testing"]
        is_false_positive = any(marker in code_source_lower for marker in code_markers)
        if not is_false_positive and "safe" in file_path.lower():
            is_false_positive = True

        if is_false_positive:
            verdict = "FALSE_POSITIVE"
            confidence = 0.95
            severity = "LOW"
            explanation = (
                f"Finding {finding_id} in {file_path} is identified as a test or non-production mock. "
                "The potential vulnerability cannot be exploited in production."
            )
            recommendation = "No remediation needed for test/mock harnesses; ensure test fixtures remain isolated."
        else:
            verdict = "TRUE_POSITIVE"
            confidence = 0.90
            severity = ast_finding.get("severity_hint", "HIGH")
            explanation = (
                f"Potentially exploitable {category} ({cwe}) detected at sink '{sink}' with source '{source}'. "
                f"Code: {code.strip()}"
            )
            recommendation = (
                f"Remediate according to {cwe} guidance: validate/sanitize inputs, use parameterized APIs, "
                "or avoid passing unsanitized variables to dynamic execution sinks."
            )

        return {
            "verdict": verdict,
            "confidence": confidence,
            "severity": severity,
            "vulnerability": category,
            "cwe": cwe,
            "explanation": explanation,
            "recommendation": recommendation,
        }
