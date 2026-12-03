# agent/provider_base.py
import re
from abc import ABC, abstractmethod
from typing import Any, Dict, Mapping, Optional


MAX_RATE_LIMIT_RETRIES = 3


def is_rate_limit_error(exc: Exception) -> bool:
    """Return True if the exception represents an HTTP 429 / rate_limit_exceeded error."""
    status_code = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    if status_code == 429:
        return True
    msg = str(exc).lower()
    return "429" in msg or "rate_limit_exceeded" in msg or "rate limit" in msg


def extract_retry_delay(
    exc: Exception,
    headers: Optional[Mapping[str, str]] = None,
    default_wait: float = 20.0,
) -> float:
    """Extract wait duration (seconds) from Retry-After header or error message, adding a 1s buffer."""
    if headers:
        for k, v in headers.items():
            if k.lower() == "retry-after":
                try:
                    return max(1.0, float(v) + 1.0)
                except ValueError:
                    pass

    resp = getattr(exc, "response", None)
    resp_headers = getattr(resp, "headers", None)
    if resp_headers:
        for k, v in resp_headers.items():
            if k.lower() == "retry-after":
                try:
                    return max(1.0, float(v) + 1.0)
                except ValueError:
                    pass

    msg = str(exc)
    match = re.search(r"try again in\s+(\d+(?:\.\d+)?)\s*(ms|s)\b", msg, re.IGNORECASE)
    if match:
        val = float(match.group(1))
        unit = match.group(2).lower()
        seconds = val / 1000.0 if unit == "ms" else val
        return max(1.0, seconds + 1.0)

    return default_wait + 1.0


class BaseLLMProvider(ABC):
    @abstractmethod
    def analyze_vulnerability(self, code_snippet: str, ast_finding: dict, rag_context: str) -> Dict[str, Any]:
        """
        Sends the code, AST finding, and RAG context to the LLM and returns a strictly formatted JSON dictionary.
        """
        pass
