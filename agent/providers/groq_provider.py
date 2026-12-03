# agent/providers/groq_provider.py
import json
import os
import time
from typing import Optional

from groq import APIStatusError, Groq

from agent.prompts import build_security_prompt
from agent.provider_base import (
    MAX_RATE_LIMIT_RETRIES,
    BaseLLMProvider,
    extract_retry_delay,
    is_rate_limit_error,
)


DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
FALLBACK_GROQ_MODEL = "openai/gpt-oss-20b"


def _is_model_not_found_error(exc: Exception) -> bool:
    """Return True if the Groq exception indicates a 404 / model_not_found error."""
    status_code = getattr(exc, "status_code", None)
    if status_code == 404:
        return True
    msg = str(exc).lower()
    return "model_not_found" in msg or "404" in msg


class GroqProvider(BaseLLMProvider):
    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        # Use runtime BYOK key if provided, otherwise fall back to .env / environment
        resolved_key = api_key or os.getenv("GROQ_API_KEY")
        if not resolved_key:
            raise ValueError(
                "Missing API key for 'groq'. "
                "Pass --api-key YOUR_KEY, set GROQ_API_KEY in your .env/environment, "
                "or use --provider mock / --provider ollama for offline analysis."
            )
        self.provider_name = "groq"
        self.client = Groq(api_key=resolved_key, max_retries=0)
        self.model = model or os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL)

    def _call_completion(self, prompt: str, model: str) -> dict:
        response = self.client.chat.completions.create(
            messages=[
                {"role": "system", "content": "You are a precise SAST API. You only output valid JSON."},
                {"role": "user", "content": prompt},
            ],
            model=model,
            response_format={"type": "json_object"},
            temperature=0.1,  # Low temperature keeps the AI analytical and consistent
        )
        raw_json = response.choices[0].message.content
        return json.loads(raw_json)

    def analyze_vulnerability(self, code_snippet: str, ast_finding: dict, rag_context: str) -> dict:
        prompt = build_security_prompt(code_snippet, ast_finding, rag_context)

        for attempt in range(1, MAX_RATE_LIMIT_RETRIES + 2):
            try:
                return self._call_completion(prompt, self.model)
            except (APIStatusError, Exception) as exc:
                if (
                    self.model == DEFAULT_GROQ_MODEL
                    and self.model != FALLBACK_GROQ_MODEL
                    and _is_model_not_found_error(exc)
                ):
                    print(
                        f"      [!] Notice: Groq model '{self.model}' returned 404/model_not_found. "
                        f"Retrying with '{FALLBACK_GROQ_MODEL}'..."
                    )
                    self.model = FALLBACK_GROQ_MODEL
                    return self._call_completion(prompt, self.model)

                if is_rate_limit_error(exc) and attempt <= MAX_RATE_LIMIT_RETRIES:
                    wait_sec = extract_retry_delay(exc)
                    print(
                        f"      [!] Rate limit hit, waiting {wait_sec:.1f}s before retry "
                        f"({attempt}/{MAX_RATE_LIMIT_RETRIES})..."
                    )
                    time.sleep(wait_sec)
                    continue
                raise
