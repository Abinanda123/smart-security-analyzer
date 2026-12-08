# agent/providers/openai_compat_provider.py
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from agent.prompts import build_security_prompt
from agent.provider_base import (
    MAX_RATE_LIMIT_RETRIES,
    BaseLLMProvider,
    extract_retry_delay,
    is_rate_limit_error,
)


PROVIDER_DEFAULTS = {
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o-mini",
        "env_key": "OPENAI_API_KEY",
        "requires_key": True,
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "model": "openai/gpt-4o-mini",
        "env_key": "OPENROUTER_API_KEY",
        "requires_key": True,
    },
    "ollama": {
        "base_url": "http://localhost:11434/v1",
        "model": "qwen2.5-coder:7b",
        "env_key": None,
        "requires_key": False,
    },
    "custom": {
        "base_url": None,
        "model": "gpt-4o-mini",
        "env_key": "OPENAI_API_KEY",
        "requires_key": False,
    },
}


def _strip_markdown_fences(text: str) -> str:
    """Strip optional ```json ... ``` markdown fences returned by some LLMs."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return cleaned


class OpenAICompatProvider(BaseLLMProvider):
    """Universal OpenAI-compatible /chat/completions provider (OpenAI, OpenRouter, Ollama, custom)."""

    def __init__(
        self,
        provider_name: str = "openai",
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: int = 60,
    ):
        self.provider_name = provider_name.lower()
        if self.provider_name not in PROVIDER_DEFAULTS:
            raise ValueError(
                f"Unsupported OpenAI-compatible provider '{provider_name}'. "
                f"Expected one of: {list(PROVIDER_DEFAULTS.keys())}"
            )

        defaults = PROVIDER_DEFAULTS[self.provider_name]
        self.base_url = (base_url or defaults["base_url"] or "").rstrip("/")
        if not self.base_url:
            raise ValueError(
                f"A --base-url is required when using provider '{self.provider_name}'."
            )

        self.model = model or defaults["model"]
        env_key_name = defaults["env_key"]
        self.api_key = api_key or (os.getenv(env_key_name) if env_key_name else None)
        self.timeout = timeout

        if defaults["requires_key"] and not self.api_key:
            raise ValueError(
                f"Missing API key for '{self.provider_name}'. "
                f"Pass --api-key YOUR_KEY, set {env_key_name} in your .env/environment, "
                f"or use --provider mock / --provider ollama for offline analysis."
            )

    def analyze_vulnerability(
        self, code_snippet: str, ast_finding: dict, rag_context: str
    ) -> Dict[str, Any]:
        prompt = build_security_prompt(code_snippet, ast_finding, rag_context)
        endpoint = f"{self.base_url}/chat/completions"

        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a precise SAST API. You only output valid JSON.",
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.1,
        }

        if self.provider_name in ("openai", "openrouter"):
            payload["response_format"] = {"type": "json_object"}

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        for attempt in range(1, MAX_RATE_LIMIT_RETRIES + 2):
            req = urllib.request.Request(
                endpoint,
                data=json.dumps(payload).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                raw_content = body["choices"][0]["message"]["content"]
                return json.loads(_strip_markdown_fences(raw_content))
            except urllib.error.HTTPError as e:
                err_body = e.read().decode("utf-8", errors="replace")
                if (e.code == 429 or is_rate_limit_error(e)) and attempt <= MAX_RATE_LIMIT_RETRIES:
                    wait_sec = extract_retry_delay(
                        RuntimeError(err_body), headers=e.headers
                    )
                    print(
                        f"      [!] Rate limit hit, waiting {wait_sec:.1f}s before retry "
                        f"({attempt}/{MAX_RATE_LIMIT_RETRIES})..."
                    )
                    time.sleep(wait_sec)
                    continue
                raise RuntimeError(
                    f"{self.provider_name} API error (HTTP {e.code}) at {endpoint}: {err_body}"
                ) from e
            except urllib.error.URLError as e:
                raise RuntimeError(
                    f"Failed to connect to {self.provider_name} at {endpoint}: {e.reason}"
                ) from e
