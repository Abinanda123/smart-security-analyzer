"""Unit tests for multi-provider BYOK factory and OpenAI-compatible provider."""

import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from agent.factory import LLMFactory
from agent.provider_base import extract_retry_delay, is_rate_limit_error
from agent.providers.groq_provider import (
    DEFAULT_GROQ_MODEL,
    FALLBACK_GROQ_MODEL,
    GroqProvider,
)
from agent.providers.mock_provider import MockProvider
from agent.providers.openai_compat_provider import OpenAICompatProvider, _strip_markdown_fences
from rag.retriever import format_context_for_prompt


class TestProviderFactory(unittest.TestCase):

    def test_create_mock_provider(self):
        provider = LLMFactory.create_provider("mock", model="custom-mock")
        self.assertIsInstance(provider, MockProvider)
        self.assertEqual(provider.provider_name, "mock")
        self.assertEqual(provider.model, "custom-mock")

    def test_create_ollama_provider_without_api_key(self):
        provider = LLMFactory.create_provider("ollama")
        self.assertIsInstance(provider, OpenAICompatProvider)
        self.assertEqual(provider.provider_name, "ollama")
        self.assertEqual(provider.base_url, "http://localhost:11434/v1")
        self.assertEqual(provider.model, "qwen2.5-coder:7b")

    def test_create_openai_provider_with_byok_override(self):
        provider = LLMFactory.create_provider(
            "openai", api_key="sk-test-123", model="gpt-4o"
        )
        self.assertIsInstance(provider, OpenAICompatProvider)
        self.assertEqual(provider.api_key, "sk-test-123")
        self.assertEqual(provider.model, "gpt-4o")
        self.assertEqual(provider.base_url, "https://api.openai.com/v1")

    def test_cloud_provider_missing_key_raises_helpful_error(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                LLMFactory.create_provider("openai")
            self.assertIn("--api-key", str(ctx.exception))
            self.assertIn("--provider mock", str(ctx.exception))

    def test_custom_provider_requires_base_url(self):
        with self.assertRaises(ValueError) as ctx:
            LLMFactory.create_provider("custom")
        self.assertIn("--base-url", str(ctx.exception))

    def test_strip_markdown_fences(self):
        fenced = '```json\n{"verdict": "TRUE_POSITIVE"}\n```'
        self.assertEqual(_strip_markdown_fences(fenced), '{"verdict": "TRUE_POSITIVE"}')

    def test_groq_default_model_and_fallback_on_404(self):
        class FakeNotFoundError(Exception):
            status_code = 404

        expected_payload = {
            "verdict": "TRUE_POSITIVE",
            "confidence": 0.9,
            "severity": "HIGH",
            "vulnerability": "Command Injection",
            "cwe": "CWE-78",
            "explanation": "Unsanitized input",
            "recommendation": "Use subprocess with shell=False",
        }

        mock_response = SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(expected_payload)))]
        )
        mock_client = MagicMock()
        mock_client.chat.completions.create.side_effect = [
            FakeNotFoundError("Error code: 404 - model_not_found"),
            mock_response,
        ]

        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_test"}, clear=True):
            with patch("agent.providers.groq_provider.Groq", return_value=mock_client):
                provider = GroqProvider()
                self.assertEqual(provider.model, DEFAULT_GROQ_MODEL)
                result = provider.analyze_vulnerability("os.system(x)", {"code": "os.system(x)"}, "")
                self.assertEqual(result["verdict"], "TRUE_POSITIVE")
                self.assertEqual(provider.model, FALLBACK_GROQ_MODEL)
                self.assertEqual(mock_client.chat.completions.create.call_count, 2)

    def test_rate_limit_delay_extraction(self):
        err = RuntimeError("Rate limit reached. Please try again in 16.71s.")
        self.assertTrue(is_rate_limit_error(err))
        self.assertAlmostEqual(extract_retry_delay(err), 17.71, places=2)

        err_ms = RuntimeError("Please try again in 500ms")
        self.assertAlmostEqual(extract_retry_delay(err_ms), 1.5, places=2)

        self.assertAlmostEqual(
            extract_retry_delay(RuntimeError("generic"), headers={"Retry-After": "12"}),
            13.0,
            places=2,
        )

    def test_format_context_truncates_to_900_chars(self):
        long_text = "Sentence one is short. " + ("A" * 1200)
        chunks = [
            {
                "source": "MITRE CWE",
                "cwe_id": "CWE-78",
                "section_title": "Description",
                "score": 0.85,
                "content": long_text,
            }
        ]
        formatted = format_context_for_prompt(chunks)
        body = formatted.split("\n", 1)[1]
        self.assertLessEqual(len(body), 910)


if __name__ == "__main__":
    unittest.main()
