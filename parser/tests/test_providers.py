"""Unit tests for multi-provider BYOK factory and OpenAI-compatible provider."""

import os
import unittest
from unittest.mock import patch

from agent.factory import LLMFactory
from agent.providers.mock_provider import MockProvider
from agent.providers.openai_compat_provider import OpenAICompatProvider, _strip_markdown_fences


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


if __name__ == "__main__":
    unittest.main()
