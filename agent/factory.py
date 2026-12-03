# agent/factory.py
import os
from typing import Optional

from agent.provider_base import BaseLLMProvider
from agent.providers.groq_provider import GroqProvider
from agent.providers.mock_provider import MockProvider
from agent.providers.openai_compat_provider import OpenAICompatProvider


SUPPORTED_PROVIDERS = ("groq", "openai", "openrouter", "ollama", "custom", "mock")


class LLMFactory:
    @staticmethod
    def create_provider(
        provider_name: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> BaseLLMProvider:
        name = (provider_name or os.getenv("LLM_PROVIDER") or "groq").strip().lower()

        if name == "groq":
            return GroqProvider(api_key=api_key, model=model)
        if name == "mock":
            return MockProvider(api_key=api_key, model=model, base_url=base_url)
        if name in ("openai", "openrouter", "ollama", "custom"):
            return OpenAICompatProvider(
                provider_name=name,
                api_key=api_key,
                model=model,
                base_url=base_url,
            )

        raise ValueError(
            f"Unsupported LLM provider: '{name}'. Supported providers: {list(SUPPORTED_PROVIDERS)}"
        )

    @staticmethod
    def get_provider(
        provider_name: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> BaseLLMProvider:
        return LLMFactory.create_provider(
            provider_name=provider_name,
            api_key=api_key,
            model=model,
            base_url=base_url,
        )
