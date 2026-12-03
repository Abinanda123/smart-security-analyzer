# agent/factory.py
import os
from agent.providers.groq_provider import GroqProvider
from agent.providers.mock_provider import MockProvider

class LLMFactory:
    @staticmethod
    def get_provider():
        # Check the .env file / environment for the preferred provider
        provider_name = os.getenv("LLM_PROVIDER", "").lower()

        if not provider_name:
            if os.getenv("GROQ_API_KEY"):
                provider_name = "groq"
            else:
                provider_name = "mock"

        providers = {
            "groq": GroqProvider,
            "mock": MockProvider,
        }

        if provider_name not in providers:
            raise ValueError(f"Unsupported LLM provider: {provider_name}. Supported: {list(providers.keys())}")

        return providers[provider_name]()