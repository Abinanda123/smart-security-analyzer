# agent/providers/groq_provider.py
import os
import json
from typing import Optional
from groq import Groq
from agent.provider_base import BaseLLMProvider
from agent.prompts import build_security_prompt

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
        self.client = Groq(api_key=resolved_key)
        self.model = model or os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")

    def analyze_vulnerability(self, code_snippet: str, ast_finding: dict, rag_context: str) -> dict:
        prompt = build_security_prompt(code_snippet, ast_finding, rag_context)
        
        response = self.client.chat.completions.create(
            messages=[
                {"role": "system", "content": "You are a precise SAST API. You only output valid JSON."},
                {"role": "user", "content": prompt}
            ],
            model=self.model,
            response_format={"type": "json_object"},
            temperature=0.1 # Low temperature keeps the AI analytical and consistent
        )
        
        raw_json = response.choices[0].message.content
        return json.loads(raw_json)