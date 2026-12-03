# agent/analyzer.py
from typing import Union, List, Dict, Any, Optional
from dotenv import load_dotenv
from agent.factory import LLMFactory

# Load environment variables (like GROQ_API_KEY) when the analyzer starts
load_dotenv()

class SecurityAgent:
    def __init__(
        self,
        provider=None,
        provider_name: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
    ):
        # Dynamically load LLM via the factory (or inject custom provider)
        self.llm = provider or LLMFactory.create_provider(
            provider_name=provider_name,
            api_key=api_key,
            model=model,
            base_url=base_url,
        )

    def run_analysis(self, finding: dict, rag_results: Optional[Union[str, List[Dict[str, Any]]]] = None) -> dict:
        """
        The main entry point for the rest of the application.
        Accepts finding dict and rag_results (either formatted string or list of retrieved chunk dicts).
        """
        # Extract the code snippet from the AST finding, prioritizing snippet_context, then code
        code_snippet = finding.get("snippet_context") or finding.get("code", "")
        
        # Format or fetch RAG context if needed
        if rag_results is None:
            try:
                from rag.retriever import retrieve_security_context, format_context_for_prompt
                chunks = retrieve_security_context(finding)
                rag_context = format_context_for_prompt(chunks)
            except Exception:
                rag_context = finding.get("context", "")
        elif isinstance(rag_results, list):
            try:
                from rag.retriever import format_context_for_prompt
                rag_context = format_context_for_prompt(rag_results)
            except Exception:
                rag_context = str(rag_results)
        else:
            rag_context = str(rag_results)
        
        return self.llm.analyze_vulnerability(
            code_snippet=code_snippet,
            ast_finding=finding,
            rag_context=rag_context
        )