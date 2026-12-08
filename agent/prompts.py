# agent/prompts.py
import json
from agent.schemas import VERDICT_SCHEMA


def build_security_prompt(code_snippet: str, ast_finding: dict, rag_context: str) -> str:
    if isinstance(rag_context, list):
        try:
            from rag.retriever import format_context_for_prompt
            rag_context = format_context_for_prompt(rag_context)
        except Exception:
            rag_context = str(rag_context)

    return f"""You are an expert static application security testing (SAST) analyzer.
Your task is to determine if a potential vulnerability detected by an AST parser is a TRUE_POSITIVE or a FALSE_POSITIVE.

STRICT SAST TRIAGE RULES:
1. TRUE_POSITIVE: Classify as TRUE_POSITIVE whenever a dangerous sink (eval, exec, os.system, os.popen, subprocess(..., shell=True), string-concatenated or f-string SQL execute(), pickle.loads, hashlib.md5 on passwords, or hardcoded API keys/secrets) receives a function parameter, variable, or dynamically formatted/concatenated string without explicit sanitization or parameterization. Standalone helper functions without web framework route decorators are still TRUE_POSITIVE if their parameters/variables flow unsanitized into a dangerous sink.
2. FALSE_POSITIVE: Classify as FALSE_POSITIVE ONLY when the code explicitly uses a provably safe pattern (e.g., subprocess.run(["ping", "-c", "1", host_ip], shell=False) with an argument list, shlex.quote(), parameterized SQL cursor.execute("... WHERE id = ?", (uid,)), ast.literal_eval(), or a hardcoded constant literal with zero external variables) or explicitly named mock/dummy test fixture data.

Here is the data:
1. AST Finding: {json.dumps(ast_finding)}

2. Code Snippet:
{code_snippet}

3. Security Guidance (RAG Context):
{rag_context}

Analyze the code snippet using the security guidance and strict triage rules above. Return your final analysis strictly as a JSON object matching this exact schema:
{json.dumps(VERDICT_SCHEMA, indent=2)}"""
