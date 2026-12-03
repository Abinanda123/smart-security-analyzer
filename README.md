# Smart Security Analyzer

A three-stage Static Application Security Testing (SAST) pipeline that combines deterministic Python AST analysis, local semantic RAG knowledge retrieval, and Bring-Your-Own-API-Key (BYOK) LLM verification to filter false positives and produce actionable security verdicts.

## Architecture

1. **Stage 1 — AST Static Parser (`parser/`)**
   - Recursively scans Python files using Python's built-in `ast` module.
   - Detects security hotspots (e.g., `eval`, `exec`, `os.system`, `os.popen`, `subprocess(..., shell=True)`, formatted SQL queries, `pickle.loads`, weak hashes, hardcoded secrets) mapped to CWE IDs.
2. **Stage 2 — Local FastEmbed RAG (`rag/`)**
   - Uses `fastembed` (`BAAI/bge-small-en-v1.5`) and cosine similarity over `data/processed/embedded_knowledge.json` (MITRE CWE, OWASP Cheat Sheets, PyCQA Bandit).
   - Applies CWE metadata filtering and formats top-`k` security guidance chunks into prompt context.
3. **Stage 3 — BYOK Multi-Provider LLM Judge (`agent/`)**
   - Evaluates each AST finding with its code context and retrieved RAG guidance to classify `TRUE_POSITIVE` vs `FALSE_POSITIVE` with confidence, severity, explanation, and remediation.
   - Supports **Groq**, **OpenAI**, **OpenRouter**, **Ollama** (local air-gapped), **custom** OpenAI-compatible endpoints, and a deterministic **mock** provider.

## Installation

```bash
pip install -r requirements.txt
```

Optionally configure API keys in a `.env` file (or pass them at runtime with `--api-key`):

```env
GROQ_API_KEY=your_groq_key
OPENAI_API_KEY=your_openai_key
OPENROUTER_API_KEY=your_openrouter_key
```

## CLI Usage

### Default Full Pipeline (`AST + RAG + LLM`)
```bash
# Using Groq (reads GROQ_API_KEY from .env / environment)
python main.py --input parser/tests/test_samples/vulnerable_sample.py

# Runtime BYOK override without editing .env
python main.py --input path/to/code.py --provider openai --api-key sk-... --model gpt-4o-mini

# OpenRouter
python main.py --input path/to/code.py --provider openrouter --api-key sk-or-... --model anthropic/claude-3.5-sonnet

# Local air-gapped Ollama
python main.py --input path/to/code.py --provider ollama --model qwen2.5-coder:7b

# Custom OpenAI-compatible endpoint
python main.py --input path/to/code.py --provider custom --base-url http://localhost:8000/v1 --model my-model

# Offline deterministic mock mode (no API key required)
python main.py --input parser/tests/test_samples/vulnerable_sample.py --mock
```

### Ablation Modes (`ast_only`, `ast_llm`, `ast_rag_llm`)
```bash
# 1. AST-Only (Stage 1 static scanner only)
python main.py --input parser/tests/test_samples/vulnerable_sample.py --scan-only

# 2. AST + LLM (Stage 2 RAG disabled)
python main.py --input parser/tests/test_samples/vulnerable_sample.py --provider mock --no-rag

# 3. AST + RAG + LLM (Full pipeline, default)
python main.py --input parser/tests/test_samples/vulnerable_sample.py --provider mock
```

The output `ai_report.json` records `metadata` (`mode`, `provider`, `model`, `target`, `total_findings`, `true_positives`, `false_positives`, `elapsed_seconds`) alongside `results`.

## Running Tests

```bash
python -m unittest discover parser/tests
```
