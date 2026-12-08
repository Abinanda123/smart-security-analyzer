# Ablation Evaluation Results (`groq` / `openai/gpt-oss-20b`)

| System | Mode | TP | FP | TN | FN | Precision | Recall | F1-Score | FPRR (%) | Avg Latency (s) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| System A (AST-Only) | `ast_only` | 15 | 14 | 16 | 0 | 0.5172 | 1.0000 | 0.6818 | 0.00% | 0.0010 |
| System B (AST + LLM) | `ast_llm` | 15 | 1 | 29 | 0 | 0.9375 | 1.0000 | 0.9677 | 92.86% | 4.4419 |
| System C (AST + RAG + LLM) | `ast_rag_llm` | 15 | 2 | 28 | 0 | 0.8824 | 1.0000 | 0.9375 | 85.71% | 7.1403 |
