# logtriage-local

Offline, GPU-accelerated CLI triage helper for encoded PowerShell commands and IOCs, built around deterministic parsing and local LLM inference via Ollama (qwen2.5-coder:3b).

## Features
1 Deterministic Base64 & IOC Extraction (decoder.py): Detects PowerShell encoding flags (-enc, -EncodedCommand), decodes UTF-16LE/UTF-8 payloads (including unpadded strings), and extracts IPv4 addresses and URLs.
2 Hallucination-Mitigated LLM Triage (analyzer.py): Matches verified MITRE ATT&CK techniques (T1059.001, T1105, T1087) locally before querying Ollama (http://localhost:11434) for a structured 4-line SOC L1 summary.
3 Batch & Offline CLI (cli.py): Supports single log strings (--log), line-by-line file processing (--file), and pure deterministic runs without model inference (--no-llm).
4 Unit Test Suite (test_decoder.py, test_triage.py): Covers Base64 decoding edge cases, IOC parsing, MITRE rule matching, and CLI routing.

## Quick Start
1. Pull model: ollama pull qwen2.5-coder:3b
2. Run deterministic triage: python cli.py --file sample_logs.txt --no-llm
3. Run full LLM triage: python cli.py --file sample_logs.txt
4. Run unit tests: python -m unittest discover -v
