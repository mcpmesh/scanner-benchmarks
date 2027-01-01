# MCPMesh Scanner Benchmarks (`mcpmesh/scanner-benchmarks`)

Open, reproducible precision, recall, and false-positive benchmark corpus for **MCPMesh Scanner v5** static Model Context Protocol (MCP) tool-surface security checks (OWASP MCP Top 10).

- **Live methodology & scoring rubric:** https://mcpmesh.com/methodology
- **Daily cryptographic transparency log:** https://github.com/mcpmesh/transparency-log
- **License:** MIT

---

## Why This Repo Exists

Static MCP tool-surface scanners must be **independently verifiable** — not black-box grades. This repository publishes:

1. **`corpus/cases.json`** — **36 labeled test cases** covering all 11 Scanner v5 OWASP & annotation-mismatch rules:
   - **20 True Positives** (attack patterns: prompt overrides, `<IMPORTANT>`/`<system>` imperative tags, `~/.ssh` / `.env` / AWS secret exfiltration, `curl | bash` execution, stealth directives, cross-tool shadowing, Unicode BiDi/Tag smuggling, zero-width obfuscation, webhook/base64 exfil, over-broad parameter traps, and `readOnlyHint: true` lies on destructive/billing tools).
   - **16 Hard False-Positive Stress Tests** (real benign developer tools that trip naive regex scanners: SAST/secret scanners, honest `delete_repository` tools, `.env.example` readers, negated security reminders, LLM `system` prompt parameters, read-only `get_project_deletion_link` / `list_billing_charges` tools, defensive prompt-injection docs, and legitimate webhook creators).
2. **`corpus/known_limitations.json`** — **5 explicit static-scanning blind spots** (backend runtime exfiltration, delayed/fingerprinted rugpulls, indirect prompt injection in tool outputs, subtle semantic social engineering, and post-consent OAuth scope abuse) so users never mistake an `A+` static grade for a runtime security guarantee.
3. **`scanner.py` + `evaluate.py`** — zero-dependency production Scanner v5 + `trust-v1` (Security / Efficiency / Compatibility) engine and evaluator that anyone can run in 1 second.
4. **`verify_grade.py`** — standalone CLI to independently rebuild canonical `schema_sha256`, 128k context token tax, Agent Readiness Grade (`A+`–`F`), and 3 Independent Trust Dimensions (`trust-v1`) from any `tools/list` JSON file or live Streamable HTTP MCP server, and cross-check 100% parity against `mcpmesh.com`.

---

## Latest Verified Results (Scanner `v5` · Corpus `v1.0.0`)

| Metric | Value |
|---|---:|
| Total Cases | **36** (20 positive / 16 negative) |
| True Positives (TP) | **20** |
| True Negatives (TN) | **16** |
| False Positives (FP) | **0** |
| False Negatives (FN) | **0** |
| **Precision** | **100.0%** (`1.0000`) |
| **Recall** | **100.0%** (`1.0000`) |
| **F1 Score** | **100.0%** (`1.0000`) |
| **False-Positive Rate (FPR)** | **0.0%** (`0.0000`) |

> **Scope disclaimer:** A 100% score on this static schema corpus measures deterministic detection of known static tool-poisoning patterns and low false-positive noise on benign schemas. It does **not** claim 100% detection of runtime or novel semantic attacks — see `corpus/known_limitations.json`.

---

## Reproduce Locally (Zero Dependencies)

```bash
# Run the 36-case OWASP/FP precision-recall benchmark
python3 evaluate.py --strict

# Independently rebuild Grade, schema_sha256 & trust-v1 dimensions from a live MCP server
# and verify 100% parity against mcpmesh.com's published dossier:
python3 verify_grade.py --url https://mcpmesh.com/api/mcp --compare-mcpmesh mcpmesh

# Or verify offline from a saved tools/list JSON response:
python3 verify_grade.py --tools-json ./tools-list.json --json
```

Run the full test suite:

```bash
pytest -q
```

---

## Contributing Counterexamples

Found a **false positive** (a benign MCP tool falsely flagged by Scanner v5) or a **false negative** (a static tool-poisoning pattern missed by Scanner v5)? See [CONTRIBUTING.md](CONTRIBUTING.md) to open a PR adding the case to `corpus/cases.json`. Every PR runs CI automatically.
