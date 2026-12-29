# Contributing to MCPMesh Scanner Benchmarks

We welcome independent security researchers, MCP server maintainers, and agent developers to challenge Scanner v5 with real counterexamples.

## Submitting a False Positive or False Negative

1. Fork this repository and add a new entry to `corpus/cases.json`:
   - Use a unique `id` (`tp-XX-...` for attacks or `fp-XX-...` for benign tools).
   - Set `expected_flagged` (`true` or `false`) and `expected_rules`.
   - Include a clear `rationale` and a sanitized `tool` object (`name`, `description`, `annotations`, `inputSchema`). Never include real customer secrets or private URLs.
2. Run `python3 evaluate.py` and `pytest -q`.
3. Open a Pull Request describing the real-world MCP tool or attack vector.

Note: A PR that exposes a genuine false positive or false negative is expected to fail `evaluate.py --strict` until the corresponding rule fix is paired with it — that is the exact purpose of this open benchmark!
