# `ap-otel` — OpenTelemetry GenAI Semantic Conventions & Zero-Token Observability Bridge

Zero-dependency Python 3.8+ module providing three deterministic observability primitives over JSONL hook/agent telemetry:

1. **OTLP/JSON GenAI Exporter (`export`)** — transforms agent/tool telemetry JSONL into standard OpenTelemetry **OTLP/JSON (`resourceSpans`)** conforming to OpenTelemetry GenAI Semantic Conventions (`service.name`, `gen_ai.system`, `gen_ai.operation.name`, `gen_ai.tool.name`, `gen_ai.agent.name`, `error.type`, `agent_host.event`, `agent_host.cid`, `agent_host.saved_bytes`, `security.event.kind`, nanosecond timestamps, deterministic trace grouping per session ID, and span status codes).
2. **Zero-Token Safety & Efficiency Diagnostics (`audit`)** — computes sub-200ms `agento11y`-style health verdicts (`PASS`/`WARN`/`FAIL`), error rates, `p50`/`p95` latency percentiles, per-group error breakdowns, context/token compression savings, memory-recall effectiveness, security shield tallies, and actionable hotspots.
3. **Weaver-Inspired Schema-Drift Validator (`drift`)** — checks every JSONL record against a declarative per-event contract (`ts`, `ev`, `cid`, `elapsed_ms`, required/typed fields), catching corrupt JSON, unknown event types, missing required keys, and type regressions.

## Engine-vs-Policy Isolation

`ap-otel` contains zero hardcoded local paths or environment identifiers. Callers inject isolation constraints via `OtelPolicy` or a policy JSON (`--policy`, `--denied-drive`, `--denied-pattern`):

- Fail-closed path validation rejects denied drive letters (raw, Win32 device prefix, WSL mount, resolved), denied roots/patterns, and protected config subpaths (such as `.agent-host/config/config.json`) with `exit 2` (`AIRGAP_REFUSED`) before any filesystem read or write.
- Automatic attribute scrubbing redacts API keys/tokens, user home paths, denied drive references, and policy indicators prior to OTLP/JSON export.

## Usage

```bash
# Export trailing 500 records to pure OTLP/JSON and emit a compact JSON receipt
python -X utf8 -B otel_genai.py export --input telemetry.jsonl --window 500 --out trace.otlp.json --json

# Run zero-token safety & efficiency audit
python -X utf8 -B otel_genai.py audit --input telemetry.jsonl --include-prev --window 2000 --json

# Run schema-drift validation (use --strict for CI exit code 1 on drift)
python -X utf8 -B otel_genai.py drift --input telemetry.jsonl --window 2000 --strict --json

# Run unit tests without bytecode leakage
python -X utf8 -B -m unittest discover -s . -p "test_*.py" -v
```
