# swarmtrace-cli

Zero-dependency AI agent and multi-agent swarm trace forensics, token-cost flamegraph, UC Berkeley MAST failure classifier, and deterministic CI eval runner.

- **Live Zero-Upload Browser Flamegraph Workbench:** https://swarmtrace-audit.randy-232.workers.dev (`CSP: connect-src 'none'`, traces never leave your browser)
- **Companion Agent-Ops Suite:** [AgentOps Kit Hub](https://agentops-kit.randy-232.workers.dev), [mcpcheck-cli](https://github.com/randysalars/mcpcheck-cli) ([Live](https://mcpcheck-audit.randy-232.workers.dev)), and [agentgate-cli](https://github.com/randysalars/agentgate-cli) ([Live](https://agentgate-audit.randy-232.workers.dev))
- **Remediation & Hardening Guide:** [Trace Remediation and Sprint Guide](docs/trace-remediation-and-sprint-guide.md)
- **Run Immediately via GitHub:** `npx git+https://github.com/randysalars/swarmtrace-cli.git analyze trace.jsonl`

## Why SwarmTrace Exists

Teams running coding agents and multi-agent swarms generate raw JSONL transcripts and OpenTelemetry traces containing proprietary code and secrets. Uploading those traces to third-party SaaS observability clouds is often blocked by security policy, yet without forensics teams hit runaway loops, prompt-cache busts, and unverified edits.

SwarmTrace runs 100% offline with zero runtime dependencies to pinpoint exactly where tokens and dollars were wasted, classify failure modes, diff A/B prompt or model changes, and enforce CI regression gates.

## Supported Trace Formats

SwarmTrace auto-detects four common agent trace formats:
1. **Claude Code JSONL transcripts** (`assistant`/`user`, `tool_use`, `tool_result`, `cache_read_input_tokens`, `cache_creation_input_tokens`, subagent `agentId`)
2. **Codex / OpenAI Agent JSONL** (`function_call`, `function_call_output`, `usage.input_tokens`, `cached_tokens`, `output_tokens`)
3. **OpenTelemetry GenAI JSON** (`resourceSpans[].scopeSpans[].spans[]` with `gen_ai.*` attributes)
4. **Generic Agent and AgentGate Audit Ledger JSONL**

## Quick Start

```bash
# Analyze a trace and print Efficiency Score, cost breakdown, and MAST diagnostics
node ./bin/swarmtrace.js analyze trace.jsonl --fail-on high

# Generate offline HTML5 flamegraph, Markdown scorecard, or GitHub Step Summary
node ./bin/swarmtrace.js analyze trace.jsonl --html > flamegraph.html
node ./bin/swarmtrace.js analyze trace.jsonl --markdown > summary.md
node ./bin/swarmtrace.js analyze trace.jsonl --github-summary

# Export a tailored AgentGate budget & loop-cap policy directly from the trace
node ./bin/swarmtrace.js analyze trace.jsonl --export-policy agentgate.policy.json

# Compare baseline vs. candidate traces (model/prompt A/B diff)
node ./bin/swarmtrace.js diff baseline.jsonl candidate.jsonl --markdown

# Run deterministic CI eval assertions (with optional JUnit XML output)
node ./bin/swarmtrace.js init-eval --out swarmtrace.eval.json
node ./bin/swarmtrace.js eval trace.jsonl --rules swarmtrace.eval.json --junit > eval.xml
```

## MAST Failure-Mode Classifiers

- `ST-LOOP-001`: Consecutive identical `(agent, tool, args)` step-repetition loops with exact wasted USD.
- `ST-THRASH-001`: Repeated tool error thrashing spirals with wasted retry spend.
- `ST-CACHE-001`: Mid-session prompt cache busts (>50% drop in cached read tokens on high-context turns).
- `ST-FANOUT-001`: Unbounded multi-agent swarm token tax (>8x subagent-to-lead token ratio or error-heavy worker sprawl).
- `ST-NOVERIFY-001`: File write/edit calls with zero subsequent test, build, or lint verification.
- `ST-STALL-001`: Severe single-step latency bottlenecks (>=60s or >=45% of session wall time).

## GitHub Action Usage

```yaml
- uses: randysalars/swarmtrace-cli@v0.1.0
  with:
    trace-file: artifacts/agent-trace.jsonl
    rules-file: swarmtrace.eval.json
    fail-on: high
    html-file: swarmtrace-flamegraph.html
    junit-file: swarmtrace-junit.xml
    github-summary: 'true'
```

## Security and Privacy Guarantees

- **100% Offline CLI and Zero-Upload Web Workbench:** `web/_headers` enforces `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'none'`.
- **Automatic Secret Redaction:** API keys, database/HTTP credentials, private keys, and sensitive key values are redacted before writing JSON, Markdown, HTML, JUnit XML, or GitHub Step Summaries.
- **Symlink and Size Guards:** File reads enforce a 25 MiB cap and refuse symlinks via `lstatSync` and `O_NOFOLLOW`.

## Local Verification

```bash
npm test
npm run check
```
