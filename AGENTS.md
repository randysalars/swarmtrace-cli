# AGENTS.md

Lean repository guide for AI CLI coding agents maintaining `swarmtrace-cli`.

## Architecture
- Pure Node.js ESM (`>=20`) with zero external runtime dependencies.
- `src/parsers.js`: Auto-detecting offline parsers for Claude Code JSONL, Codex/OpenAI JSONL, OpenTelemetry GenAI JSON, and generic/AgentGate JSONL, plus automatic secret redaction.
- `src/analyze.js`: Model pricing attribution, prompt cache efficiency analyzer, UC Berkeley MAST failure-mode classifier (`ST-LOOP-001`, `ST-THRASH-001`, `ST-CACHE-001`, `ST-FANOUT-001`, `ST-NOVERIFY-001`, `ST-STALL-001`), efficiency scoring, and recommended `agentgate.policy.json` exporter.
- `src/eval.js`: Deterministic A/B trajectory diffing (`diffTraces`) and CI eval assertion engine (`evaluateTrace`).
- `src/formatters.js`: Text, JSON, Markdown, self-contained HTML5 flamegraph report, and JUnit XML formatters.
- `bin/swarmtrace.js`: Executable CLI entry point (`analyze`, `diff`, `eval`, `init-eval`).
- `web/`: Zero-upload Cloudflare Workers static browser flamegraph workbench (`CSP: connect-src 'none'`, zero external CDN links).
- `action.yml`: Reusable composite GitHub Action passing inputs strictly via `env:`.

## Verification Commands
```bash
npm test
npm run check
```

## Hard Guardrails
- Keep zero external runtime dependencies in `package.json`.
- Never log, return, or commit unredacted secrets, PEM blocks, or stack traces.
- Keep `web/` 100% self-contained with zero external scripts, fonts, or `innerHTML` sinks.
- Never widen `web/_headers` CSP beyond `connect-src 'none'`.
- Run `npm run check` before committing any change.
