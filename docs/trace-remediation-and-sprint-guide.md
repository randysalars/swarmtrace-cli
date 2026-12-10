# Trace Remediation and Sprint Guide

This guide maps every `ST-*` UC Berkeley MAST failure-mode classifier in `swarmtrace-cli` to concrete engineering fixes, runtime `agentgate.policy.json` guardrails, deterministic CI eval gates, and fixed-scope remediation sprints when teams hit recurring agent spend waste.

## Efficiency Score and Severity Model

SwarmTrace starts each trace at `100` points and deducts per triggered `ST-*` finding according to `SEVERITY_RANK` and `DEDUCTIONS` in `src/analyze.js`:

| Severity | Score Deduction | Grade Scale |
| :--- | :--- | :--- |
| `critical` | `-25` | `A`: `>= 90` |
| `high` | `-15` | `B`: `>= 75` |
| `medium` | `-7` | `C`: `>= 60` |
| `low` | `-3` | `D`: `>= 40`, `F`: `< 40` |

Total wasted spend (`totalWastedUsd`) combines deduplicated exact waste from redundant loop/retry events (`ST-LOOP-001` and `ST-THRASH-001`) plus estimated waste from cache busts (`ST-CACHE-001`) and multi-agent fanout sprawl (`ST-FANOUT-001`), capped at `totalCostUsd`.

## MAST Classifier Remediation Matrix

Every classifier below matches the exact thresholds and waste logic implemented in `src/analyze.js`:

| Rule ID | Title | Exact Trigger Condition (`src/analyze.js`) | Severity Logic | Primary Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `ST-LOOP-001` | Identical Tool Call Loop | `>= 3` consecutive identical `(agent, toolName, argsFingerprint)` tool calls | `critical` if `maxRunRepeats >= 5` or `loopWastedUsd >= 0.5`; otherwise `high` | Cap `budget.maxConsecutiveRepeats` in `agentgate.policy.json` (`2` when repeats `>= 3`) and add loop-break instructions when identical outputs repeat. |
| `ST-THRASH-001` | Tool Failure Thrashing | `>= 3` consecutive failures or `>= 5` total errors on the same `toolName` | `high` | Inspect error payloads on flagged `thrashTools`, tighten MCP/tool input schemas, and gate failing tools via `tools.requireApproval` or `maxToolErrors` in CI evals. |
| `ST-CACHE-001` | Prompt Cache Bust | Per agent, after reaching `previousPeakCacheRead >= 5000`, a turn drops to `cacheReadTokens < peak * 0.5` while `inputTokens >= 5000` or `cacheWriteTokens >= 5000` | `high` if `cacheWastedUsd >= 0.1`, `cacheBusts.length >= 2`, or any bust has `cacheReadTokens === 0`; otherwise `medium` | Stabilize system prompts, tool definitions, and prefix ordering so KV prefixes stay immutable; enforce `minCacheHitRate` in `swarmtrace.eval.json`. |
| `ST-FANOUT-001` | Multi-Agent Swarm Fanout Tax | With `>= 2` agents, either `workerTokens > 8 * leadAgent.tokens` (`leadAgent` matched on `main`/`lead`/`coordinator`/`orchestrator`, else `agents[0]`) OR `workerAgents.length >= 8` with `workerErrorRate > 0.3` | `high` | Restrict subagent spawning depth, pass concise scoped context instead of full parent transcripts, and cap `budget.maxConcurrent` and `budget.maxCalls`. |
| `ST-NOVERIFY-001` | Unverified File Modifications | `editCount > 0` across edit tools (`write_file`, `edit_file`, `replace_file_content`, `multi_replace_file_content`, `write_to_file`, `edit`, `write`, `multiedit`, `apply_patch`, `str_replace`) with no subsequent verification tool or test/lint/build command before session end | `medium` | Require a verification step (`npm test`, `npm run check`, `pytest`, `cargo test`, `go test`, `tsc`, `eslint`, etc.) after the final edit and enforce `requireVerificationAfterEdit: true`. |
| `ST-STALL-001` | High-Latency Execution Stall | Single event with `durationMs >= 60000` (60s), OR `totalDurationMs >= 30000` with `ev.durationMs / totalDurationMs >= 0.45` | `medium` | Add per-command timeouts, split oversized shell/test invocations, and guard total session latency with `maxDurationMs` in `swarmtrace.eval.json`. |

## Rule-by-Rule Remediation Checklist

### 1. `ST-LOOP-001` (Identical Tool Call Loop)

- **Inspect evidence:** Run `node ./bin/swarmtrace.js analyze trace.jsonl --json` and read `findings[].evidence` (`agent`, `toolName`, `repeats`, `startSeq`, `endSeq`, `wastedUsd`).
- **Fix the root cause:** Return deterministic error or empty-result guidance from the tool so the model receives a clear stop signal instead of retrying identical arguments.
- **Enforce at runtime:** Export `agentgate.policy.json` with `--export-policy`, which sets `budget.maxConsecutiveRepeats` to `2` whenever `maxConsecutiveRepeats >= 3` (otherwise `3`).

### 2. `ST-THRASH-001` (Tool Failure Thrashing)

- **Inspect evidence:** Check `evidence[].toolName`, `totalErrors`, and `maxConsecutiveFailures`.
- **Fix the root cause:** Clarify parameter schemas, required fields, and validation errors in the MCP or tool wrapper so malformed calls fail fast with actionable hints.
- **Enforce at runtime and CI:** `--export-policy` populates `tools.requireApproval` with the sorted unique list of `thrashTools`. Pair that with `maxToolErrors` in `swarmtrace.eval.json`.

### 3. `ST-CACHE-001` (Prompt Cache Bust)

- **Inspect evidence:** Review `evidence[]` (`seq`, `agent`, `previousPeakCacheRead`, `cacheReadTokens`, `inputTokens`, `cacheWriteTokens`, `wastedUsd`).
- **Fix the root cause:** Stop mutating timestamps, dynamic tool lists, or system-prompt prefixes mid-session. Keep static instructions and schemas pinned at the top of the prompt.
- **Enforce in CI:** Set `minCacheHitRate` in `swarmtrace.eval.json` (default `0.25`) and track `cacheHitDelta` with `swarmtrace diff`.

### 4. `ST-FANOUT-001` (Multi-Agent Swarm Fanout Tax)

- **Inspect evidence:** Check `evidence` (`leadAgent`, `leadTokens`, `workerCount`, `workerTokens`, `workerErrorRate`).
- **Fix the root cause:** Replace open-ended parallel worker fanout with bounded task queues, require the coordinator to summarize tasks before delegation, and prune failing worker retries.
- **Enforce at runtime:** Enforce `budget.maxCalls`, `budget.maxUsd`, and `budget.maxConcurrent` (`4` by default) in `agentgate.policy.json`.

### 5. `ST-NOVERIFY-001` (Unverified File Modifications)

- **Inspect evidence:** Check `editCount` and `lastEditSeq` in `findings[].evidence`.
- **Fix the root cause:** Update agent system instructions or hooks so every file edit batch concludes with a test, typecheck, lint, or build command recognized by `VERIFY_TOOL_NAMES` or `VERIFY_CMD_RE`.
- **Enforce in CI:** Keep `requireVerificationAfterEdit: true` in `swarmtrace.eval.json` (enabled by default).

### 6. `ST-STALL-001` (High-Latency Execution Stall)

- **Inspect evidence:** Review `evidence[]` (`seq`, `toolName`, `durationMs`).
- **Fix the root cause:** Bound long-running commands (watch modes, unindexed searches, hanging MCP calls) with explicit timeouts and non-interactive flags.
- **Enforce in CI:** Tune `maxDurationMs` in `swarmtrace.eval.json` (default `300000` ms).

## Workflow: From Trace Findings to AgentGate Policy and CI Evals

Follow this four-step loop to turn a single noisy trace into enforced runtime and CI guardrails.

### Step 1: Analyze and Attribute Cost

Run offline analysis locally or in CI without uploading proprietary traces:

```bash
# Terminal summary + fail gate on high or critical findings
node ./bin/swarmtrace.js analyze trace.jsonl --fail-on high

# Generate offline HTML5 flamegraph or Markdown scorecard
node ./bin/swarmtrace.js analyze trace.jsonl --html > flamegraph.html
node ./bin/swarmtrace.js analyze trace.jsonl --markdown > summary.md
node ./bin/swarmtrace.js analyze trace.jsonl --github-summary

# Optional custom per-1M-token USD pricing overrides
node ./bin/swarmtrace.js analyze trace.jsonl --price-map prices.json
```

`--fail-on <level>` accepts `critical`, `high`, `medium`, `low`, or `none` and exits `1` if any finding meets or exceeds that severity.

### Step 2: Export `agentgate.policy.json` (`--export-policy`)

Generate a tailored runtime policy directly from trace telemetry:

```bash
node ./bin/swarmtrace.js analyze trace.jsonl --export-policy agentgate.policy.json
```

`buildRecommendedPolicy` in `src/analyze.js` derives these exact `version: 1` fields from the trace:

- `budget.maxUsd`: `1.25 * productiveCost` (where `productiveCost = Math.max(0, totalCostUsd - totalWastedUsd)`), falling back to `1.25 * totalCostUsd` or `5.0`, floored at `0.5` USD.
- `budget.maxCalls`: `Math.max(25, Math.ceil(Math.max(1, toolCallCount) * 1.5))`.
- `budget.maxConcurrent`: `4`.
- `budget.maxConsecutiveRepeats`: `2` if the trace hit `maxConsecutiveRepeats >= 3`, otherwise `3`.
- `budget.defaultCallCostUsd`: `Math.max(0.01, totalCostUsd / Math.max(1, toolCallCount))` rounded to 4 decimal places.
- `tools.requireApproval`: sorted unique list of tools flagged by `ST-THRASH-001`.
- `firewall`: enables `blockDestructiveCommands`, `scanToolArguments`, and `blockPromptInjection` (`true`).
- `env`: enables `stripSensitive: true` with safe `allowlist` (`PATH`, `HOME`, `USER`, `SHELL`, `TERM`, `LANG`, `LC_ALL`, `TMPDIR`, `NODE_ENV`) and secret `denyPatterns` (`KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `DATABASE_URL`, `POSTGRES`, `RAILWAY`, `STRIPE`, `AWS_`, `OPENAI_`, `ANTHROPIC_`).

Load the exported `agentgate.policy.json` in `agentgate-cli` to enforce budgets, loop caps, and approval gates before runaway sessions burn tokens.

### Step 3: Lock CI Regression Assertions (`init-eval` and `eval`)

Scaffold a baseline rule file with `init-eval`:

```bash
node ./bin/swarmtrace.js init-eval --out swarmtrace.eval.json
```

`DEFAULT_EVAL_RULES` in `src/eval.js` initializes all 10 deterministic CI checks:

```json
{
  "version": 1,
  "maxUsd": 5.0,
  "maxTokens": 500000,
  "minCacheHitRate": 0.25,
  "maxToolErrors": 3,
  "maxConsecutiveRepeats": 3,
  "minScore": 70,
  "maxDurationMs": 300000,
  "requiredTools": [],
  "forbiddenTools": [],
  "requireVerificationAfterEdit": true
}
```

Run `eval` against candidate traces in CI and emit JUnit XML, Markdown, or JSON:

```bash
node ./bin/swarmtrace.js eval trace.jsonl --rules swarmtrace.eval.json --junit > eval.xml
node ./bin/swarmtrace.js eval trace.jsonl --rules swarmtrace.eval.json --markdown
node ./bin/swarmtrace.js eval trace.jsonl --rules swarmtrace.eval.json --json
```

`eval` exits `1` whenever any check fails. You can also run both analysis and JUnit evals in GitHub Actions via `randysalars/swarmtrace-cli@v0.1.0` (`rules-file`, `junit-file`, `fail-on`, `html-file`, `github-summary`).

### Step 4: Verify Prompt or Model Changes with `diff`

Before promoting a new prompt, model, or MCP server version, compare baseline and candidate traces:

```bash
node ./bin/swarmtrace.js diff baseline.jsonl candidate.jsonl --markdown
node ./bin/swarmtrace.js diff baseline.jsonl candidate.jsonl --json
```

`diffTraces` reports `costDeltaUsd`, `costDeltaPct`, `tokenDelta`, `tokenDeltaPct`, `cacheHitDelta`, `errorDelta`, `durationDeltaMs`, `scoreDelta`, `newFindings`, `resolvedFindings`, `addedTools`, `removedTools`, and an overall `verdict` (`improved`, `regressed`, or `neutral`).

## Fixed-Scope Remediation and Hardening Sprints (AgentOps Kit)

If `swarmtrace` shows recurring `ST-LOOP-001` or `ST-THRASH-001` failures, persistent `ST-CACHE-001` token tax, or unguarded multi-agent `ST-FANOUT-001` sprawl across production workflows, you can hand off remediation through fixed-scope productized engagements at [AgentOps Kit](https://agentops-kit.randy-232.workers.dev):

| Engagement Tier | Price | Turnaround / Scope | Best Fit from SwarmTrace Findings |
| :--- | :--- | :--- | :--- |
| **MCP Schema & Token-Tax Rescue** | `$399` | 48h delivery | High token waste from `ST-CACHE-001` cache busts, `ST-THRASH-001` malformed tool calls, or oversized MCP schemas bloating context. |
| **AI Agent & MCP Hardening Sprint** | `$1,500` (`$750 upfront / $750 on final PR`) | 5-7 days | End-to-end remediation of `ST-LOOP-001`, `ST-FANOUT-001`, `ST-NOVERIFY-001`, and `ST-STALL-001` with `agentgate.policy.json` enforcement and CI `swarmtrace.eval.json` regression gates merged via PR. |
| **Monthly Agent-Ops Care Retainer** | `$450/mo` | Up to 4 reviewed PRs/mo | Ongoing `swarmtrace diff` A/B model/prompt audits, threshold tuning, and continuous guardrail maintenance as tools and models evolve. |

Start a scoped engagement or review deliverables directly at [https://agentops-kit.randy-232.workers.dev](https://agentops-kit.randy-232.workers.dev).
