export const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export const MODEL_PRICING = {
  'claude-opus': { input: 15.0, output: 75.0, cacheRead: 1.5, cacheWrite: 18.75 },
  'claude-sonnet': { input: 3.0, output: 15.0, cacheRead: 0.3, cacheWrite: 3.75 },
  'claude-haiku': { input: 0.8, output: 4.0, cacheRead: 0.08, cacheWrite: 1.0 },
  'gpt-5': { input: 1.25, output: 10.0, cacheRead: 0.125, cacheWrite: 1.25 },
  'gpt-4o-mini': { input: 0.15, output: 0.6, cacheRead: 0.075, cacheWrite: 0.15 },
  'gpt-4o': { input: 2.5, output: 10.0, cacheRead: 1.25, cacheWrite: 2.5 },
  codex: { input: 1.5, output: 6.0, cacheRead: 0.375, cacheWrite: 1.5 },
  'gemini-pro': { input: 1.25, output: 10.0, cacheRead: 0.3125, cacheWrite: 1.25 },
  'gemini-flash': { input: 0.15, output: 0.6, cacheRead: 0.0375, cacheWrite: 0.15 },
  default: { input: 3.0, output: 15.0, cacheRead: 0.3, cacheWrite: 3.75 },
};

const BUILTIN_MATCH_ORDER = [
  'claude-opus',
  'claude-sonnet',
  'claude-haiku',
  'gpt-4o-mini',
  'gpt-4o',
  'gpt-5',
  'codex',
  'gemini-flash',
  'gemini-pro',
];

const EDIT_TOOL_NAMES = new Set([
  'write_file',
  'edit_file',
  'replace_file_content',
  'multi_replace_file_content',
  'write_to_file',
  'edit',
  'write',
  'multiedit',
  'apply_patch',
  'str_replace',
]);

const VERIFY_TOOL_NAMES = new Set([
  'run_tests',
  'run_test',
  'test',
  'lint',
  'typecheck',
]);

const VERIFY_CMD_RE =
  /\b(?:npm\s+(?:test|t|run\s+(?:test|check|lint|typecheck|build))|pnpm\s+(?:test|check|lint|typecheck|build)|yarn\s+(?:test|check|lint|typecheck|build)|pytest|cargo\s+(?:test|check|clippy)|go\s+test|vitest|jest|mocha|node\s+--test|run_tests|tsc|eslint|ruff|mypy|flake8)\b/i;

function normalizePriceEntry(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const input = Number(entry.input);
  const output = Number(entry.output);
  if (!Number.isFinite(input) || !Number.isFinite(output)) return null;
  const cacheRead = Number.isFinite(Number(entry.cacheRead))
    ? Number(entry.cacheRead)
    : input * 0.1;
  const cacheWrite = Number.isFinite(Number(entry.cacheWrite))
    ? Number(entry.cacheWrite)
    : input;
  return { input, output, cacheRead, cacheWrite };
}

/**
 * Resolves per-1M-token USD pricing for a model name using custom overrides first, then MODEL_PRICING.
 */
export function resolveModelPricing(modelName, customPriceMap = null) {
  const raw = typeof modelName === 'string' ? modelName.trim().toLowerCase() : '';

  if (customPriceMap && typeof customPriceMap === 'object') {
    if (raw) {
      for (const [k, v] of Object.entries(customPriceMap)) {
        if (k.toLowerCase() === raw) {
          const normalized = normalizePriceEntry(v);
          if (normalized) return normalized;
        }
      }
      const sortedKeys = Object.keys(customPriceMap).sort((a, b) => b.length - a.length);
      for (const k of sortedKeys) {
        if (k.toLowerCase() !== 'default' && raw.includes(k.toLowerCase())) {
          const normalized = normalizePriceEntry(customPriceMap[k]);
          if (normalized) return normalized;
        }
      }
    }
    if (customPriceMap.default) {
      const normalized = normalizePriceEntry(customPriceMap.default);
      if (normalized) return normalized;
    }
  }

  if (raw) {
    if (MODEL_PRICING[raw]) return MODEL_PRICING[raw];

    for (const key of BUILTIN_MATCH_ORDER) {
      if (raw.includes(key)) {
        return MODEL_PRICING[key];
      }
    }

    if (raw.includes('opus')) return MODEL_PRICING['claude-opus'];
    if (raw.includes('sonnet')) return MODEL_PRICING['claude-sonnet'];
    if (raw.includes('haiku')) return MODEL_PRICING['claude-haiku'];
    if (raw.includes('gemini') && raw.includes('flash')) return MODEL_PRICING['gemini-flash'];
    if (raw.includes('gemini') && raw.includes('pro')) return MODEL_PRICING['gemini-pro'];
    if (raw.includes('o3') || raw.includes('o4')) return MODEL_PRICING.codex;
  }

  return MODEL_PRICING.default;
}

function computeEventCost(ev, pricing) {
  if (typeof ev.explicitCostUsd === 'number' && Number.isFinite(ev.explicitCostUsd)) {
    return ev.explicitCostUsd;
  }
  return (
    (ev.inputTokens * pricing.input +
      ev.outputTokens * pricing.output +
      ev.cacheReadTokens * pricing.cacheRead +
      ev.cacheWriteTokens * pricing.cacheWrite) /
    1_000_000
  );
}

function isEditToolCall(ev) {
  if (!ev.toolName) return false;
  return EDIT_TOOL_NAMES.has(ev.toolName.toLowerCase());
}

function isVerificationCommand(ev) {
  if (!ev.toolName) return false;
  const lowerTool = ev.toolName.toLowerCase();
  if (VERIFY_TOOL_NAMES.has(lowerTool)) return true;

  if (ev.redactedArgs !== null && ev.redactedArgs !== undefined) {
    const argsText =
      typeof ev.redactedArgs === 'string'
        ? ev.redactedArgs
        : ev.redactedArgs.command ||
          ev.redactedArgs.cmd ||
          ev.redactedArgs.CommandLine ||
          ev.redactedArgs.script ||
          JSON.stringify(ev.redactedArgs);
    if (typeof argsText === 'string' && VERIFY_CMD_RE.test(argsText)) {
      return true;
    }
  }
  return false;
}

function gradeForScore(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

function buildRecommendedPolicy({
  sessionId,
  totalCostUsd,
  totalWastedUsd,
  tokens,
  toolCallCount,
  maxConsecutiveRepeats,
  thrashTools,
}) {
  const productiveCost = Math.max(0, totalCostUsd - totalWastedUsd);
  const targetBudget =
    productiveCost > 0
      ? productiveCost * 1.25
      : totalCostUsd > 0
        ? totalCostUsd * 1.25
        : 5.0;
  const maxSessionUsd = Math.max(0.5, Number(targetBudget.toFixed(2)));
  const maxTokensPerSession = Math.max(
    50000,
    Math.ceil(((tokens.total || 100000) * 1.25) / 10000) * 10000
  );
  const maxToolCallsPerSession = Math.max(25, Math.ceil(Math.max(1, toolCallCount) * 1.5));

  const defaultCallCostUsd = Number(
    Math.max(0.01, totalCostUsd / Math.max(1, toolCallCount)).toFixed(4)
  );
  const requireApproval = [...new Set(thrashTools)].sort();

  return {
    version: 1,
    budget: {
      maxUsd: maxSessionUsd,
      maxCalls: maxToolCallsPerSession,
      maxConcurrent: 4,
      maxConsecutiveRepeats: maxConsecutiveRepeats >= 3 ? 2 : 3,
      defaultCallCostUsd,
      toolCosts: {},
    },
    firewall: {
      blockDestructiveCommands: true,
      scanToolArguments: true,
      blockPromptInjection: true,
    },
    tools: {
      allow: [],
      deny: [],
      requireApproval,
    },
    commands: {
      allowPatterns: [],
      denyPatterns: [],
    },
    env: {
      stripSensitive: true,
      allowlist: ['PATH', 'HOME', 'USER', 'SHELL', 'TERM', 'LANG', 'LC_ALL', 'TMPDIR', 'NODE_ENV'],
      denyPatterns: ['KEY', 'SECRET', 'TOKEN', 'PASSWORD', 'DATABASE_URL', 'POSTGRES', 'RAILWAY', 'STRIPE', 'AWS_', 'OPENAI_', 'ANTHROPIC_'],
    },
  };
}

/**
 * Analyzes a normalized trace for token costs, cache efficiency, MAST failure modes, and scoring.
 */
export function analyzeTrace(normalizedTrace, options = {}) {
  const customPriceMap = options.customPriceMap ?? options.priceMap ?? null;
  const traceEvents = Array.isArray(normalizedTrace?.events) ? normalizedTrace.events : [];
  const defaultModel = normalizedTrace?.model || null;

  let totalCostUsd = 0;
  let totalInput = 0;
  let totalOutput = 0;
  let totalCacheRead = 0;
  let totalCacheWrite = 0;
  let totalDurationMs = 0;
  let errorCount = 0;
  let toolCallCount = 0;

  let minTsMs = Infinity;
  let maxTsMs = -Infinity;

  const toolMap = new Map();
  const agentMap = new Map();
  const analyzedEvents = [];

  for (const ev of traceEvents) {
    const model = ev.model || defaultModel;
    const pricing = resolveModelPricing(model, customPriceMap);
    const costUsd = computeEventCost(ev, pricing);
    totalCostUsd += costUsd;

    const input = ev.inputTokens || 0;
    const output = ev.outputTokens || 0;
    const cacheRead = ev.cacheReadTokens || 0;
    const cacheWrite = ev.cacheWriteTokens || 0;
    const eventTokens = input + output + cacheRead + cacheWrite;
    const durationMs = ev.durationMs || 0;

    totalInput += input;
    totalOutput += output;
    totalCacheRead += cacheRead;
    totalCacheWrite += cacheWrite;
    totalDurationMs += durationMs;
    if (!ev.ok) errorCount += 1;

    if (ev.ts) {
      const parsedMs = Date.parse(ev.ts);
      if (Number.isFinite(parsedMs)) {
        if (parsedMs < minTsMs) minTsMs = parsedMs;
        if (parsedMs > maxTsMs) maxTsMs = parsedMs;
      }
    }

    const enriched = {
      ...ev,
      model,
      pricing,
      costUsd,
      cumulativeUsd: totalCostUsd,
      totalTokens: eventTokens,
    };
    analyzedEvents.push(enriched);

    const agentName = ev.agent || 'main';
    let agentEntry = agentMap.get(agentName);
    if (!agentEntry) {
      agentEntry = {
        agent: agentName,
        events: 0,
        errors: 0,
        costUsd: 0,
        tokens: 0,
        shareOfCost: 0,
      };
      agentMap.set(agentName, agentEntry);
    }
    agentEntry.events += 1;
    if (!ev.ok) agentEntry.errors += 1;
    agentEntry.costUsd += costUsd;
    agentEntry.tokens += eventTokens;

    if (ev.toolName) {
      toolCallCount += 1;
      let toolEntry = toolMap.get(ev.toolName);
      if (!toolEntry) {
        toolEntry = {
          toolName: ev.toolName,
          calls: 0,
          errors: 0,
          costUsd: 0,
          tokens: 0,
          durationMs: 0,
        };
        toolMap.set(ev.toolName, toolEntry);
      }
      toolEntry.calls += 1;
      if (!ev.ok) toolEntry.errors += 1;
      toolEntry.costUsd += costUsd;
      toolEntry.tokens += eventTokens;
      toolEntry.durationMs += durationMs;
    }
  }

  if (totalDurationMs === 0 && Number.isFinite(minTsMs) && Number.isFinite(maxTsMs) && maxTsMs > minTsMs) {
    totalDurationMs = maxTsMs - minTsMs;
  }

  const tools = Array.from(toolMap.values()).sort(
    (a, b) => b.costUsd - a.costUsd || b.calls - a.calls || a.toolName.localeCompare(b.toolName)
  );

  const agents = Array.from(agentMap.values()).map((a) => ({
    ...a,
    shareOfCost: totalCostUsd > 0 ? a.costUsd / totalCostUsd : 0,
  }));

  const cacheDenom = totalInput + totalCacheRead + totalCacheWrite;
  const cacheHitRate = cacheDenom > 0 ? totalCacheRead / cacheDenom : 0;
  const totalTokens = totalInput + totalOutput + totalCacheRead + totalCacheWrite;

  // --- MAST Failure-Mode Classifiers ---
  const findings = [];
  const exactWastedSeqs = new Map(); // seq -> costUsd (for deduplicated exact waste)
  let estimatedExtraWasteUsd = 0;

  // 1. ST-LOOP-001: >= 3 consecutive identical (agent, toolName, argsFingerprint) calls
  let maxConsecutiveRepeats = 0;
  let currentRun = [];
  const loopRuns = [];

  const flushRun = () => {
    if (currentRun.length > maxConsecutiveRepeats) {
      maxConsecutiveRepeats = currentRun.length;
    }
    if (currentRun.length >= 3) {
      const redundant = currentRun.slice(1);
      let runWasted = 0;
      for (const r of redundant) {
        runWasted += r.costUsd;
        exactWastedSeqs.set(r.seq, r.costUsd);
      }
      loopRuns.push({
        agent: currentRun[0].agent,
        toolName: currentRun[0].toolName,
        repeats: currentRun.length,
        startSeq: currentRun[0].seq,
        endSeq: currentRun[currentRun.length - 1].seq,
        wastedUsd: runWasted,
      });
    }
    currentRun = [];
  };

  for (const ev of analyzedEvents) {
    if (!ev.toolName) {
      flushRun();
      continue;
    }
    if (
      currentRun.length > 0 &&
      currentRun[0].agent === ev.agent &&
      currentRun[0].toolName === ev.toolName &&
      currentRun[0].argsFingerprint === ev.argsFingerprint
    ) {
      currentRun.push(ev);
    } else {
      flushRun();
      currentRun = [ev];
    }
  }
  flushRun();

  if (loopRuns.length > 0) {
    const loopWastedUsd = loopRuns.reduce((s, r) => s + r.wastedUsd, 0);
    let maxRunRepeats = 0;
    for (const r of loopRuns) {
      if (r.repeats > maxRunRepeats) maxRunRepeats = r.repeats;
    }
    const severity = maxRunRepeats >= 5 || loopWastedUsd >= 0.5 ? 'critical' : 'high';
    const topRun = loopRuns.slice().sort((a, b) => b.repeats - a.repeats)[0];
    findings.push({
      id: 'ST-LOOP-001',
      severity,
      title: 'Identical Tool Call Loop',
      message: `Agent "${topRun.agent}" repeated identical "${topRun.toolName}" call ${topRun.repeats} times consecutively (wasted $${loopWastedUsd.toFixed(4)}).`,
      wastedUsd: loopWastedUsd,
      evidence: loopRuns,
    });
  }

  // 2. ST-THRASH-001: >= 3 consecutive failures or >= 5 total errors on same tool
  const toolFailures = new Map();
  const toolConsecFailStreak = new Map();
  const toolMaxFailStreak = new Map();
  const thrashRetryEvents = new Map(); // seq -> event
  const thrashTools = new Set();

  for (const ev of analyzedEvents) {
    if (!ev.toolName) continue;
    const tName = ev.toolName;
    if (!ev.ok) {
      const fails = toolFailures.get(tName) || [];
      fails.push(ev);
      toolFailures.set(tName, fails);

      const streak = toolConsecFailStreak.get(tName) || [];
      streak.push(ev);
      toolConsecFailStreak.set(tName, streak);

      if (streak.length > (toolMaxFailStreak.get(tName) || 0)) {
        toolMaxFailStreak.set(tName, streak.length);
      }
      if (streak.length >= 3) {
        thrashTools.add(tName);
        for (const retryEv of streak.slice(1)) {
          thrashRetryEvents.set(retryEv.seq, retryEv);
        }
      }
    } else {
      toolConsecFailStreak.set(tName, []);
    }
  }

  for (const [tName, fails] of toolFailures.entries()) {
    if (fails.length >= 5) {
      thrashTools.add(tName);
      for (const retryEv of fails.slice(1)) {
        thrashRetryEvents.set(retryEv.seq, retryEv);
      }
    }
  }

  if (thrashTools.size > 0) {
    let thrashWastedUsd = 0;
    for (const retryEv of thrashRetryEvents.values()) {
      thrashWastedUsd += retryEv.costUsd;
      exactWastedSeqs.set(retryEv.seq, retryEv.costUsd);
    }
    const evidence = Array.from(thrashTools).map((tName) => ({
      toolName: tName,
      totalErrors: (toolFailures.get(tName) || []).length,
      maxConsecutiveFailures: toolMaxFailStreak.get(tName) || 0,
    }));
    findings.push({
      id: 'ST-THRASH-001',
      severity: 'high',
      title: 'Tool Failure Thrashing',
      message: `Tool thrashing detected on ${Array.from(thrashTools).join(', ')} (wasted $${thrashWastedUsd.toFixed(4)} on failed retries).`,
      wastedUsd: thrashWastedUsd,
      evidence,
    });
  }

  // 3. ST-CACHE-001: Prompt cache bust per agent
  const agentPeakCache = new Map();
  const cacheBusts = [];

  for (const ev of analyzedEvents) {
    const agentName = ev.agent || 'main';
    const peak = agentPeakCache.get(agentName) || 0;

    if (peak >= 5000 && ev.cacheReadTokens < peak * 0.5 && (ev.inputTokens >= 5000 || ev.cacheWriteTokens >= 5000)) {
      const uncachedWaste =
        ev.inputTokens >= 5000
          ? Math.max(0, (ev.inputTokens * (ev.pricing.input - ev.pricing.cacheRead)) / 1_000_000)
          : 0;
      const writeWaste =
        ev.cacheWriteTokens >= 5000
          ? Math.max(0, (ev.cacheWriteTokens * (ev.pricing.cacheWrite - ev.pricing.cacheRead)) / 1_000_000)
          : 0;
      const wastedUsd = uncachedWaste + writeWaste;
      cacheBusts.push({
        seq: ev.seq,
        agent: agentName,
        previousPeakCacheRead: peak,
        cacheReadTokens: ev.cacheReadTokens,
        inputTokens: ev.inputTokens,
        cacheWriteTokens: ev.cacheWriteTokens,
        wastedUsd,
      });
    }

    if (ev.cacheReadTokens >= 5000 && ev.cacheReadTokens > peak) {
      agentPeakCache.set(agentName, ev.cacheReadTokens);
    }
  }

  if (cacheBusts.length > 0) {
    const cacheWastedUsd = cacheBusts.reduce((s, b) => s + b.wastedUsd, 0);
    estimatedExtraWasteUsd += cacheWastedUsd;
    const hasZeroCacheDrop = cacheBusts.some((b) => b.cacheReadTokens === 0);
    const severity = cacheWastedUsd >= 0.1 || cacheBusts.length >= 2 || hasZeroCacheDrop ? 'high' : 'medium';
    findings.push({
      id: 'ST-CACHE-001',
      severity,
      title: 'Prompt Cache Bust',
      message: `Prompt cache hit dropped >50% after >=5,000 cached tokens in ${cacheBusts.length} turn(s) (est. wasted $${cacheWastedUsd.toFixed(4)}).`,
      wastedUsd: cacheWastedUsd,
      evidence: cacheBusts,
    });
  }

  // 4. ST-FANOUT-001: Multi-agent swarm token tax
  if (agents.length >= 2) {
    const preferredLead = agents.find((a) =>
      ['main', 'lead', 'coordinator', 'orchestrator'].includes(a.agent.toLowerCase())
    );
    const leadAgent = preferredLead || agents[0];
    const workerAgents = agents.filter((a) => a.agent !== leadAgent.agent);
    const workerTokens = workerAgents.reduce((s, a) => s + a.tokens, 0);
    const workerCostUsd = workerAgents.reduce((s, a) => s + a.costUsd, 0);
    const workerEvents = workerAgents.reduce((s, a) => s + a.events, 0);
    const workerErrors = workerAgents.reduce((s, a) => s + a.errors, 0);
    const workerErrorRate = workerEvents > 0 ? workerErrors / workerEvents : 0;

    const highTokenTax = leadAgent.tokens > 0 && workerTokens > 8 * leadAgent.tokens;
    const chaoticSwarm = workerAgents.length >= 8 && workerErrorRate > 0.3;

    if (highTokenTax || chaoticSwarm) {
      let fanoutWaste = 0;
      if (chaoticSwarm) {
        fanoutWaste = analyzedEvents
          .filter((e) => e.agent !== leadAgent.agent && !e.ok)
          .reduce((s, e) => s + e.costUsd, 0);
      } else if (highTokenTax && workerTokens > 0) {
        fanoutWaste = workerCostUsd * (1 - (8 * leadAgent.tokens) / workerTokens);
      }
      estimatedExtraWasteUsd += fanoutWaste;
      findings.push({
        id: 'ST-FANOUT-001',
        severity: 'high',
        title: 'Multi-Agent Swarm Fanout Tax',
        message: highTokenTax
          ? `Worker agents (${workerAgents.length}) consumed ${workerTokens} tokens vs lead agent "${leadAgent.agent}" ${leadAgent.tokens} tokens (>8x ratio).`
          : `${workerAgents.length} worker agents exhibited ${(workerErrorRate * 100).toFixed(1)}% error rate.`,
        wastedUsd: fanoutWaste,
        evidence: {
          leadAgent: leadAgent.agent,
          leadTokens: leadAgent.tokens,
          workerCount: workerAgents.length,
          workerTokens,
          workerErrorRate,
        },
      });
    }
  }

  // 5. ST-NOVERIFY-001: File edits without subsequent verification command
  let lastEditIdx = -1;
  let editCount = 0;
  let verificationCount = 0;
  let hasVerificationAfterEdit = true;

  for (let i = 0; i < analyzedEvents.length; i++) {
    const ev = analyzedEvents[i];
    if (isEditToolCall(ev)) {
      editCount += 1;
      lastEditIdx = i;
      hasVerificationAfterEdit = false;
    } else if (isVerificationCommand(ev)) {
      verificationCount += 1;
      if (lastEditIdx >= 0 && i > lastEditIdx) {
        hasVerificationAfterEdit = true;
      }
    }
  }

  if (editCount > 0 && !hasVerificationAfterEdit) {
    findings.push({
      id: 'ST-NOVERIFY-001',
      severity: 'medium',
      title: 'Unverified File Modifications',
      message: `${editCount} file-modifying tool call(s) occurred with no subsequent test, lint, or build verification before session end.`,
      wastedUsd: 0,
      evidence: {
        editCount,
        lastEditSeq: analyzedEvents[lastEditIdx]?.seq ?? null,
      },
    });
  }

  // 6. ST-STALL-001: High single-event latency stall
  const stalledEvents = analyzedEvents.filter(
    (ev) =>
      ev.durationMs >= 60000 ||
      (totalDurationMs >= 30000 && ev.durationMs / totalDurationMs >= 0.45)
  );
  if (stalledEvents.length > 0) {
    const worst = stalledEvents.slice().sort((a, b) => b.durationMs - a.durationMs)[0];
    findings.push({
      id: 'ST-STALL-001',
      severity: 'medium',
      title: 'High-Latency Execution Stall',
      message: `Event #${worst.seq} (${worst.toolName || worst.type}) stalled for ${Math.round(worst.durationMs)} ms.`,
      wastedUsd: 0,
      evidence: stalledEvents.map((e) => ({
        seq: e.seq,
        toolName: e.toolName,
        durationMs: e.durationMs,
      })),
    });
  }

  // Scoring & Waste Totals
  const DEDUCTIONS = { critical: 25, high: 15, medium: 7, low: 3 };
  let score = 100;
  for (const f of findings) {
    score -= DEDUCTIONS[f.severity] || 0;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = gradeForScore(score);

  let exactWasteUsd = 0;
  for (const w of exactWastedSeqs.values()) {
    exactWasteUsd += w;
  }
  const rawWastedUsd = exactWasteUsd + estimatedExtraWasteUsd;
  const totalWastedUsd =
    totalCostUsd > 0 ? Math.min(totalCostUsd, rawWastedUsd) : rawWastedUsd;
  const wastedShare =
    totalCostUsd > 0 ? Math.min(1, Math.max(0, totalWastedUsd / totalCostUsd)) : 0;

  const recommendedAgentGatePolicy = buildRecommendedPolicy({
    sessionId: normalizedTrace?.sessionId || null,
    totalCostUsd,
    totalWastedUsd,
    tokens: {
      input: totalInput,
      output: totalOutput,
      cacheRead: totalCacheRead,
      cacheWrite: totalCacheWrite,
      total: totalTokens,
    },
    toolCallCount,
    maxConsecutiveRepeats,
    thrashTools,
  });

  return {
    format: normalizedTrace?.format || 'generic',
    sessionId: normalizedTrace?.sessionId || null,
    model: defaultModel,
    eventCount: analyzedEvents.length,
    toolCallCount,
    errorCount,
    totalCostUsd,
    totalWastedUsd,
    wastedShare,
    totalDurationMs,
    cacheHitRate,
    tokens: {
      input: totalInput,
      output: totalOutput,
      cacheRead: totalCacheRead,
      cacheWrite: totalCacheWrite,
      total: totalTokens,
    },
    tools,
    agents,
    findings,
    maxConsecutiveRepeats,
    editCount,
    verificationCount,
    hasVerificationAfterEdit,
    score,
    grade,
    recommendedAgentGatePolicy,
    events: analyzedEvents,
    parseErrors: Array.isArray(normalizedTrace?.parseErrors)
      ? normalizedTrace.parseErrors
      : [],
  };
}
