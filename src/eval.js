import { readSafeFile } from './parsers.js';

export const DEFAULT_EVAL_RULES = {
  version: 1,
  maxUsd: 5.0,
  maxTokens: 500000,
  minCacheHitRate: 0.25,
  maxToolErrors: 3,
  maxConsecutiveRepeats: 3,
  minScore: 70,
  maxDurationMs: 300000,
  requiredTools: [],
  forbiddenTools: [],
  requireVerificationAfterEdit: true,
};

function assertNonNegativeFinite(obj, key, maxBound = Infinity) {
  if (!(key in obj) || obj[key] === undefined) return;
  const val = obj[key];
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0 || val > maxBound) {
    throw new Error(`Invalid eval rule "${key}": expected finite number in [0, ${maxBound}]`);
  }
}

function assertStringArray(obj, key) {
  if (!(key in obj) || obj[key] === undefined) return;
  const val = obj[key];
  if (!Array.isArray(val) || val.some((item) => typeof item !== 'string' || item.trim() === '')) {
    throw new Error(`Invalid eval rule "${key}": expected array of non-empty strings`);
  }
}

/**
 * Safely loads and schema-validates an eval rules JSON file (refuses symlinks, enforces 25 MiB cap).
 */
export function loadEvalRules(filePath) {
  const raw = readSafeFile(filePath);
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in eval rules file ${filePath}: ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Eval rules must be a JSON object: ${filePath}`);
  }

  if ('version' in parsed && parsed.version !== 1) {
    throw new Error(`Unsupported eval rules version "${parsed.version}" (expected 1)`);
  }

  assertNonNegativeFinite(parsed, 'maxUsd');
  assertNonNegativeFinite(parsed, 'maxTokens');
  assertNonNegativeFinite(parsed, 'minCacheHitRate', 1);
  assertNonNegativeFinite(parsed, 'maxToolErrors');
  assertNonNegativeFinite(parsed, 'maxConsecutiveRepeats');
  assertNonNegativeFinite(parsed, 'minScore', 100);
  assertNonNegativeFinite(parsed, 'maxDurationMs');
  assertStringArray(parsed, 'requiredTools');
  assertStringArray(parsed, 'forbiddenTools');

  if (
    'requireVerificationAfterEdit' in parsed &&
    parsed.requireVerificationAfterEdit !== undefined &&
    typeof parsed.requireVerificationAfterEdit !== 'boolean'
  ) {
    throw new Error('Invalid eval rule "requireVerificationAfterEdit": expected boolean');
  }

  return {
    ...DEFAULT_EVAL_RULES,
    ...parsed,
    version: 1,
    requiredTools: Array.isArray(parsed.requiredTools)
      ? parsed.requiredTools.slice()
      : DEFAULT_EVAL_RULES.requiredTools.slice(),
    forbiddenTools: Array.isArray(parsed.forbiddenTools)
      ? parsed.forbiddenTools.slice()
      : DEFAULT_EVAL_RULES.forbiddenTools.slice(),
  };
}

/**
 * Evaluates an AnalysisReport deterministically against configured eval rules.
 */
export function evaluateTrace(analysis, rules = DEFAULT_EVAL_RULES) {
  const effective = {
    ...DEFAULT_EVAL_RULES,
    ...(rules && typeof rules === 'object' ? rules : {}),
  };

  const toolCallsByName = new Map();
  let totalToolErrors = 0;
  for (const t of analysis?.tools || []) {
    toolCallsByName.set(t.toolName, t);
    totalToolErrors += t.errors || 0;
  }

  const totalCostUsd = Number(analysis?.totalCostUsd || 0);
  const totalTokens = Number(analysis?.tokens?.total || 0);
  const cacheHitRate = Number(analysis?.cacheHitRate || 0);
  const maxConsecutiveRepeats = Number(analysis?.maxConsecutiveRepeats || 0);
  const score = Number(analysis?.score ?? 100);
  const totalDurationMs = Number(analysis?.totalDurationMs || 0);
  const editCount = Number(analysis?.editCount || 0);
  const hasVerificationAfterEdit = analysis?.hasVerificationAfterEdit !== false;

  const checks = [];

  checks.push({
    id: 'maxUsd',
    name: 'Max Session Cost (USD)',
    passed: totalCostUsd <= effective.maxUsd,
    actual: Number(totalCostUsd.toFixed(6)),
    expected: `<= ${effective.maxUsd}`,
    message:
      totalCostUsd <= effective.maxUsd
        ? `Cost $${totalCostUsd.toFixed(4)} within limit $${effective.maxUsd.toFixed(2)}`
        : `Cost $${totalCostUsd.toFixed(4)} exceeded limit $${effective.maxUsd.toFixed(2)}`,
  });

  checks.push({
    id: 'maxTokens',
    name: 'Max Total Tokens',
    passed: totalTokens <= effective.maxTokens,
    actual: totalTokens,
    expected: `<= ${effective.maxTokens}`,
    message:
      totalTokens <= effective.maxTokens
        ? `Total tokens ${totalTokens} within limit ${effective.maxTokens}`
        : `Total tokens ${totalTokens} exceeded limit ${effective.maxTokens}`,
  });

  checks.push({
    id: 'minCacheHitRate',
    name: 'Min Cache Hit Rate',
    passed: cacheHitRate >= effective.minCacheHitRate,
    actual: Number(cacheHitRate.toFixed(4)),
    expected: `>= ${effective.minCacheHitRate}`,
    message:
      cacheHitRate >= effective.minCacheHitRate
        ? `Cache hit rate ${(cacheHitRate * 100).toFixed(1)}% meets minimum ${(effective.minCacheHitRate * 100).toFixed(1)}%`
        : `Cache hit rate ${(cacheHitRate * 100).toFixed(1)}% below minimum ${(effective.minCacheHitRate * 100).toFixed(1)}%`,
  });

  checks.push({
    id: 'maxToolErrors',
    name: 'Max Tool Errors',
    passed: totalToolErrors <= effective.maxToolErrors,
    actual: totalToolErrors,
    expected: `<= ${effective.maxToolErrors}`,
    message:
      totalToolErrors <= effective.maxToolErrors
        ? `Tool errors ${totalToolErrors} within limit ${effective.maxToolErrors}`
        : `Tool errors ${totalToolErrors} exceeded limit ${effective.maxToolErrors}`,
  });

  checks.push({
    id: 'maxConsecutiveRepeats',
    name: 'Max Consecutive Identical Calls',
    passed: maxConsecutiveRepeats <= effective.maxConsecutiveRepeats,
    actual: maxConsecutiveRepeats,
    expected: `<= ${effective.maxConsecutiveRepeats}`,
    message:
      maxConsecutiveRepeats <= effective.maxConsecutiveRepeats
        ? `Max consecutive repeats ${maxConsecutiveRepeats} within limit ${effective.maxConsecutiveRepeats}`
        : `Max consecutive repeats ${maxConsecutiveRepeats} exceeded limit ${effective.maxConsecutiveRepeats}`,
  });

  checks.push({
    id: 'minScore',
    name: 'Min Efficiency Score',
    passed: score >= effective.minScore,
    actual: score,
    expected: `>= ${effective.minScore}`,
    message:
      score >= effective.minScore
        ? `Score ${score} meets minimum ${effective.minScore}`
        : `Score ${score} below minimum ${effective.minScore}`,
  });

  checks.push({
    id: 'maxDurationMs',
    name: 'Max Duration (ms)',
    passed: totalDurationMs <= effective.maxDurationMs,
    actual: totalDurationMs,
    expected: `<= ${effective.maxDurationMs}`,
    message:
      totalDurationMs <= effective.maxDurationMs
        ? `Duration ${Math.round(totalDurationMs)} ms within limit ${effective.maxDurationMs} ms`
        : `Duration ${Math.round(totalDurationMs)} ms exceeded limit ${effective.maxDurationMs} ms`,
  });

  const requiredTools = Array.isArray(effective.requiredTools) ? effective.requiredTools : [];
  const missingTools = requiredTools.filter((name) => {
    const entry = toolCallsByName.get(name);
    return !entry || entry.calls <= 0;
  });
  checks.push({
    id: 'requiredTools',
    name: 'Required Tools Called',
    passed: missingTools.length === 0,
    actual: requiredTools.filter((name) => !missingTools.includes(name)),
    expected: requiredTools,
    message:
      missingTools.length === 0
        ? requiredTools.length === 0
          ? 'No required tools configured'
          : `All required tools called: ${requiredTools.join(', ')}`
        : `Missing required tool(s): ${missingTools.join(', ')}`,
  });

  const forbiddenTools = Array.isArray(effective.forbiddenTools) ? effective.forbiddenTools : [];
  const usedForbidden = forbiddenTools.filter((name) => {
    const entry = toolCallsByName.get(name);
    return entry && entry.calls > 0;
  });
  checks.push({
    id: 'forbiddenTools',
    name: 'Forbidden Tools Unused',
    passed: usedForbidden.length === 0,
    actual: usedForbidden,
    expected: [],
    message:
      usedForbidden.length === 0
        ? 'No forbidden tools called'
        : `Forbidden tool(s) called: ${usedForbidden.join(', ')}`,
  });

  const verifyOk =
    !effective.requireVerificationAfterEdit || editCount === 0 || hasVerificationAfterEdit;
  checks.push({
    id: 'requireVerificationAfterEdit',
    name: 'Verification After File Edits',
    passed: verifyOk,
    actual: editCount === 0 ? 'no-edits' : hasVerificationAfterEdit ? 'verified' : 'unverified',
    expected: effective.requireVerificationAfterEdit ? 'verified' : 'optional',
    message: verifyOk
      ? editCount === 0
        ? 'No file modifications in trace'
        : 'Verification command executed after last file edit'
      : 'File modifications occurred without subsequent test/lint/build verification',
  });

  const passed = checks.filter((c) => c.passed).length;
  const failed = checks.length - passed;

  return {
    ok: failed === 0,
    passed,
    failed,
    total: checks.length,
    checks,
  };
}

/**
 * Computes deterministic A/B trajectory deltas between a baseline and candidate AnalysisReport.
 */
export function diffTraces(baselineAnalysis, candidateAnalysis) {
  const baseCost = Number(baselineAnalysis?.totalCostUsd || 0);
  const candCost = Number(candidateAnalysis?.totalCostUsd || 0);
  const costDeltaUsd = candCost - baseCost;
  const costDeltaPct =
    baseCost > 0 ? (costDeltaUsd / baseCost) * 100 : candCost > 0 ? 100 : 0;

  const baseTokens = Number(baselineAnalysis?.tokens?.total || 0);
  const candTokens = Number(candidateAnalysis?.tokens?.total || 0);
  const tokenDelta = candTokens - baseTokens;
  const tokenDeltaPct =
    baseTokens > 0 ? (tokenDelta / baseTokens) * 100 : candTokens > 0 ? 100 : 0;

  const baseCache = Number(baselineAnalysis?.cacheHitRate || 0);
  const candCache = Number(candidateAnalysis?.cacheHitRate || 0);
  const cacheHitDelta = candCache - baseCache;

  const baseErrors = Number(baselineAnalysis?.errorCount || 0);
  const candErrors = Number(candidateAnalysis?.errorCount || 0);
  const errorDelta = candErrors - baseErrors;

  const baseDuration = Number(baselineAnalysis?.totalDurationMs || 0);
  const candDuration = Number(candidateAnalysis?.totalDurationMs || 0);
  const durationDeltaMs = candDuration - baseDuration;

  const baseScore = Number(baselineAnalysis?.score ?? 100);
  const candScore = Number(candidateAnalysis?.score ?? 100);
  const scoreDelta = candScore - baseScore;

  const baseFindings = Array.isArray(baselineAnalysis?.findings) ? baselineAnalysis.findings : [];
  const candFindings = Array.isArray(candidateAnalysis?.findings) ? candidateAnalysis.findings : [];

  const baseFindingIds = new Set(baseFindings.map((f) => f.id));
  const candFindingIds = new Set(candFindings.map((f) => f.id));

  const newFindings = candFindings.filter((f) => !baseFindingIds.has(f.id));
  const resolvedFindings = baseFindings.filter((f) => !candFindingIds.has(f.id));

  const baseToolNames = new Set((baselineAnalysis?.tools || []).map((t) => t.toolName));
  const candToolNames = new Set((candidateAnalysis?.tools || []).map((t) => t.toolName));

  const addedTools = Array.from(candToolNames).filter((t) => !baseToolNames.has(t)).sort();
  const removedTools = Array.from(baseToolNames).filter((t) => !candToolNames.has(t)).sort();

  let verdict = 'neutral';
  if (
    newFindings.some((f) => f.severity === 'critical' || f.severity === 'high') ||
    scoreDelta < 0
  ) {
    verdict = 'regressed';
  } else if (scoreDelta > 0 || resolvedFindings.length > newFindings.length) {
    verdict = 'improved';
  } else if (errorDelta > 0 || (costDeltaPct > 10 && costDeltaUsd > 0.005)) {
    verdict = 'regressed';
  } else if (
    errorDelta < 0 ||
    (costDeltaPct < -10 && costDeltaUsd < -0.005) ||
    cacheHitDelta > 0.1
  ) {
    verdict = 'improved';
  }

  return {
    baseline: {
      sessionId: baselineAnalysis?.sessionId || null,
      format: baselineAnalysis?.format || null,
      score: baseScore,
      grade: baselineAnalysis?.grade || null,
      totalCostUsd: baseCost,
      tokens: baseTokens,
      cacheHitRate: baseCache,
      errorCount: baseErrors,
      totalDurationMs: baseDuration,
    },
    candidate: {
      sessionId: candidateAnalysis?.sessionId || null,
      format: candidateAnalysis?.format || null,
      score: candScore,
      grade: candidateAnalysis?.grade || null,
      totalCostUsd: candCost,
      tokens: candTokens,
      cacheHitRate: candCache,
      errorCount: candErrors,
      totalDurationMs: candDuration,
    },
    costDeltaUsd,
    costDeltaPct,
    tokenDelta,
    tokenDeltaPct,
    cacheHitDelta,
    errorDelta,
    durationDeltaMs,
    scoreDelta,
    newFindings,
    resolvedFindings,
    addedTools,
    removedTools,
    verdict,
  };
}
