import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { parseTraceContent } from '../src/parsers.js';
import { analyzeTrace } from '../src/analyze.js';
import {
  DEFAULT_EVAL_RULES,
  loadEvalRules,
  evaluateTrace,
  diffTraces,
} from '../src/eval.js';
import {
  formatAnalysisMarkdown,
  formatAnalysisHtml,
  formatEvalJunit,
} from '../src/formatters.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'swarmtrace-edf-test-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function makeAnalysis(events, sessionId = 'sess-1') {
  const trace = parseTraceContent(
    events.map((e) => JSON.stringify({ sessionId, model: 'claude-sonnet', ...e })).join('\n')
  );
  return analyzeTrace(trace);
}

describe('eval: diffTraces', () => {
  it('computes deltas, newFindings, resolvedFindings, tools, and improved/regressed/neutral verdicts', () => {
    const loopedBaseline = makeAnalysis([
      {
        toolName: 'read_file',
        args: { path: 'a.js' },
        ok: true,
        durationMs: 100,
        inputTokens: 10000,
        outputTokens: 1000,
        cacheReadTokens: 0,
      },
      {
        toolName: 'read_file',
        args: { path: 'a.js' },
        ok: true,
        durationMs: 100,
        inputTokens: 10000,
        outputTokens: 1000,
        cacheReadTokens: 0,
      },
      {
        toolName: 'read_file',
        args: { path: 'a.js' },
        ok: true,
        durationMs: 100,
        inputTokens: 10000,
        outputTokens: 1000,
        cacheReadTokens: 0,
      },
      {
        toolName: 'legacy_grep',
        args: { q: 'foo' },
        ok: false,
        error: 'grep failed',
        durationMs: 200,
        inputTokens: 10000,
        outputTokens: 1000,
        cacheReadTokens: 0,
      },
    ], 'base');

    const cleanCandidate = makeAnalysis([
      {
        toolName: 'read_file',
        args: { path: 'a.js' },
        ok: true,
        durationMs: 50,
        inputTokens: 1000,
        outputTokens: 200,
        cacheReadTokens: 9000,
      },
      {
        toolName: 'edit_file',
        args: { path: 'a.js' },
        ok: true,
        durationMs: 80,
        inputTokens: 500,
        outputTokens: 150,
        cacheReadTokens: 9500,
      },
      {
        toolName: 'bash',
        args: { command: 'npm test' },
        ok: true,
        durationMs: 120,
        inputTokens: 500,
        outputTokens: 100,
        cacheReadTokens: 10000,
      },
    ], 'cand');

    const improved = diffTraces(loopedBaseline, cleanCandidate);
    assert.equal(improved.verdict, 'improved');
    assert.equal(improved.scoreDelta, 15);
    assert.equal(improved.errorDelta, -1);
    assert.equal(improved.durationDeltaMs, -250);
    assert.ok(improved.costDeltaUsd < 0);
    assert.ok(improved.costDeltaPct < 0);
    assert.ok(improved.tokenDelta < 0);
    assert.ok(improved.cacheHitDelta > 0.5);
    assert.equal(improved.newFindings.length, 0);
    assert.deepEqual(
      improved.resolvedFindings.map((f) => f.id),
      ['ST-LOOP-001']
    );
    assert.deepEqual(improved.addedTools, ['bash', 'edit_file']);
    assert.deepEqual(improved.removedTools, ['legacy_grep']);

    const regressed = diffTraces(cleanCandidate, loopedBaseline);
    assert.equal(regressed.verdict, 'regressed');
    assert.equal(regressed.scoreDelta, -15);
    assert.equal(regressed.errorDelta, 1);
    assert.deepEqual(
      regressed.newFindings.map((f) => f.id),
      ['ST-LOOP-001']
    );
    assert.equal(regressed.resolvedFindings.length, 0);

    const neutral = diffTraces(cleanCandidate, cleanCandidate);
    assert.equal(neutral.verdict, 'neutral');
    assert.equal(neutral.scoreDelta, 0);
    assert.equal(neutral.costDeltaUsd, 0);
    assert.equal(neutral.tokenDelta, 0);
    assert.equal(neutral.errorDelta, 0);
    assert.equal(neutral.newFindings.length, 0);
    assert.equal(neutral.resolvedFindings.length, 0);
  });
});

describe('eval: evaluateTrace and loadEvalRules', () => {
  it('passes when all thresholds pass', () => {
    const analysis = makeAnalysis([
      {
        toolName: 'edit_file',
        args: { path: 'src/a.js' },
        ok: true,
        durationMs: 100,
        inputTokens: 500,
        outputTokens: 100,
        cacheReadTokens: 8000,
      },
      {
        toolName: 'bash',
        args: { command: 'npm test' },
        ok: true,
        durationMs: 250,
        inputTokens: 500,
        outputTokens: 100,
        cacheReadTokens: 8500,
      },
    ]);

    const res = evaluateTrace(analysis, {
      ...DEFAULT_EVAL_RULES,
      requiredTools: ['edit_file', 'bash'],
      forbiddenTools: ['rm_rf'],
    });

    assert.equal(res.ok, true);
    assert.equal(res.failed, 0);
    assert.equal(res.passed, res.total);
  });

  it('fails with specific check IDs when maxUsd, minCacheHitRate, maxToolErrors, forbiddenTools, and requireVerificationAfterEdit fail', () => {
    const analysis = makeAnalysis([
      {
        toolName: 'forbidden_shell',
        args: { cmd: 'whoami' },
        ok: false,
        error: 'denied',
        durationMs: 50,
        inputTokens: 500000,
        outputTokens: 100000,
        cacheReadTokens: 0,
      },
      {
        toolName: 'edit_file',
        args: { path: 'index.js' },
        ok: false,
        error: 'write error',
        durationMs: 50,
        inputTokens: 500000,
        outputTokens: 100000,
        cacheReadTokens: 0,
      },
    ]);

    const res = evaluateTrace(analysis, {
      version: 1,
      maxUsd: 0.5,
      minCacheHitRate: 0.5,
      maxToolErrors: 1,
      forbiddenTools: ['forbidden_shell'],
      requireVerificationAfterEdit: true,
    });

    assert.equal(res.ok, false);
    const failedIds = new Set(res.checks.filter((c) => !c.passed).map((c) => c.id));
    assert.ok(failedIds.has('maxUsd'));
    assert.ok(failedIds.has('minCacheHitRate'));
    assert.ok(failedIds.has('maxToolErrors'));
    assert.ok(failedIds.has('forbiddenTools'));
    assert.ok(failedIds.has('requireVerificationAfterEdit'));
  });

  it('loadEvalRules validates schema and refuses symlinks', () => {
    withTempDir((dir) => {
      const validPath = path.join(dir, 'valid.eval.json');
      fs.writeFileSync(
        validPath,
        JSON.stringify({ version: 1, maxUsd: 2.5, forbiddenTools: ['sudo'] }),
        'utf8'
      );
      const loaded = loadEvalRules(validPath);
      assert.equal(loaded.maxUsd, 2.5);
      assert.deepEqual(loaded.forbiddenTools, ['sudo']);
      assert.equal(loaded.minScore, DEFAULT_EVAL_RULES.minScore);

      const linkPath = path.join(dir, 'link.eval.json');
      fs.symlinkSync(validPath, linkPath);
      assert.throws(() => loadEvalRules(linkPath), /Refusing to read symlink/);

      const badVersionPath = path.join(dir, 'bad-ver.json');
      fs.writeFileSync(badVersionPath, JSON.stringify({ version: 2 }), 'utf8');
      assert.throws(() => loadEvalRules(badVersionPath), /Unsupported eval rules version/);

      const badBoundPath = path.join(dir, 'bad-bound.json');
      fs.writeFileSync(badBoundPath, JSON.stringify({ minCacheHitRate: 1.5 }), 'utf8');
      assert.throws(() => loadEvalRules(badBoundPath), /Invalid eval rule "minCacheHitRate"/);

      const badArrayPath = path.join(dir, 'bad-arr.json');
      fs.writeFileSync(badArrayPath, JSON.stringify({ forbiddenTools: [''] }), 'utf8');
      assert.throws(() => loadEvalRules(badArrayPath), /Invalid eval rule "forbiddenTools"/);

      const badBoolPath = path.join(dir, 'bad-bool.json');
      fs.writeFileSync(
        badBoolPath,
        JSON.stringify({ requireVerificationAfterEdit: 'yes' }),
        'utf8'
      );
      assert.throws(
        () => loadEvalRules(badBoolPath),
        /Invalid eval rule "requireVerificationAfterEdit"/
      );
    });
  });
});

describe('formatters: Markdown, HTML, and JUnit XML', () => {
  it('formatAnalysisMarkdown escapes pipes/backticks and redacts secrets', () => {
    const apiKey = ['sk', 'ant', 'api03', 'M'.repeat(32)].join('-');
    const analysis = makeAnalysis(
      [
        {
          agent: 'agent|1',
          toolName: 'run`pipe|tool',
          args: { secret: apiKey },
          ok: false,
          error: `Error with \`backtick\` | pipe and ${apiKey}`,
          durationMs: 120,
          inputTokens: 1000,
          outputTokens: 200,
        },
      ],
      `sess|id\`1-${apiKey}`
    );

    const md = formatAnalysisMarkdown(analysis);
    assert.match(md, /sess\\\|id\\`1/);
    assert.match(md, /agent\\\|1/);
    assert.match(md, /run\\`pipe\\\|tool/);
    assert.equal(md.includes(apiKey), false, 'Markdown output must not contain unredacted API key');
    assert.match(md, /\[REDACTED:anthropic_key\]/);
  });

  it('formatAnalysisHtml produces offline HTML5, zero scripts/external assets, escapes XSS, and redacts secrets', () => {
    const ghToken = ['ghp', 'A1B2C3D4E5F6G7H8I9J0K1L2'].join('_');
    const xssScript = '<script>alert(1)</script>';
    const xssAttr = '" onclick="x';

    const analysis = makeAnalysis(
      [
        {
          agent: `worker${xssAttr}`,
          toolName: `tool${xssScript}`,
          args: { token: ghToken },
          ok: false,
          error: `Boom ${xssScript} ${xssAttr} token=${ghToken}`,
          durationMs: 300,
          inputTokens: 2000,
          outputTokens: 300,
        },
      ],
      `sess-${xssScript}-${xssAttr}`
    );

    const html = formatAnalysisHtml(analysis, { version: '0.1.0' });

    assert.match(html, /^<!doctype html>/i);
    assert.equal(/<script\b/i.test(html), false, 'Must contain zero <script> tags');
    assert.equal(/https?:\/\//i.test(html), false, 'Must contain zero external http/https URLs');
    assert.match(html, /default-src 'none'/);

    // Raw XSS payloads must never appear unescaped
    assert.equal(html.includes(xssScript), false);
    assert.equal(html.includes(xssAttr), false);
    assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
    assert.match(html, /&quot; onclick=&quot;x/);

    // Secret must be redacted
    assert.equal(html.includes(ghToken), false);
    assert.match(html, /\[REDACTED:github_token\]/);
  });

  it('formatEvalJunit outputs valid XML testsuite escaping &, <, >, ", and single quotes', () => {
    const evalResult = {
      ok: false,
      passed: 1,
      failed: 1,
      total: 2,
      checks: [
        {
          id: 'okCheck',
          name: 'Pass & Check',
          passed: true,
          actual: 1,
          expected: '<= 2',
          message: 'All good',
        },
        {
          id: 'badCheck',
          name: `Check <tag> & "quotes" 'single'`,
          passed: false,
          actual: `val & < > " '`,
          expected: `<= "5" & 'ok'`,
          message: `Failed <check> & "quoted" 'msg'`,
        },
      ],
    };

    const xml = formatEvalJunit(evalResult);
    assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
    assert.match(xml, /<testsuites name="swarmtrace-eval" tests="2" failures="1">/);
    assert.match(xml, /<testsuite name="swarmtrace-eval" tests="2" failures="1" errors="0">/);
    assert.match(xml, /<\/testsuite>/);
    assert.match(xml, /<\/testsuites>/);

    assert.match(xml, /name="okCheck: Pass &amp; Check"/);
    assert.match(
      xml,
      /name="badCheck: Check &lt;tag&gt; &amp; &quot;quotes&quot; &apos;single&apos;"/
    );
    assert.match(
      xml,
      /message="Failed &lt;check&gt; &amp; &quot;quoted&quot; &apos;msg&apos;"/
    );
    assert.match(xml, /&lt; &gt;/);
  });
});
