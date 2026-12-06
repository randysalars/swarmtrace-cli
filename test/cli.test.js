import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'swarmtrace.js');
const PKG_VERSION = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')
).version;

function runCli(args, { env = {}, cwd = REPO_ROOT } = {}) {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    env: { ...process.env, ...env },
    encoding: 'utf8',
  });
  return {
    status: res.status,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'swarmtrace-cli-test-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function writeCleanTrace(filePath) {
  const lines = [
    {
      sessionId: 'cli-clean-1',
      agent: 'main',
      toolName: 'edit_file',
      args: { path: 'src/app.js' },
      ok: true,
      durationMs: 60,
      inputTokens: 500,
      outputTokens: 150,
      cacheReadTokens: 10000,
      model: 'claude-sonnet',
    },
    {
      sessionId: 'cli-clean-1',
      agent: 'main',
      toolName: 'bash',
      args: { command: 'npm test' },
      ok: true,
      durationMs: 300,
      inputTokens: 300,
      outputTokens: 80,
      cacheReadTokens: 10500,
      model: 'claude-sonnet',
    },
  ];
  fs.writeFileSync(filePath, lines.map((l) => JSON.stringify(l)).join('\n') + '\n', 'utf8');
}

function writeLoopedTrace(filePath) {
  const lines = Array.from({ length: 4 }, () => ({
    sessionId: 'cli-loop-1',
    agent: 'main',
    toolName: 'read_file',
    args: { path: 'missing.txt' },
    ok: true,
    durationMs: 50,
    inputTokens: 8000,
    outputTokens: 500,
    cacheReadTokens: 0,
    model: 'claude-sonnet',
  }));
  fs.writeFileSync(filePath, lines.map((l) => JSON.stringify(l)).join('\n') + '\n', 'utf8');
}

describe('cli: help and version', () => {
  it('--help prints usage and exits 0', () => {
    const res = runCli(['--help']);
    assert.equal(res.status, 0);
    assert.match(res.stdout, /Usage:/);
    assert.match(res.stdout, /swarmtrace analyze/);
    assert.match(res.stdout, /swarmtrace eval/);
  });

  it('--version prints dynamic package.json version and exits 0', () => {
    const res = runCli(['--version']);
    assert.equal(res.status, 0);
    assert.equal(res.stdout.trim(), PKG_VERSION);
  });
});

describe('cli: analyze command', () => {
  it('supports --json, --markdown, --html, --github-summary, --export-policy, and --fail-on high', () => {
    withTempDir((dir) => {
      const cleanPath = path.join(dir, 'clean.jsonl');
      const loopPath = path.join(dir, 'loop.jsonl');
      const policyPath = path.join(dir, 'agentgate.policy.json');
      const summaryPath = path.join(dir, 'step-summary.md');

      writeCleanTrace(cleanPath);
      writeLoopedTrace(loopPath);

      // --json + --fail-on high on clean trace -> exit 0
      const jsonRes = runCli(['analyze', cleanPath, '--json', '--fail-on', 'high']);
      assert.equal(jsonRes.status, 0);
      const report = JSON.parse(jsonRes.stdout);
      assert.equal(report.score, 100);
      assert.equal(report.grade, 'A');
      assert.equal(report.findings.length, 0);

      // --markdown + --github-summary + --export-policy
      const mdRes = runCli(
        [
          'analyze',
          cleanPath,
          '--markdown',
          '--github-summary',
          '--export-policy',
          policyPath,
        ],
        { env: { GITHUB_STEP_SUMMARY: summaryPath } }
      );
      assert.equal(mdRes.status, 0);
      assert.match(mdRes.stdout, /## SwarmTrace Scorecard/);

      const summaryContent = fs.readFileSync(summaryPath, 'utf8');
      assert.match(summaryContent, /## SwarmTrace Scorecard/);

      const exportedPolicy = JSON.parse(fs.readFileSync(policyPath, 'utf8'));
      assert.equal(exportedPolicy.version, 1);
      assert.equal(typeof exportedPolicy.budget.maxUsd, 'number');
      assert.equal(exportedPolicy.firewall.blockDestructiveCommands, true);

      // --html
      const htmlRes = runCli(['analyze', cleanPath, '--html']);
      assert.equal(htmlRes.status, 0);
      assert.match(htmlRes.stdout, /^<!DOCTYPE html>/i);
      assert.equal(/<script\b/i.test(htmlRes.stdout), false);

      // --fail-on high on looped trace -> exit 1
      const failRes = runCli(['analyze', loopPath, '--json', '--fail-on', 'high']);
      assert.equal(failRes.status, 1);
      const loopReport = JSON.parse(failRes.stdout);
      assert.ok(loopReport.findings.some((f) => f.id === 'ST-LOOP-001'));
    });
  });
});

describe('cli: diff command', () => {
  it('outputs diff with --json and --markdown', () => {
    withTempDir((dir) => {
      const basePath = path.join(dir, 'baseline.jsonl');
      const candPath = path.join(dir, 'candidate.jsonl');
      writeLoopedTrace(basePath);
      writeCleanTrace(candPath);

      const jsonRes = runCli(['diff', basePath, candPath, '--json']);
      assert.equal(jsonRes.status, 0);
      const diff = JSON.parse(jsonRes.stdout);
      assert.equal(diff.verdict, 'improved');
      assert.equal(diff.scoreDelta, 15);
      assert.ok(diff.resolvedFindings.some((f) => f.id === 'ST-LOOP-001'));

      const mdRes = runCli(['diff', basePath, candPath, '--markdown']);
      assert.equal(mdRes.status, 0);
      assert.match(mdRes.stdout, /SwarmTrace Trajectory Diff/);
      assert.match(mdRes.stdout, /IMPROVED/);
    });
  });
});

describe('cli: init-eval and eval commands', () => {
  it('initializes eval rules and evaluates clean/failing traces with --json and --junit', () => {
    withTempDir((dir) => {
      const rulesPath = path.join(dir, 'swarmtrace.eval.json');
      const cleanPath = path.join(dir, 'clean.jsonl');
      const loopPath = path.join(dir, 'loop.jsonl');
      writeCleanTrace(cleanPath);
      writeLoopedTrace(loopPath);

      const initRes = runCli(['init-eval', '--out', rulesPath]);
      assert.equal(initRes.status, 0);
      assert.ok(fs.existsSync(rulesPath));

      // Refuses overwrite without --force
      const dupRes = runCli(['init-eval', '--out', rulesPath]);
      assert.equal(dupRes.status, 1);
      assert.match(dupRes.stderr, /already exists/);

      // Pass on clean trace
      const evalPassJson = runCli(['eval', cleanPath, '--rules', rulesPath, '--json']);
      assert.equal(evalPassJson.status, 0);
      const passObj = JSON.parse(evalPassJson.stdout);
      assert.equal(passObj.ok, true);
      assert.equal(passObj.failed, 0);

      // Fail on looped trace (cache hit rate 0 < 0.25 and repeats 4 > 3) with --junit
      const evalFailJunit = runCli(['eval', loopPath, '--rules', rulesPath, '--junit']);
      assert.equal(evalFailJunit.status, 1);
      assert.match(evalFailJunit.stdout, /<testsuite name="swarmtrace-eval"/);
      assert.match(evalFailJunit.stdout, /<failure /);
    });
  });
});

describe('cli: security and argument validation guards', () => {
  it('refuses symlink output paths for --export-policy and GITHUB_STEP_SUMMARY', () => {
    withTempDir((dir) => {
      const cleanPath = path.join(dir, 'clean.jsonl');
      writeCleanTrace(cleanPath);

      const realTarget = path.join(dir, 'target.txt');
      fs.writeFileSync(realTarget, 'untouched', 'utf8');

      const policyLink = path.join(dir, 'policy-link.json');
      fs.symlinkSync(realTarget, policyLink);

      const policyRes = runCli(['analyze', cleanPath, '--export-policy', policyLink]);
      assert.equal(policyRes.status, 1);
      assert.match(policyRes.stderr, /Refusing to write to symlink/);
      assert.equal(fs.readFileSync(realTarget, 'utf8'), 'untouched');

      const summaryLink = path.join(dir, 'summary-link.md');
      fs.symlinkSync(realTarget, summaryLink);

      const summaryRes = runCli(['analyze', cleanPath, '--github-summary'], {
        env: { GITHUB_STEP_SUMMARY: summaryLink },
      });
      assert.equal(summaryRes.status, 1);
      assert.match(summaryRes.stderr, /Refusing to write to symlink/);
      assert.equal(fs.readFileSync(realTarget, 'utf8'), 'untouched');
    });
  });

  it('rejects missing required flag values', () => {
    withTempDir((dir) => {
      const cleanPath = path.join(dir, 'clean.jsonl');
      writeCleanTrace(cleanPath);

      for (const args of [
        ['analyze', cleanPath, '--fail-on'],
        ['analyze', cleanPath, '--export-policy='],
        ['analyze', cleanPath, '--price-map'],
        ['eval', cleanPath, '--rules'],
        ['init-eval', '--out'],
      ]) {
        const res = runCli(args);
        assert.equal(res.status, 1, `Expected exit 1 for args: ${args.join(' ')}`);
        assert.match(res.stderr, /Missing value for/);
      }
    });
  });
});
