#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { parseTraceFile, readSafeFile } from '../src/parsers.js';
import { analyzeTrace, SEVERITY_RANK } from '../src/analyze.js';
import { DEFAULT_EVAL_RULES, loadEvalRules, evaluateTrace, diffTraces } from '../src/eval.js';
import {
  formatAnalysisText,
  formatAnalysisJson,
  formatAnalysisMarkdown,
  formatAnalysisHtml,
  formatDiffText,
  formatDiffMarkdown,
  formatEvalText,
  formatEvalMarkdown,
  formatEvalJunit,
} from '../src/formatters.js';

const VALUE_FLAGS = new Set([
  '--fail-on',
  '--export-policy',
  '--price-map',
  '--rules',
  '--out',
]);

const BOOL_FLAGS = new Set([
  '--json',
  '--markdown',
  '--html',
  '--github-summary',
  '--junit',
  '--force',
  '--help',
  '-h',
  '--version',
  '-v',
  '-V',
]);

function readCliVersion() {
  try {
    const pkgRaw = fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8');
    const pkg = JSON.parse(pkgRaw);
    return pkg.version || '0.1.0';
  } catch {
    return '0.1.0';
  }
}

function assertNotSymlink(targetPath) {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to write to symlink: ${targetPath}`);
    }
    if (!st.isFile()) {
      throw new Error(`Target path is not a regular file: ${targetPath}`);
    }
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
}

const MAX_OUTPUT_BYTES = 5 * 1024 * 1024;
const MAX_SUMMARY_BYTES = 1 * 1024 * 1024;

function writeSafeFile(targetPath, content, { append = false, exclusive = false, maxBytes = MAX_OUTPUT_BYTES } = {}) {
  const byteLen = Buffer.byteLength(content, 'utf8');
  if (byteLen > maxBytes) {
    throw new Error(`Refusing to write ${byteLen} bytes to ${targetPath} (exceeds ${maxBytes}-byte limit)`);
  }
  const dir = path.dirname(targetPath);
  if (dir && dir !== '.') {
    fs.mkdirSync(dir, { recursive: true });
  }
  assertNotSymlink(targetPath);

  const noFollow = fs.constants.O_NOFOLLOW || 0;
  let flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | noFollow;
  if (append) {
    flags |= fs.constants.O_APPEND;
  } else if (exclusive) {
    flags |= fs.constants.O_EXCL;
  } else {
    flags |= fs.constants.O_TRUNC;
  }

  let fd;
  try {
    fd = fs.openSync(targetPath, flags, 0o644);
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw new Error(`Refusing to write to symlink: ${targetPath}`);
    }
    throw err;
  }

  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`Target path is not a regular file: ${targetPath}`);
    }
    fs.writeFileSync(fd, content, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function parseArgs(argv) {
  const positionals = [];
  const flags = new Map();
  let endOfFlags = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (endOfFlags) {
      positionals.push(arg);
      continue;
    }
    if (arg === '--') {
      endOfFlags = true;
      continue;
    }

    if (arg.startsWith('-') && arg !== '-') {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        const flagName = arg.slice(0, eqIdx);
        const flagVal = arg.slice(eqIdx + 1);
        if (!VALUE_FLAGS.has(flagName)) {
          throw new Error(`Unknown or non-value flag: ${flagName}`);
        }
        if (flagVal.length === 0) {
          throw new Error(`Missing value for ${flagName}`);
        }
        flags.set(flagName, flagVal);
        continue;
      }

      if (VALUE_FLAGS.has(arg)) {
        if (i + 1 >= argv.length) {
          throw new Error(`Missing value for ${arg}`);
        }
        flags.set(arg, argv[++i]);
        continue;
      }

      if (BOOL_FLAGS.has(arg)) {
        flags.set(arg, true);
        continue;
      }

      throw new Error(`Unknown flag: ${arg}`);
    }

    positionals.push(arg);
  }

  return { positionals, flags };
}

function printHelp() {
  const help = `swarmtrace — Zero-dependency AI agent & multi-agent swarm trace forensics CLI

Usage:
  swarmtrace analyze <file> [options]
  swarmtrace diff <baseline> <candidate> [--json] [--markdown]
  swarmtrace eval <file> [--rules <eval.json>] [--json] [--markdown] [--junit]
  swarmtrace init-eval [--out swarmtrace.eval.json] [--force]
  swarmtrace --help | --version

Analyze options:
  --json                 Output structured JSON AnalysisReport
  --markdown             Output GitHub-Flavored Markdown scorecard
  --html                 Output self-contained offline HTML5 flamegraph report
  --github-summary       Append Markdown scorecard to $GITHUB_STEP_SUMMARY
  --fail-on <level>      Exit 1 if findings >= level (critical|high|medium|low|none)
  --export-policy <out>  Write recommended agentgate.policy.json (v1)
  --price-map <file>     Custom model pricing JSON file (per 1M tokens USD)

Eval options:
  --rules <eval.json>    Path to eval rules JSON (defaults to built-in thresholds)
  --json                 Output JSON eval result
  --markdown             Output Markdown eval table
  --junit                Output JUnit XML report
`;
  process.stdout.write(help);
}

function loadCustomPriceMap(priceMapPath) {
  const raw = readSafeFile(priceMapPath);
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Price map must be a JSON object: ${priceMapPath}`);
  }
  return parsed;
}

function runAnalyze(positionals, flags, version) {
  const tracePath = positionals[0];
  if (!tracePath) {
    throw new Error('Missing <file> argument for analyze');
  }

  const failOn = String(flags.get('--fail-on') || 'none').toLowerCase();
  if (failOn !== 'none' && !(failOn in SEVERITY_RANK)) {
    throw new Error(`Invalid --fail-on level "${failOn}" (expected critical|high|medium|low|none)`);
  }

  const priceMapPath = flags.get('--price-map');
  const customPriceMap = priceMapPath ? loadCustomPriceMap(priceMapPath) : null;

  const trace = parseTraceFile(tracePath);
  const analysis = analyzeTrace(trace, { customPriceMap });

  const exportPolicyPath = flags.get('--export-policy');
  if (exportPolicyPath) {
    writeSafeFile(
      exportPolicyPath,
      `${JSON.stringify(analysis.recommendedAgentGatePolicy, null, 2)}\n`
    );
  }

  if (flags.get('--json')) {
    process.stdout.write(formatAnalysisJson(analysis));
  } else if (flags.get('--markdown')) {
    process.stdout.write(formatAnalysisMarkdown(analysis));
  } else if (flags.get('--html')) {
    process.stdout.write(formatAnalysisHtml(analysis, { version }));
  } else {
    process.stdout.write(formatAnalysisText(analysis));
  }

  if (flags.get('--github-summary')) {
    const summaryPath = process.env.GITHUB_STEP_SUMMARY;
    if (!summaryPath) {
      throw new Error('--github-summary requested, but GITHUB_STEP_SUMMARY is not set');
    }
    writeSafeFile(summaryPath, `${formatAnalysisMarkdown(analysis)}\n`, {
      append: true,
      maxBytes: MAX_SUMMARY_BYTES,
    });
  }

  if (failOn !== 'none') {
    const threshold = SEVERITY_RANK[failOn];
    const breached = analysis.findings.some(
      (f) => (SEVERITY_RANK[f.severity] || 0) >= threshold
    );
    if (breached) {
      return 1;
    }
  }

  return 0;
}

function runDiff(positionals, flags) {
  const baselinePath = positionals[0];
  const candidatePath = positionals[1];
  if (!baselinePath || !candidatePath) {
    throw new Error('Missing <baseline> or <candidate> argument for diff');
  }

  const baselineAnalysis = analyzeTrace(parseTraceFile(baselinePath));
  const candidateAnalysis = analyzeTrace(parseTraceFile(candidatePath));
  const diff = diffTraces(baselineAnalysis, candidateAnalysis);

  if (flags.get('--json')) {
    process.stdout.write(`${JSON.stringify(diff, null, 2)}\n`);
  } else if (flags.get('--markdown')) {
    process.stdout.write(formatDiffMarkdown(diff));
  } else {
    process.stdout.write(formatDiffText(diff));
  }
  return 0;
}

function runEval(positionals, flags) {
  const tracePath = positionals[0];
  if (!tracePath) {
    throw new Error('Missing <file> argument for eval');
  }

  const rulesPath = flags.get('--rules');
  const rules = rulesPath ? loadEvalRules(rulesPath) : DEFAULT_EVAL_RULES;
  const analysis = analyzeTrace(parseTraceFile(tracePath));
  const evalResult = evaluateTrace(analysis, rules);

  if (flags.get('--json')) {
    process.stdout.write(`${JSON.stringify(evalResult, null, 2)}\n`);
  } else if (flags.get('--markdown')) {
    process.stdout.write(formatEvalMarkdown(evalResult));
  } else if (flags.get('--junit')) {
    process.stdout.write(formatEvalJunit(evalResult));
  } else {
    process.stdout.write(formatEvalText(evalResult));
  }

  return evalResult.ok ? 0 : 1;
}

function runInitEval(flags) {
  const outPath = flags.get('--out') || 'swarmtrace.eval.json';
  const force = Boolean(flags.get('--force'));

  if (!force) {
    assertNotSymlink(outPath);
    if (fs.existsSync(outPath)) {
      throw new Error(`Eval rules file already exists: ${outPath} (use --force to overwrite)`);
    }
  }

  writeSafeFile(outPath, `${JSON.stringify(DEFAULT_EVAL_RULES, null, 2)}\n`, {
    exclusive: !force,
  });
  process.stdout.write(`Wrote ${outPath}\n`);
  return 0;
}

function main() {
  const version = readCliVersion();
  const { positionals, flags } = parseArgs(process.argv.slice(2));

  if (flags.get('--version') || flags.get('-v') || flags.get('-V')) {
    process.stdout.write(`${version}\n`);
    return 0;
  }

  if (flags.get('--help') || flags.get('-h') || positionals.length === 0) {
    printHelp();
    return 0;
  }

  const cmd = positionals[0];
  const rest = positionals.slice(1);

  switch (cmd) {
    case 'help':
      printHelp();
      return 0;
    case 'version':
      process.stdout.write(`${version}\n`);
      return 0;
    case 'analyze':
      return runAnalyze(rest, flags, version);
    case 'diff':
      return runDiff(rest, flags);
    case 'eval':
      return runEval(rest, flags);
    case 'init-eval':
      return runInitEval(flags);
    default:
      throw new Error(`Unknown command "${cmd}". Run "swarmtrace --help" for usage.`);
  }
}

try {
  const exitCode = main();
  process.exitCode = exitCode;
} catch (err) {
  process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
}
