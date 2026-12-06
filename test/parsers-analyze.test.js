import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  MAX_FILE_BYTES,
  redactSecrets,
  redactObject,
  parseTraceContent,
  parseTraceFile,
} from '../src/parsers.js';
import { analyzeTrace } from '../src/analyze.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'swarmtrace-pa-test-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('parsers: format auto-detection and normalization', () => {
  it('auto-detects and parses Claude Code JSONL transcripts', () => {
    const trace = [
      JSON.stringify({
        type: 'user',
        sessionId: 'cc-sess-01',
        timestamp: '2026-01-10T10:00:00.000Z',
        message: { role: 'user', content: 'Fix the bug' },
      }),
      JSON.stringify({
        type: 'assistant',
        sessionId: 'cc-sess-01',
        timestamp: '2026-01-10T10:00:01.000Z',
        message: {
          role: 'assistant',
          model: 'claude-sonnet-4-5',
          usage: {
            input_tokens: 1200,
            output_tokens: 300,
            cache_read_input_tokens: 8000,
            cache_creation_input_tokens: 500,
          },
          content: [
            {
              type: 'tool_use',
              id: 'toolu_1',
              name: 'read_file',
              input: { path: 'src/index.js' },
            },
          ],
        },
      }),
      JSON.stringify({
        type: 'user',
        sessionId: 'cc-sess-01',
        timestamp: '2026-01-10T10:00:01.250Z',
        toolUseResult: { durationMs: 250 },
        message: {
          role: 'user',
          content: [
            {
              type: 'tool_result',
              tool_use_id: 'toolu_1',
              is_error: false,
              content: 'ok',
            },
          ],
        },
      }),
      JSON.stringify({
        type: 'assistant',
        sessionId: 'cc-sess-01',
        agentId: 'worker-a',
        isSidechain: true,
        timestamp: '2026-01-10T10:00:02.000Z',
        message: {
          role: 'assistant',
          model: 'claude-haiku-4-5',
          usage: {
            input_tokens: 400,
            output_tokens: 100,
            cache_read_input_tokens: 0,
            cache_creation_input_tokens: 0,
          },
          content: [
            {
              type: 'tool_use',
              id: 'toolu_2',
              name: 'bash',
              input: { command: 'npm test' },
            },
          ],
        },
      }),
      JSON.stringify({
        type: 'user',
        sessionId: 'cc-sess-01',
        agentId: 'worker-a',
        timestamp: '2026-01-10T10:00:03.000Z',
        message: {
          role: 'user',
          content: [
            {
              type: 'tool_result',
              tool_use_id: 'toolu_2',
              is_error: true,
              content: 'Test suite failed with exit code 1',
            },
          ],
        },
      }),
    ].join('\n');

    const parsed = parseTraceContent(trace);
    assert.equal(parsed.format, 'claude-code');
    assert.equal(parsed.sessionId, 'cc-sess-01');
    assert.equal(parsed.model, 'claude-sonnet-4-5');
    assert.equal(parsed.parseErrors.length, 0);
    assert.equal(parsed.events.length, 3);

    const readEv = parsed.events[1];
    assert.equal(readEv.agent, 'main');
    assert.equal(readEv.toolName, 'read_file');
    assert.equal(readEv.ok, true);
    assert.equal(readEv.durationMs, 250);
    assert.equal(readEv.inputTokens, 1200);
    assert.equal(readEv.outputTokens, 300);
    assert.equal(readEv.cacheReadTokens, 8000);
    assert.equal(readEv.cacheWriteTokens, 500);

    const failEv = parsed.events[2];
    assert.equal(failEv.agent, 'worker-a');
    assert.equal(failEv.toolName, 'bash');
    assert.equal(failEv.ok, false);
    assert.match(failEv.error, /exit code 1/);
    assert.equal(failEv.durationMs, 1000);
  });

  it('auto-detects and parses Codex/OpenAI JSONL transcripts', () => {
    const trace = [
      JSON.stringify({
        type: 'function_call',
        session_id: 'codex-sess-01',
        call_id: 'call_1',
        name: 'shell',
        arguments: JSON.stringify({ command: 'ls -la' }),
        model: 'gpt-5',
        timestamp: 1700000000,
      }),
      JSON.stringify({
        type: 'function_call_output',
        session_id: 'codex-sess-01',
        call_id: 'call_1',
        output: 'README.md',
        duration_ms: 120,
      }),
      JSON.stringify({
        type: 'response.completed',
        session_id: 'codex-sess-01',
        response: {
          model: 'gpt-5',
          usage: {
            input_tokens: 5000,
            output_tokens: 400,
            input_tokens_details: { cached_tokens: 3000 },
          },
        },
      }),
      JSON.stringify({
        type: 'item.completed',
        session_id: 'codex-sess-01',
        item: {
          type: 'command_execution',
          id: 'cmd_2',
          command: 'npm test',
          exit_code: 1,
          aggregated_output: 'Assertion failed',
          duration_ms: 850,
        },
      }),
    ].join('\n');

    const parsed = parseTraceContent(trace);
    assert.equal(parsed.format, 'codex');
    assert.equal(parsed.sessionId, 'codex-sess-01');
    assert.equal(parsed.model, 'gpt-5');
    assert.equal(parsed.events.length, 2);

    const ev1 = parsed.events[0];
    assert.equal(ev1.toolName, 'shell');
    assert.equal(ev1.ok, true);
    assert.equal(ev1.durationMs, 120);
    // Codex reports cached_tokens as subset of input_tokens: 5000 - 3000 = 2000 uncached
    assert.equal(ev1.inputTokens, 2000);
    assert.equal(ev1.cacheReadTokens, 3000);
    assert.equal(ev1.outputTokens, 400);

    const ev2 = parsed.events[1];
    assert.equal(ev2.toolName, 'command_execution');
    assert.equal(ev2.ok, false);
    assert.equal(ev2.durationMs, 850);
    assert.match(ev2.error, /Assertion failed/);
  });

  it('auto-detects and parses OpenTelemetry GenAI JSON (resourceSpans)', () => {
    const otelDoc = {
      resourceSpans: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: 'swarm-lead' } },
              { key: 'gen_ai.conversation.id', value: { stringValue: 'otel-conv-99' } },
            ],
          },
          scopeSpans: [
            {
              spans: [
                {
                  traceId: 'trace-abc',
                  spanId: 'span-2',
                  startTimeUnixNano: '1700000005000000000',
                  endTimeUnixNano: '1700000006500000000',
                  status: { code: 2, message: 'Timeout calling tool' },
                  attributes: [
                    { key: 'gen_ai.tool.name', value: { stringValue: 'http_fetch' } },
                    { key: 'gen_ai.request.model', value: { stringValue: 'claude-opus-4' } },
                    { key: 'gen_ai.usage.input_tokens', value: { intValue: '1000' } },
                    { key: 'gen_ai.usage.output_tokens', value: { intValue: '200' } },
                    { key: 'gen_ai.usage.cache_read_input_tokens', value: { intValue: '4000' } },
                    { key: 'gen_ai.tool.call.arguments', value: { stringValue: '{"url":"https://example.com"}' } },
                  ],
                },
                {
                  traceId: 'trace-abc',
                  spanId: 'span-1',
                  startTimeUnixNano: '1700000001000000000',
                  endTimeUnixNano: '1700000002000000000',
                  status: { code: 0 },
                  attributes: [
                    { key: 'gen_ai.operation.name', value: { stringValue: 'chat' } },
                    { key: 'gen_ai.response.model', value: { stringValue: 'claude-opus-4' } },
                    { key: 'gen_ai.usage.input_tokens', value: { intValue: '500' } },
                    { key: 'gen_ai.usage.output_tokens', value: { intValue: '150' } },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };

    const parsed = parseTraceContent(JSON.stringify(otelDoc));
    assert.equal(parsed.format, 'otel');
    assert.equal(parsed.sessionId, 'otel-conv-99');
    assert.equal(parsed.model, 'claude-opus-4');
    assert.equal(parsed.events.length, 2);

    // Should be sorted chronologically by startTimeUnixNano
    assert.equal(parsed.events[0].type, 'chat');
    assert.equal(parsed.events[0].durationMs, 1000);
    assert.equal(parsed.events[0].ok, true);

    assert.equal(parsed.events[1].toolName, 'http_fetch');
    assert.equal(parsed.events[1].agent, 'swarm-lead');
    assert.equal(parsed.events[1].durationMs, 1500);
    assert.equal(parsed.events[1].ok, false);
    assert.equal(parsed.events[1].cacheReadTokens, 4000);
    assert.deepEqual(parsed.events[1].redactedArgs, { url: 'https://example.com' });
  });

  it('auto-detects and parses generic / AgentGate JSONL', () => {
    const trace = [
      JSON.stringify({
        sessionId: 'ag-sess-7',
        agent: 'main',
        tool: 'write_file',
        args: { path: 'app.js' },
        decision: 'allow',
        durationMs: 45,
        inputTokens: 1000,
        outputTokens: 250,
        cacheReadTokens: 3000,
        model: 'gpt-4o',
      }),
      JSON.stringify({
        sessionId: 'ag-sess-7',
        agent: 'main',
        tool: 'bash',
        args: { command: 'rm -rf /' },
        decision: 'deny',
        reason: 'Blocked by AgentGate policy',
        durationMs: 5,
        inputTokens: 200,
        outputTokens: 50,
        model: 'gpt-4o',
      }),
    ].join('\n');

    const parsed = parseTraceContent(trace);
    assert.equal(parsed.format, 'generic');
    assert.equal(parsed.sessionId, 'ag-sess-7');
    assert.equal(parsed.model, 'gpt-4o');
    assert.equal(parsed.events.length, 2);
    assert.equal(parsed.events[0].ok, true);
    assert.equal(parsed.events[0].toolName, 'write_file');
    assert.equal(parsed.events[1].ok, false);
    assert.match(parsed.events[1].error, /Blocked by AgentGate policy/);
  });
});

describe('parsers: secret redaction and safe file reading', () => {
  it('redactSecrets strips API keys, DB URIs, HTTP creds, private keys, and sensitive inline KV while preserving ${ENV_VAR}', () => {
    const anthropicKey = ['sk', 'ant', 'api03', 'A'.repeat(32)].join('-');
    const openaiKey = ['sk', 'proj', 'B'.repeat(32)].join('-');
    const ghToken = ['ghp', 'C1D2E3F4G5H6I7J8K9L0M1N2'].join('_');
    const awsKey = ['AKIA', '0123456789ABCDEF'].join('');
    const stripeKey = ['sk', 'live', 'D1E2F3G4H5I6J7K8L9M0'].join('_');
    const slackToken = ['xoxb', '123456789012', 'abcdefghijklmnop'].join('-');
    const googleKey = ['AIza', 'SyA1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q'].join('');
    const dbUri = ['postgres://', 'appuser', ':', 's3cr3tP4ss', '@db.internal:5432/app'].join('');
    const httpCreds = ['https://', 'ci_bot', ':', 'topSecret99', '@registry.internal/pkg'].join('');
    const bearer = ['Bearer', ' ', 'tok_', '9876543210abcdef'].join('');
    const basic = ['Basic', ' ', 'YWRtaW46cGFzc3dvcmQ='].join('');
    const pemBlock = [
      '-----BEGIN ',
      'RSA PRIVATE ',
      'KEY-----\nMIIEowIBAAKCAQEAtest\n-----END ',
      'RSA PRIVATE ',
      'KEY-----',
    ].join('');
    const railwayInline = ['RAILWAY_TOKEN', '=', 'rw_secret_1234567890'].join('');
    const dbInline = ['DATABASE_URL', '=', 'postgres://u:p@h:5432/db'].join('');

    const payload = [
      `anthropic=${anthropicKey}`,
      `openai=${openaiKey}`,
      `gh=${ghToken}`,
      `aws=${awsKey}`,
      `stripe=${stripeKey}`,
      `slack=${slackToken}`,
      `google=${googleKey}`,
      `db=${dbUri}`,
      `http=${httpCreds}`,
      `auth1=${bearer}`,
      `auth2=${basic}`,
      pemBlock,
      railwayInline,
      dbInline,
    ].join('\n');

    const redacted = redactSecrets(payload);

    for (const secret of [
      anthropicKey,
      openaiKey,
      ghToken,
      awsKey,
      stripeKey,
      slackToken,
      googleKey,
      's3cr3tP4ss',
      'topSecret99',
      'tok_9876543210abcdef',
      'YWRtaW46cGFzc3dvcmQ=',
      'MIIEowIBAAKCAQEAtest',
      'rw_secret_1234567890',
    ]) {
      assert.equal(redacted.includes(secret), false, `Expected secret to be redacted: ${secret}`);
    }

    assert.match(redacted, /\[REDACTED:anthropic_key\]/);
    assert.match(redacted, /\[REDACTED:openai_key\]/);
    assert.match(redacted, /\[REDACTED:github_token\]/);
    assert.match(redacted, /\[REDACTED:aws_key\]/);
    assert.match(redacted, /\[REDACTED:stripe_key\]/);
    assert.match(redacted, /\[REDACTED:slack_token\]/);
    assert.match(redacted, /\[REDACTED:google_api_key\]/);
    assert.match(redacted, /\[REDACTED:uri_password\]/);
    assert.match(redacted, /\[REDACTED:bearer_token\]/);
    assert.match(redacted, /\[REDACTED:basic_auth\]/);
    assert.match(redacted, /\[REDACTED:private_key\]/);
    assert.match(redacted, /RAILWAY_TOKEN=\[REDACTED:secret\]/);

    // Preserves ${ENV_VAR} placeholders
    assert.equal(redactSecrets('${MY_API_KEY}'), '${MY_API_KEY}');
    assert.equal(
      redactSecrets('postgres://user:${DB_PASSWORD}@db.internal:5432/app'),
      'postgres://user:${DB_PASSWORD}@db.internal:5432/app'
    );
    assert.equal(
      redactSecrets('Bearer ${API_TOKEN} and RAILWAY_TOKEN=${RAILWAY_TOKEN}'),
      'Bearer ${API_TOKEN} and RAILWAY_TOKEN=${RAILWAY_TOKEN}'
    );
  });

  it('redactObject strips sensitive keys and nested string secrets while preserving ${ENV_VAR}', () => {
    const anthropicKey = ['sk', 'ant', 'api03', 'Z'.repeat(32)].join('-');
    const obj = {
      RAILWAY_TOKEN: 'secret-railway-value',
      DATABASE_URL: 'postgres://user:pass@host:5432/db',
      preservedEnv: {
        RAILWAY_TOKEN: '${RAILWAY_TOKEN}',
        DATABASE_URL: '${DATABASE_URL}',
      },
      nested: {
        note: `Using key ${anthropicKey}`,
        safe: 'hello world',
      },
    };

    const redacted = redactObject(obj);
    assert.equal(redacted.RAILWAY_TOKEN, '[REDACTED:sensitive_key]');
    assert.equal(redacted.DATABASE_URL, '[REDACTED:sensitive_key]');
    assert.equal(redacted.preservedEnv.RAILWAY_TOKEN, '${RAILWAY_TOKEN}');
    assert.equal(redacted.preservedEnv.DATABASE_URL, '${DATABASE_URL}');
    assert.equal(redacted.nested.note.includes(anthropicKey), false);
    assert.match(redacted.nested.note, /\[REDACTED:anthropic_key\]/);
    assert.equal(redacted.nested.safe, 'hello world');
  });

  it('parseTraceFile refuses symlinks and enforces file size bounds', () => {
    withTempDir((dir) => {
      assert.equal(MAX_FILE_BYTES, 25 * 1024 * 1024);

      const realFile = path.join(dir, 'real.jsonl');
      const line = JSON.stringify({ toolName: 'read_file', ok: true, durationMs: 10 });
      fs.writeFileSync(realFile, `${line}\n`, 'utf8');

      const linkFile = path.join(dir, 'link.jsonl');
      fs.symlinkSync(realFile, linkFile);

      assert.throws(() => parseTraceFile(linkFile), /Refusing to read symlink/);
      assert.throws(() => parseTraceFile(realFile, { maxBytes: 10 }), /exceeds 10 byte limit/);

      const okParsed = parseTraceFile(realFile, { maxBytes: 1024 });
      assert.equal(okParsed.events.length, 1);
    });
  });
});

describe('analyze: MAST failure-mode classifiers, scoring, and policy export', () => {
  it('fires ST-LOOP-001 for 4+ consecutive identical tool calls with exact wasted USD and deduction', () => {
    const events = Array.from({ length: 4 }, (_, i) => ({
      seq: i + 1,
      ts: `2026-01-10T10:00:0${i}.000Z`,
      agent: 'main',
      role: 'assistant',
      type: 'tool_call',
      toolName: 'read_file',
      redactedArgs: { path: 'README.md' },
      ok: true,
      durationMs: 20,
      inputTokens: 10000,
      outputTokens: 1000,
      cacheReadTokens: 0,
      cacheWriteTokens: 0,
      model: 'claude-sonnet',
    }));

    const trace = parseTraceContent(events.map((e) => JSON.stringify(e)).join('\n'));
    const analysis = analyzeTrace(trace);

    const finding = analysis.findings.find((f) => f.id === 'ST-LOOP-001');
    assert.ok(finding, 'Expected ST-LOOP-001 finding');
    assert.equal(finding.severity, 'high');
    assert.equal(analysis.findings.length, 1);
    assert.equal(analysis.maxConsecutiveRepeats, 4);

    // Per call cost (claude-sonnet: $3/1M in, $15/1M out): 0.03 + 0.015 = $0.045
    // 3 redundant calls out of 4 -> wastedUsd = 0.135
    assert.ok(Math.abs(finding.wastedUsd - 0.135) < 1e-9);
    assert.ok(Math.abs(analysis.totalWastedUsd - 0.135) < 1e-9);
    assert.equal(analysis.score, 85);
    assert.equal(analysis.grade, 'B');
  });

  it('fires ST-THRASH-001 for 3+ consecutive tool errors with exact wasted USD and deduction', () => {
    const events = [0, 1, 2].map((i) => ({
      agent: 'main',
      toolName: 'http_fetch',
      args: { attempt: i + 1 }, // distinct args so ST-LOOP-001 does not also fire
      ok: false,
      error: `502 Bad Gateway attempt ${i + 1}`,
      durationMs: 100,
      inputTokens: 10000,
      outputTokens: 1000,
      model: 'claude-sonnet',
    }));

    const trace = parseTraceContent(events.map((e) => JSON.stringify(e)).join('\n'));
    const analysis = analyzeTrace(trace);

    const finding = analysis.findings.find((f) => f.id === 'ST-THRASH-001');
    assert.ok(finding, 'Expected ST-THRASH-001 finding');
    assert.equal(finding.severity, 'high');
    assert.equal(analysis.findings.length, 1);

    // 2 redundant failed retries out of 3 -> 2 * 0.045 = 0.09
    assert.ok(Math.abs(finding.wastedUsd - 0.09) < 1e-9);
    assert.ok(Math.abs(analysis.totalWastedUsd - 0.09) < 1e-9);
    assert.equal(analysis.score, 85);
    assert.equal(analysis.grade, 'B');
  });

  it('fires ST-CACHE-001 when prompt cache read drops from 20,000 to 0 with 20,000 uncached input tokens', () => {
    const events = [
      {
        agent: 'main',
        toolName: 'read_file',
        args: { path: 'a.js' },
        ok: true,
        inputTokens: 100,
        outputTokens: 50,
        cacheReadTokens: 20000,
        model: 'claude-sonnet',
      },
      {
        agent: 'main',
        toolName: 'read_file',
        args: { path: 'b.js' },
        ok: true,
        inputTokens: 20000,
        outputTokens: 50,
        cacheReadTokens: 0,
        model: 'claude-sonnet',
      },
    ];

    const trace = parseTraceContent(events.map((e) => JSON.stringify(e)).join('\n'));
    const analysis = analyzeTrace(trace);

    const finding = analysis.findings.find((f) => f.id === 'ST-CACHE-001');
    assert.ok(finding, 'Expected ST-CACHE-001 finding');
    assert.equal(finding.severity, 'high');
    assert.equal(analysis.findings.length, 1);

    // claude-sonnet input=$3/1M, cacheRead=$0.30/1M -> delta $2.70/1M * 20,000 = $0.054
    assert.ok(Math.abs(finding.wastedUsd - 0.054) < 1e-9);
    assert.ok(Math.abs(analysis.totalWastedUsd - 0.054) < 1e-9);
    assert.equal(analysis.score, 85);
    assert.equal(analysis.grade, 'B');
  });

  it('fires ST-FANOUT-001 when subagents burn >8x lead tokens', () => {
    const events = [
      {
        agent: 'main',
        toolName: 'delegate',
        args: { task: 'audit' },
        ok: true,
        inputTokens: 800,
        outputTokens: 200,
        model: 'claude-sonnet',
      },
      {
        agent: 'worker-1',
        toolName: 'read_file',
        args: { path: 'a.js' },
        ok: true,
        inputTokens: 4000,
        outputTokens: 1000,
        model: 'claude-sonnet',
      },
      {
        agent: 'worker-2',
        toolName: 'read_file',
        args: { path: 'b.js' },
        ok: true,
        inputTokens: 4000,
        outputTokens: 1000,
        model: 'claude-sonnet',
      },
    ];

    const trace = parseTraceContent(events.map((e) => JSON.stringify(e)).join('\n'));
    const analysis = analyzeTrace(trace);

    const finding = analysis.findings.find((f) => f.id === 'ST-FANOUT-001');
    assert.ok(finding, 'Expected ST-FANOUT-001 finding');
    assert.equal(finding.severity, 'high');
    assert.equal(analysis.findings.length, 1);
    assert.equal(finding.evidence.leadTokens, 1000);
    assert.equal(finding.evidence.workerTokens, 10000);
    assert.equal(finding.evidence.workerCount, 2);

    // workerCostUsd = 2 * ((4000*3 + 1000*15)/1e6) = 2 * 0.027 = 0.054
    // fanoutWaste = 0.054 * (1 - 8000 / 10000) = 0.0108
    assert.ok(Math.abs(finding.wastedUsd - 0.0108) < 1e-9);
    assert.equal(analysis.score, 85);
    assert.equal(analysis.grade, 'B');
  });

  it('fires ST-NOVERIFY-001 when file edit has zero subsequent test/lint/build command', () => {
    const events = [
      {
        agent: 'main',
        toolName: 'edit_file',
        args: { path: 'src/app.js' },
        ok: true,
        inputTokens: 1000,
        outputTokens: 200,
        model: 'claude-sonnet',
      },
      {
        agent: 'main',
        toolName: 'read_file',
        args: { path: 'README.md' },
        ok: true,
        inputTokens: 500,
        outputTokens: 50,
        model: 'claude-sonnet',
      },
    ];

    const trace = parseTraceContent(events.map((e) => JSON.stringify(e)).join('\n'));
    const analysis = analyzeTrace(trace);

    const finding = analysis.findings.find((f) => f.id === 'ST-NOVERIFY-001');
    assert.ok(finding, 'Expected ST-NOVERIFY-001 finding');
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.wastedUsd, 0);
    assert.equal(analysis.hasVerificationAfterEdit, false);
    assert.equal(analysis.editCount, 1);
    assert.equal(analysis.score, 93);
    assert.equal(analysis.grade, 'A');
  });

  it('fires ST-STALL-001 for a 75,000 ms latency spike', () => {
    const events = [
      {
        agent: 'main',
        toolName: 'bash',
        args: { command: 'sleep 75' },
        ok: true,
        durationMs: 75000,
        inputTokens: 500,
        outputTokens: 50,
        model: 'claude-sonnet',
      },
    ];

    const trace = parseTraceContent(events.map((e) => JSON.stringify(e)).join('\n'));
    const analysis = analyzeTrace(trace);

    const finding = analysis.findings.find((f) => f.id === 'ST-STALL-001');
    assert.ok(finding, 'Expected ST-STALL-001 finding');
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.wastedUsd, 0);
    assert.equal(finding.evidence[0].durationMs, 75000);
    assert.equal(analysis.score, 93);
    assert.equal(analysis.grade, 'A');
  });

  it('scores 100 / Grade A with 0 findings on a clean verified trace and exports valid v1 AgentGate policy', () => {
    const events = [
      {
        sessionId: 'clean-sess-1',
        agent: 'main',
        toolName: 'read_file',
        args: { path: 'src/index.js' },
        ok: true,
        durationMs: 40,
        inputTokens: 500,
        outputTokens: 100,
        cacheReadTokens: 12000,
        model: 'claude-sonnet',
      },
      {
        sessionId: 'clean-sess-1',
        agent: 'main',
        toolName: 'edit_file',
        args: { path: 'src/index.js' },
        ok: true,
        durationMs: 80,
        inputTokens: 400,
        outputTokens: 150,
        cacheReadTokens: 12500,
        model: 'claude-sonnet',
      },
      {
        sessionId: 'clean-sess-1',
        agent: 'main',
        toolName: 'bash',
        args: { command: 'npm test' },
        ok: true,
        durationMs: 900,
        inputTokens: 300,
        outputTokens: 80,
        cacheReadTokens: 13000,
        model: 'claude-sonnet',
      },
    ];

    const trace = parseTraceContent(events.map((e) => JSON.stringify(e)).join('\n'));
    const analysis = analyzeTrace(trace);

    assert.equal(analysis.score, 100);
    assert.equal(analysis.grade, 'A');
    assert.equal(analysis.findings.length, 0);
    assert.equal(analysis.editCount, 1);
    assert.equal(analysis.verificationCount, 1);
    assert.equal(analysis.hasVerificationAfterEdit, true);
    assert.ok(analysis.cacheHitRate > 0.9);

    const policy = analysis.recommendedAgentGatePolicy;
    assert.equal(policy.version, 1);
    assert.equal(typeof policy.budget, 'object');
    assert.equal(typeof policy.budget.maxUsd, 'number');
    assert.ok(policy.budget.maxUsd >= 0.5);
    assert.equal(typeof policy.budget.maxCalls, 'number');
    assert.equal(policy.budget.maxConcurrent, 4);
    assert.equal(policy.budget.maxConsecutiveRepeats, 3);
    assert.equal(typeof policy.firewall, 'object');
    assert.equal(policy.firewall.blockDestructiveCommands, true);
    assert.ok(Array.isArray(policy.tools.requireApproval));
    assert.equal(policy.env.stripSensitive, true);
  });
});
