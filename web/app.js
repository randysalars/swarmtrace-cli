'use strict';

(() => {
  // ---------------------------------------------------------------------------
  // Pricing Table (Public list rates, USD per 1M tokens)
  // ---------------------------------------------------------------------------
  const MODEL_RATES = [
    {
      match: /opus/i,
      label: 'claude-opus-4',
      input: 15.0,
      output: 75.0,
      cacheRead: 1.5,
      cacheWrite: 18.75,
    },
    {
      match: /haiku/i,
      label: 'claude-haiku-3.5',
      input: 0.8,
      output: 4.0,
      cacheRead: 0.08,
      cacheWrite: 1.0,
    },
    {
      match: /sonnet|claude/i,
      label: 'claude-sonnet-4',
      input: 3.0,
      output: 15.0,
      cacheRead: 0.3,
      cacheWrite: 3.75,
    },
    {
      match: /o3|o1/i,
      label: 'openai-o3',
      input: 10.0,
      output: 40.0,
      cacheRead: 2.5,
      cacheWrite: 10.0,
    },
    {
      match: /gpt-4o|gpt-4\.1|gpt-5|codex|o4/i,
      label: 'openai-codex',
      input: 2.5,
      output: 10.0,
      cacheRead: 0.625,
      cacheWrite: 2.5,
    },
    {
      match: /gemini.*flash/i,
      label: 'gemini-2.5-flash',
      input: 0.15,
      output: 0.6,
      cacheRead: 0.0375,
      cacheWrite: 0.15,
    },
    {
      match: /gemini/i,
      label: 'gemini-2.5-pro',
      input: 1.25,
      output: 10.0,
      cacheRead: 0.3125,
      cacheWrite: 1.25,
    },
  ];

  const DEFAULT_RATE = {
    label: 'default-llm',
    input: 3.0,
    output: 15.0,
    cacheRead: 0.3,
    cacheWrite: 3.75,
  };

  function resolveModelRate(modelName) {
    const raw = String(modelName || '');
    for (const entry of MODEL_RATES) {
      if (entry.match.test(raw)) {
        return entry;
      }
    }
    return DEFAULT_RATE;
  }

  function estimateCostUsd(modelName, tokens) {
    const rate = resolveModelRate(modelName);
    const inCost = (tokens.inputTokens / 1e6) * rate.input;
    const outCost = (tokens.outputTokens / 1e6) * rate.output;
    const crCost = (tokens.cacheReadTokens / 1e6) * rate.cacheRead;
    const cwCost = (tokens.cacheWriteTokens / 1e6) * rate.cacheWrite;
    return inCost + outCost + crCost + cwCost;
  }

  // ---------------------------------------------------------------------------
  // Secret Redaction (runs before any DOM render or report export)
  // ---------------------------------------------------------------------------
  const PEM_HEADER = '-----BEGIN ' + '(?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE ' + 'KEY-----';
  const PEM_FOOTER = '-----END ' + '[^\\n]+KEY-----';
  const PEM_BLOCK_RE = new RegExp(PEM_HEADER + '[\\s\\S]*?' + PEM_FOOTER, 'g');
  const TOKEN_PREFIX_RE =
    /\b(?:sk-ant-[A-Za-z0-9_-]{8,}|sk-proj-[A-Za-z0-9_-]{8,}|(?:sk|rk)_live_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[A-Z0-9]{12,}|AIza[0-9A-Za-z_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|whsec_[A-Za-z0-9]{12,})\b/g;
  const BEARER_RE = /(Bearer\s+)[A-Za-z0-9._~+/-]{10,}=*/gi;
  const BASIC_AUTH_RE = /(Basic\s+)[A-Za-z0-9+/=]{8,}/gi;
  const URI_CRED_RE = /(\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqp|https?):\/\/[^\s:@"'`<>]+:)([^\s@"'`<>]+)(@[^\s"'`<>]+)/gi;
  const KV_SECRET_RE =
    /\b([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH_KEY|PRIVATE_KEY|DATABASE_URL)[A-Z0-9_]*)\s*([=:])\s*(['"]?)(?!\$\{)([^\s'"`]{6,})\3/gi;

  function redactSecrets(text) {
    if (text === null || text === undefined) return '';
    return String(text)
      .replace(PEM_BLOCK_RE, '[REDACTED:private_key]')
      .replace(TOKEN_PREFIX_RE, '[REDACTED:api_key]')
      .replace(URI_CRED_RE, '$1[REDACTED:uri_password]$3')
      .replace(BEARER_RE, '$1[REDACTED:bearer_token]')
      .replace(BASIC_AUTH_RE, '$1[REDACTED:basic_auth]')
      .replace(KV_SECRET_RE, '$1$2$3[REDACTED:secret]$3');
  }

  // ---------------------------------------------------------------------------
  // Safe DOM Helpers (zero innerHTML / outerHTML / insertAdjacentHTML)
  // ---------------------------------------------------------------------------
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, val] of Object.entries(attrs)) {
        if (val === null || val === undefined || val === false) continue;
        if (key === 'className') {
          node.className = String(val);
        } else if (key === 'textContent') {
          node.textContent = String(val);
        } else if (key === 'dataset' && typeof val === 'object') {
          for (const [dk, dv] of Object.entries(val)) {
            node.dataset[dk] = String(dv);
          }
        } else if (key === 'style' && typeof val === 'object') {
          for (const [sk, sv] of Object.entries(val)) {
            node.style[sk] = String(sv);
          }
        } else if (val === true) {
          node.setAttribute(key, '');
        } else {
          node.setAttribute(key, String(val));
        }
      }
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        for (const nested of child) {
          if (nested !== null && nested !== undefined && nested !== false) {
            node.appendChild(
              typeof nested === 'string' || typeof nested === 'number'
                ? document.createTextNode(String(nested))
                : nested
            );
          }
        }
      } else {
        node.appendChild(
          typeof child === 'string' || typeof child === 'number'
            ? document.createTextNode(String(child))
            : child
        );
      }
    }
    return node;
  }

  function formatUsd(n) {
    const num = Number(n) || 0;
    if (num > 0 && num < 0.01) {
      return '$' + num.toFixed(4);
    }
    return '$' + num.toFixed(2);
  }

  function formatTokens(n) {
    const num = Math.round(Number(n) || 0);
    if (Math.abs(num) >= 1_000_000) {
      return (num / 1_000_000).toFixed(2) + 'M';
    }
    if (Math.abs(num) >= 1000) {
      return (num / 1000).toFixed(1) + 'k';
    }
    return String(num);
  }

  function formatDuration(ms) {
    const num = Number(ms) || 0;
    if (num >= 60_000) {
      return (num / 60_000).toFixed(1) + 'm';
    }
    if (num >= 1000) {
      return (num / 1000).toFixed(2) + 's';
    }
    return Math.round(num) + 'ms';
  }

  function copyText(text, statusEl, label) {
    const clean = String(text || '');
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(clean).then(
        () => {
          if (statusEl) statusEl.textContent = label + ' copied to clipboard.';
        },
        () => {
          fallbackCopy(clean, statusEl, label);
        }
      );
      return;
    }
    fallbackCopy(clean, statusEl, label);
  }

  function fallbackCopy(text, statusEl, label) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    document.body.removeChild(ta);
    if (statusEl) {
      statusEl.textContent = ok
        ? label + ' copied to clipboard.'
        : 'Clipboard permission unavailable; select and copy from the code block.';
    }
  }

  // ---------------------------------------------------------------------------
  // Offline Multi-Format Trace Parser (Claude Code, Codex, OTel, AgentGate)
  // ---------------------------------------------------------------------------
  const VERIFICATION_RE =
    /\b(?:npm\s+test|pnpm\s+test|yarn\s+test|vitest|jest|pytest|cargo\s+test|go\s+test|tsc\b|eslint|ruff\b|npm\s+run\s+(?:test|check|lint|build|typecheck))\b/i;
  const EDIT_TOOL_RE = /^(?:Edit|MultiEdit|Write|str_replace_editor|apply_patch|write_file|edit_file)$/i;
  const SPAWN_TOOL_RE = /^(?:Task|Agent|spawn_agent|subagent|delegate|run_subagent)$/i;

  function summarizeArgs(args) {
    if (args === null || args === undefined) return '';
    if (typeof args === 'string') return redactSecrets(args).slice(0, 200);
    if (typeof args === 'object') {
      const cmd = args.command || args.cmd || args.file_path || args.path || args.query || args.prompt;
      if (typeof cmd === 'string') {
        return redactSecrets(cmd).slice(0, 200);
      }
      try {
        return redactSecrets(JSON.stringify(args)).slice(0, 200);
      } catch {
        return '[object]';
      }
    }
    return redactSecrets(String(args)).slice(0, 200);
  }

  function normalizeArgsForLoop(tool, argsSummary) {
    return String(tool || '').toLowerCase() + '::' + String(argsSummary || '').trim().toLowerCase().slice(0, 120);
  }

  function parseInputRecords(rawText) {
    const trimmed = String(rawText || '').trim();
    if (!trimmed) {
      return { format: 'empty', records: [] };
    }

    // Try full JSON first (OTel resourceSpans, spans array, or single array of events)
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && Array.isArray(parsed.resourceSpans)) {
          return { format: 'otel-genai', records: flattenOtelResourceSpans(parsed.resourceSpans) };
        }
        if (parsed && Array.isArray(parsed.spans)) {
          return { format: 'otel-genai', records: parsed.spans };
        }
        if (Array.isArray(parsed)) {
          return { format: detectArrayFormat(parsed), records: parsed };
        }
        if (parsed && typeof parsed === 'object') {
          return { format: detectRecordFormat(parsed), records: [parsed] };
        }
      } catch {
        // Fall through to JSONL line-by-line parsing
      }
    }

    const lines = trimmed.split(/\r?\n/);
    const records = [];
    for (const line of lines) {
      const clean = line.trim();
      if (!clean) continue;
      try {
        records.push(JSON.parse(clean));
      } catch {
        // Ignore non-JSON commentary lines gracefully
      }
    }
    return { format: detectArrayFormat(records), records };
  }

  function flattenOtelResourceSpans(resourceSpans) {
    const out = [];
    for (const rs of resourceSpans) {
      const scopeSpans = rs?.scopeSpans || rs?.instrumentationLibrarySpans || [];
      for (const ss of scopeSpans) {
        const spans = ss?.spans || [];
        for (const sp of spans) {
          out.push(sp);
        }
      }
    }
    return out;
  }

  function detectRecordFormat(rec) {
    if (!rec || typeof rec !== 'object') return 'generic-jsonl';
    if (rec.attributes && (rec.startTimeUnixNano || rec.traceId || rec.spanId)) return 'otel-genai';
    if (rec.message && (rec.type === 'assistant' || rec.type === 'user' || rec.sessionId)) return 'claude-code';
    if (rec.response?.usage || rec.item?.type === 'function_call' || rec.thread_id) return 'codex-jsonl';
    return 'generic-jsonl';
  }

  function detectArrayFormat(records) {
    for (const rec of records) {
      const fmt = detectRecordFormat(rec);
      if (fmt !== 'generic-jsonl') return fmt;
    }
    return 'generic-jsonl';
  }

  function otelAttrMap(attributes) {
    const map = {};
    if (Array.isArray(attributes)) {
      for (const attr of attributes) {
        if (!attr || !attr.key) continue;
        const v = attr.value || {};
        map[attr.key] =
          v.stringValue ?? v.intValue ?? v.doubleValue ?? v.boolValue ?? JSON.stringify(v);
      }
    } else if (attributes && typeof attributes === 'object') {
      Object.assign(map, attributes);
    }
    return map;
  }

  function normalizeTrace(rawText) {
    const { format, records } = parseInputRecords(rawText);
    const spans = [];
    const pendingToolErrors = new Map();

    // Pre-scan Claude Code user tool_result blocks so errors attach to matching tool_use spans
    for (const rec of records) {
      if (rec?.type === 'user' && Array.isArray(rec?.message?.content)) {
        for (const block of rec.message.content) {
          if (block?.type === 'tool_result' && block.tool_use_id) {
            const contentStr = typeof block.content === 'string'
              ? block.content
              : JSON.stringify(block.content || '');
            const isErr = Boolean(block.is_error) || /\b(?:FAIL|Error:|exit code [1-9]|ENOENT|AssertionError)\b/i.test(contentStr);
            pendingToolErrors.set(block.tool_use_id, {
              isError: isErr,
              output: redactSecrets(contentStr).slice(0, 260),
            });
          }
        }
      }
    }

    let turnCounter = 0;

    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      if (!rec || typeof rec !== 'object') continue;

      // Skip standalone Claude Code user result envelopes (errors already attached)
      if (rec.type === 'user' && Array.isArray(rec?.message?.content)) {
        const onlyToolResults = rec.message.content.every((b) => b?.type === 'tool_result');
        if (onlyToolResults) continue;
      }

      // OTel GenAI Span
      if (rec.attributes && (rec.startTimeUnixNano || rec.spanId || rec.name)) {
        const attrs = otelAttrMap(rec.attributes);
        turnCounter += 1;
        const model = String(attrs['gen_ai.request.model'] || attrs['gen_ai.response.model'] || rec.model || 'claude-sonnet-4');
        const inputTokens = Number(attrs['gen_ai.usage.input_tokens'] || attrs['llm.usage.prompt_tokens'] || 0);
        const outputTokens = Number(attrs['gen_ai.usage.output_tokens'] || attrs['llm.usage.completion_tokens'] || 0);
        const cacheReadTokens = Number(attrs['gen_ai.usage.cache_read_input_tokens'] || 0);
        const cacheWriteTokens = Number(attrs['gen_ai.usage.cache_creation_input_tokens'] || 0);
        const tool = String(attrs['gen_ai.tool.name'] || rec.name || 'llm.call');
        const argsSummary = summarizeArgs(attrs['gen_ai.tool.arguments'] || attrs['gen_ai.prompt'] || '');
        const outputSummary = summarizeArgs(attrs['gen_ai.completion'] || rec.status?.message || '');
        const startNs = Number(rec.startTimeUnixNano || 0);
        const endNs = Number(rec.endTimeUnixNano || 0);
        const durationMs =
          rec.durationMs !== undefined
            ? Number(rec.durationMs)
            : endNs > startNs
              ? (endNs - startNs) / 1e6
              : 1200;
        const isError = rec.status?.code === 'STATUS_CODE_ERROR' || rec.status?.code === 2 || Boolean(rec.error);
        const explicitCost = Number(attrs['gen_ai.usage.cost_usd'] ?? rec.costUsd);
        const costUsd = Number.isFinite(explicitCost)
          ? explicitCost
          : estimateCostUsd(model, { inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens });

        spans.push({
          index: spans.length,
          turn: turnCounter,
          agentId: redactSecrets(String(attrs['gen_ai.agent.name'] || attrs['agent.id'] || 'otel-agent')),
          model: redactSecrets(String(model)),
          tool: redactSecrets(String(tool)),
          argsSummary,
          outputSummary,
          inputTokens,
          outputTokens,
          cacheReadTokens,
          cacheWriteTokens,
          totalTokens: inputTokens + outputTokens + cacheReadTokens + cacheWriteTokens,
          costUsd,
          durationMs,
          status: isError ? 'ERR' : 'OK',
          isError,
          flags: isError ? ['ERR'] : [],
          timestamp: rec.timestamp || null,
          rawRedacted: redactSecrets(JSON.stringify(rec)).slice(0, 320),
        });
        continue;
      }

      // Claude Code Assistant Record
      if (rec.type === 'assistant' && rec.message) {
        turnCounter += 1;
        const usage = rec.message.usage || {};
        const model = String(rec.message.model || rec.model || 'claude-sonnet-4');
        const inputTokens = Number(usage.input_tokens || 0);
        const outputTokens = Number(usage.output_tokens || 0);
        const cacheReadTokens = Number(usage.cache_read_input_tokens || 0);
        const cacheWriteTokens = Number(usage.cache_creation_input_tokens || 0);
        const agentId = String(rec.agentId || rec.subagent || (rec.isSidechain ? 'subagent' : 'orchestrator'));
        const content = Array.isArray(rec.message.content) ? rec.message.content : [];
        const toolUses = content.filter((b) => b?.type === 'tool_use');
        const textBlocks = content.filter((b) => b?.type === 'text').map((b) => b.text || '').join(' ');

        const primaryTool = toolUses[0];
        const tool = primaryTool ? String(primaryTool.name || 'tool_use') : 'assistant.message';
        const argsSummary = primaryTool ? summarizeArgs(primaryTool.input) : summarizeArgs(textBlocks);
        let isError = Boolean(rec.isError || rec.error);
        let outputSummary = summarizeArgs(textBlocks);

        for (const tu of toolUses) {
          const res = pendingToolErrors.get(tu.id);
          if (res) {
            if (res.isError) isError = true;
            if (res.output) outputSummary = res.output;
          }
        }

        const durationMs = Number(rec.durationMs || rec.duration_ms || 1400 + outputTokens * 8);
        const explicitCost = Number(rec.costUsd ?? rec.cost_usd);
        const costUsd = Number.isFinite(explicitCost)
          ? explicitCost
          : estimateCostUsd(model, { inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens });

        const safeAgentId = redactSecrets(agentId);
        const safeModel = redactSecrets(model);
        const safeTool = redactSecrets(tool);

        spans.push({
          index: spans.length,
          turn: turnCounter,
          agentId: safeAgentId,
          model: safeModel,
          tool: safeTool,
          argsSummary,
          outputSummary,
          inputTokens,
          outputTokens,
          cacheReadTokens,
          cacheWriteTokens,
          totalTokens: inputTokens + outputTokens + cacheReadTokens + cacheWriteTokens,
          costUsd,
          durationMs,
          status: isError ? 'ERR' : 'OK',
          isError,
          flags: isError ? ['ERR'] : [],
          timestamp: rec.timestamp || null,
          rawRedacted: redactSecrets(JSON.stringify({ tool: safeTool, args: argsSummary, output: outputSummary })).slice(0, 320),
        });
        continue;
      }

      // Codex / OpenAI / Generic / AgentGate Event
      turnCounter += 1;
      const usage = rec.response?.usage || rec.usage || {};
      const model = String(rec.model || rec.response?.model || 'gpt-4o');
      const cachedFromDetails = Number(usage.input_tokens_details?.cached_tokens || usage.prompt_tokens_details?.cached_tokens || 0);
      const rawIn = Number(rec.inputTokens ?? usage.input_tokens ?? usage.prompt_tokens ?? 0);
      const cacheReadTokens = Number(rec.cacheReadTokens ?? rec.cache_read_input_tokens ?? cachedFromDetails);
      const inputTokens = Math.max(0, rawIn - (cachedFromDetails > 0 && rec.inputTokens === undefined ? cachedFromDetails : 0));
      const outputTokens = Number(rec.outputTokens ?? usage.output_tokens ?? usage.completion_tokens ?? 0);
      const cacheWriteTokens = Number(rec.cacheWriteTokens ?? rec.cache_creation_input_tokens ?? 0);
      const tool = String(
        rec.tool ||
          rec.toolName ||
          rec.item?.name ||
          rec.function?.name ||
          rec.name ||
          rec.event ||
          'agent.step'
      );
      const argsSummary = summarizeArgs(
        rec.args ?? rec.arguments ?? rec.input ?? rec.command ?? rec.item?.arguments ?? rec.message
      );
      const outputSummary = summarizeArgs(rec.output ?? rec.result ?? rec.error ?? '');
      const isError =
        Boolean(rec.isError || rec.error) ||
        rec.status === 'error' ||
        rec.status === 'failed' ||
        rec.ok === false ||
        (typeof rec.exitCode === 'number' && rec.exitCode !== 0);
      const durationMs = Number(rec.durationMs ?? rec.duration_ms ?? rec.latencyMs ?? 900);
      const explicitCost = Number(rec.costUsd ?? rec.cost_usd ?? rec.cost);
      const costUsd = Number.isFinite(explicitCost)
        ? explicitCost
        : estimateCostUsd(model, { inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens });

      const safeAgentId = redactSecrets(String(rec.agentId || rec.agent || rec.worker || 'primary-agent'));
      const safeModel = redactSecrets(String(model));
      const safeTool = redactSecrets(String(tool));

      spans.push({
        index: spans.length,
        turn: turnCounter,
        agentId: safeAgentId,
        model: safeModel,
        tool: safeTool,
        argsSummary,
        outputSummary,
        inputTokens,
        outputTokens,
        cacheReadTokens,
        cacheWriteTokens,
        totalTokens: inputTokens + outputTokens + cacheReadTokens + cacheWriteTokens,
        costUsd,
        durationMs,
        status: isError ? 'ERR' : 'OK',
        isError,
        flags: isError ? ['ERR'] : [],
        timestamp: rec.timestamp || null,
        rawRedacted: redactSecrets(JSON.stringify({ tool: safeTool, args: argsSummary, output: outputSummary })).slice(0, 320),
      });
    }

    return { format, spans };
  }

  // ---------------------------------------------------------------------------
  // MAST 6-Rule Classifier & Efficiency Analyzer
  // ---------------------------------------------------------------------------
  function analyzeTrace(rawText) {
    const { format, spans } = normalizeTrace(rawText);
    if (spans.length === 0) {
      return {
        empty: true,
        format,
        spans: [],
        totals: {
          turns: 0,
          errors: 0,
          totalCostUsd: 0,
          wastedUsd: 0,
          inputTokens: 0,
          outputTokens: 0,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          totalTokens: 0,
          cacheHitRate: 0,
          totalDurationMs: 0,
          maxConsecutiveRepeats: 0,
        },
        models: [],
        agents: [],
        failures: [],
        score: 0,
        grade: 'F',
      };
    }

    const failures = [];
    const spanWaste = new Array(spans.length).fill(0);

    function addSpanWaste(idx, amount) {
      if (idx < 0 || idx >= spans.length) return;
      spanWaste[idx] = Math.min(spans[idx].costUsd, spanWaste[idx] + Math.max(0, amount));
    }

    // 1. ST-LOOP-001: Consecutive identical tool+args loops (>= 3)
    let maxConsecutiveRepeats = 1;
    let runStart = 0;
    for (let i = 1; i <= spans.length; i++) {
      const prev = spans[i - 1];
      const curr = spans[i];
      const same =
        curr &&
        normalizeArgsForLoop(curr.tool, curr.argsSummary) ===
          normalizeArgsForLoop(prev.tool, prev.argsSummary);
      if (!same) {
        const len = i - runStart;
        if (len > maxConsecutiveRepeats) maxConsecutiveRepeats = len;
        if (len >= 3) {
          let loopWaste = 0;
          for (let k = runStart + 1; k < i; k++) {
            spans[k].flags.push('LOOP');
            spans[k].status = 'LOOP';
            loopWaste += spans[k].costUsd;
            addSpanWaste(k, spans[k].costUsd);
          }
          failures.push({
            code: 'ST-LOOP-001',
            severity: 'CRITICAL',
            title: 'Repeated Tool Execution Loop (' + len + 'x consecutive)',
            wastedUsd: loopWaste,
            description:
              'Tool "' +
              prev.tool +
              '" executed ' +
              len +
              ' consecutive times with identical arguments without changing state.',
            evidence:
              'Turns ' +
              spans[runStart].turn +
              '-' +
              spans[i - 1].turn +
              ' | ' +
              prev.tool +
              '(' +
              prev.argsSummary +
              ') -> ' +
              (spans[i - 1].outputSummary || 'repeated output'),
            remediation:
              'Enforce maxConsecutiveRepeats <= 3 in AgentGate policy, require hypothesis/diff change after 2 identical failures, and inject exit-code stderr guidance.',
          });
        }
        runStart = i;
      }
    }

    // 2. ST-THRASH-001: Edit-Fail-Test Thrashing
    const editIndices = [];
    const failedTestIndices = [];
    for (let i = 0; i < spans.length; i++) {
      const sp = spans[i];
      if (EDIT_TOOL_RE.test(sp.tool)) {
        editIndices.push(i);
      } else if (sp.isError && VERIFICATION_RE.test(sp.argsSummary + ' ' + sp.tool)) {
        failedTestIndices.push(i);
      }
    }
    if (editIndices.length >= 1 && failedTestIndices.length >= 3) {
      let thrashWaste = 0;
      for (const idx of failedTestIndices.slice(1)) {
        if (!spans[idx].flags.includes('LOOP')) {
          thrashWaste += spans[idx].costUsd;
          addSpanWaste(idx, spans[idx].costUsd);
        }
      }
      failures.push({
        code: 'ST-THRASH-001',
        severity: 'HIGH',
        title: 'Edit-Fail-Test Thrashing Cycle',
        wastedUsd: thrashWaste,
        description:
          failedTestIndices.length +
          ' failing verification runs observed alongside ' +
          editIndices.length +
          ' file mutations.',
        evidence:
          'First failure at turn ' +
          spans[failedTestIndices[0]].turn +
          ': ' +
          spans[failedTestIndices[0]].argsSummary +
          ' | ' +
          (spans[failedTestIndices[0]].outputSummary || 'non-zero exit'),
        remediation:
          'Add a circuit breaker that pauses edits after 2 consecutive failing test runs and prompts the agent to read full stack traces before editing.',
      });
    }

    // 3. ST-CACHE-001: Prompt Cache Bust / Collapse
    let peakCacheRead = 0;
    let cacheBustEvents = 0;
    let cacheBustWaste = 0;
    let firstBustEvidence = '';
    for (let i = 0; i < spans.length; i++) {
      const sp = spans[i];
      if (sp.cacheReadTokens > peakCacheRead) {
        peakCacheRead = sp.cacheReadTokens;
      }
      if (
        peakCacheRead >= 10000 &&
        sp.cacheReadTokens <= peakCacheRead * 0.15 &&
        (sp.inputTokens >= 10000 || sp.cacheWriteTokens >= 10000)
      ) {
        cacheBustEvents += 1;
        sp.flags.push('CACHE BUST');
        if (sp.status === 'OK') sp.status = 'CACHE BUST';
        const rate = resolveModelRate(sp.model);
        const idealCachedCost = ((sp.inputTokens + sp.cacheWriteTokens) / 1e6) * rate.cacheRead;
        const actualPromptCost =
          (sp.inputTokens / 1e6) * rate.input + (sp.cacheWriteTokens / 1e6) * rate.cacheWrite;
        const extra = Math.max(0, actualPromptCost - idealCachedCost);
        cacheBustWaste += extra;
        addSpanWaste(i, extra);
        if (!firstBustEvidence) {
          firstBustEvidence =
            'Turn ' +
            sp.turn +
            ' (' +
            sp.model +
            '): cache_read dropped from ' +
            formatTokens(peakCacheRead) +
            ' to ' +
            formatTokens(sp.cacheReadTokens) +
            '; uncached input=' +
            formatTokens(sp.inputTokens) +
            ', cache_write=' +
            formatTokens(sp.cacheWriteTokens);
        }
      }
    }
    if (cacheBustEvents > 0) {
      failures.push({
        code: 'ST-CACHE-001',
        severity: cacheBustWaste >= 0.5 ? 'HIGH' : 'MEDIUM',
        title: 'Prompt Cache Bust / Prefix Invalidation (' + cacheBustEvents + ' turn' + (cacheBustEvents > 1 ? 's' : '') + ')',
        wastedUsd: cacheBustWaste,
        description:
          'Warm prompt prefix (' +
          formatTokens(peakCacheRead) +
          ' cached tokens) collapsed mid-session, forcing expensive uncached input or cache re-creation.',
        evidence: firstBustEvidence,
        remediation:
          'Keep system instructions, tool schemas, and prefix context immutable across turns; append dynamic timestamps or state only at the tail of messages.',
      });
    }

    // 4. ST-FANOUT-001: Unbounded Subagent Fan-Out
    const distinctAgents = new Set(spans.map((s) => s.agentId));
    const spawnCalls = spans.filter((s) => SPAWN_TOOL_RE.test(s.tool));
    if (distinctAgents.size >= 4 || spawnCalls.length >= 4) {
      const fanoutWaste = spawnCalls.slice(2).reduce((acc, s) => {
        addSpanWaste(s.index, s.costUsd);
        return acc + s.costUsd;
      }, 0);
      failures.push({
        code: 'ST-FANOUT-001',
        severity: 'HIGH',
        title: 'Excessive Subagent Fan-Out (' + distinctAgents.size + ' agents / ' + spawnCalls.length + ' spawns)',
        wastedUsd: fanoutWaste,
        description:
          'Orchestrator spawned ' +
          spawnCalls.length +
          ' subagent tasks across ' +
          distinctAgents.size +
          ' agent identities, compounding duplicated context costs.',
        evidence:
          'Agents observed: ' +
          Array.from(distinctAgents).slice(0, 6).join(', '),
        remediation:
          'Cap budget.maxConcurrent <= 4 in agentgate.policy.json and batch independent reads before delegating subagents.',
      });
    }

    // 5. ST-NOVERIFY-001: Unverified Code Mutation
    let lastEditIdx = -1;
    for (let i = 0; i < spans.length; i++) {
      if (EDIT_TOOL_RE.test(spans[i].tool)) {
        lastEditIdx = i;
      }
    }
    if (lastEditIdx !== -1) {
      const postEditVerified = spans
        .slice(lastEditIdx + 1)
        .some((s) => !s.isError && VERIFICATION_RE.test(s.argsSummary + ' ' + s.tool));
      if (!postEditVerified) {
        failures.push({
          code: 'ST-NOVERIFY-001',
          severity: 'MEDIUM',
          title: 'Unverified Code Mutation After Final Edit',
          wastedUsd: 0,
          description:
            'Run ended after mutating files at turn ' +
            spans[lastEditIdx].turn +
            ' without a passing test, lint, typecheck, or build command afterward.',
          evidence:
            'Final edit at turn ' +
            spans[lastEditIdx].turn +
            ': ' +
            spans[lastEditIdx].tool +
            '(' +
            spans[lastEditIdx].argsSummary +
            ') with no subsequent passing verification.',
          remediation:
            'Enable requireVerificationAfterEdit in swarmtrace.eval.json and instruct agents to run tests/lint after the final file edit.',
        });
      }
    }

    // 6. ST-STALL-001: Reasoning / Latency Stall
    const stallSpans = spans.filter(
      (s) => s.durationMs >= 45000 || (s.outputTokens >= 4000 && (s.isError || !s.outputSummary))
    );
    if (stallSpans.length > 0) {
      const stallWaste = stallSpans.reduce((acc, s) => {
        const w = s.costUsd * 0.5;
        addSpanWaste(s.index, w);
        return acc + w;
      }, 0);
      failures.push({
        code: 'ST-STALL-001',
        severity: 'MEDIUM',
        title: 'Reasoning / Latency Stall (' + stallSpans.length + ' turn' + (stallSpans.length > 1 ? 's' : '') + ')',
        wastedUsd: stallWaste,
        description:
          'High latency (>=45s) or verbose output (>=4k tokens) without forward progress detected.',
        evidence:
          'Turn ' +
          stallSpans[0].turn +
          ': ' +
          stallSpans[0].tool +
          ' took ' +
          formatDuration(stallSpans[0].durationMs) +
          ' (' +
          formatTokens(stallSpans[0].outputTokens) +
          ' out tokens)',
        remediation:
          'Set tool call timeouts and cap per-turn max output tokens to prevent runaway reasoning stalls.',
      });
    }

    // Totals & Efficiency Score
    let totalCostUsd = 0;
    let inputTokens = 0;
    let outputTokens = 0;
    let cacheReadTokens = 0;
    let cacheWriteTokens = 0;
    let totalDurationMs = 0;
    let errors = 0;
    const modelsSet = new Set();
    const agentsSet = new Set();

    for (const sp of spans) {
      totalCostUsd += sp.costUsd;
      inputTokens += sp.inputTokens;
      outputTokens += sp.outputTokens;
      cacheReadTokens += sp.cacheReadTokens;
      cacheWriteTokens += sp.cacheWriteTokens;
      totalDurationMs += sp.durationMs;
      if (sp.isError) errors += 1;
      if (sp.model) modelsSet.add(sp.model);
      if (sp.agentId) agentsSet.add(sp.agentId);
    }

    const totalTokens = inputTokens + outputTokens + cacheReadTokens + cacheWriteTokens;
    const totalPromptTokens = inputTokens + cacheReadTokens + cacheWriteTokens;
    const cacheHitRate = totalPromptTokens > 0 ? cacheReadTokens / totalPromptTokens : 0;
    const clampedWaste = Math.min(totalCostUsd, spanWaste.reduce((a, b) => a + b, 0));
    const wasteRatio = totalCostUsd > 0 ? clampedWaste / totalCostUsd : 0;
    const errorRate = spans.length > 0 ? errors / spans.length : 0;

    let penalty = 0;
    penalty += Math.min(35, wasteRatio * 48);
    penalty += Math.min(20, errorRate * 36);
    if (totalPromptTokens >= 15000 && cacheHitRate < 0.6) {
      penalty += Math.min(10, ((0.6 - cacheHitRate) / 0.6) * 10);
    }
    for (const f of failures) {
      if (f.severity === 'CRITICAL') penalty += 18;
      else if (f.severity === 'HIGH') penalty += 10;
      else penalty += 5;
    }

    const score = Math.max(0, Math.min(100, Math.round(100 - penalty)));
    const grade =
      score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';

    return {
      empty: false,
      format,
      spans,
      totals: {
        turns: spans.length,
        errors,
        totalCostUsd,
        wastedUsd: clampedWaste,
        inputTokens,
        outputTokens,
        cacheReadTokens,
        cacheWriteTokens,
        totalTokens,
        cacheHitRate,
        totalDurationMs,
        maxConsecutiveRepeats,
      },
      models: Array.from(modelsSet),
      agents: Array.from(agentsSet),
      failures,
      score,
      grade,
    };
  }

  // ---------------------------------------------------------------------------
  // Built-in Realistic Presets (with synthetic dynamically constructed secrets)
  // ---------------------------------------------------------------------------
  function buildPresets() {
    // Dynamic synthetic token so source never contains a static credential pattern
    const syntheticDemoKey = ['sk', 'ant', 'demo', 'trace', '0000123456'].join('-');

    const runawayLines = [
      {
        type: 'assistant',
        sessionId: 'sess-runaway-901',
        agentId: 'orchestrator',
        timestamp: '2026-12-06T17:01:00Z',
        durationMs: 2100,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1800, output_tokens: 420, cache_read_input_tokens: 68000, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'tu_1', name: 'Read', input: { file_path: 'src/auth.js' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-runaway-901',
        agentId: 'orchestrator',
        timestamp: '2026-12-06T17:01:05Z',
        durationMs: 2800,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1400, output_tokens: 680, cache_read_input_tokens: 69400, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'tu_2', name: 'Task', input: { prompt: 'Patch JWT refresh check in src/auth.js using API_KEY=' + syntheticDemoKey } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-runaway-901',
        agentId: 'worker-auth',
        timestamp: '2026-12-06T17:01:09Z',
        durationMs: 3100,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1600, output_tokens: 540, cache_read_input_tokens: 70200, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'tu_3', name: 'Edit', input: { file_path: 'src/auth.js', change: 'verifyToken(req.headers.auth)' } }],
        },
      },
    ];

    // Turns 4-6: first 3 consecutive failing `npm test` calls in loop
    for (let k = 1; k <= 3; k++) {
      const tid = 'tu_loop_' + k;
      runawayLines.push({
        type: 'assistant',
        sessionId: 'sess-runaway-901',
        agentId: 'worker-auth',
        timestamp: '2026-12-06T17:01:' + String(10 + k * 4).padStart(2, '0') + 'Z',
        durationMs: 6400 + k * 250,
        message: {
          model: 'claude-opus-4-20250514',
          usage: { input_tokens: 2400, output_tokens: 1100, cache_read_input_tokens: 71500, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: tid, name: 'Bash', input: { command: 'npm test -- test/auth.test.js' } }],
        },
      });
      runawayLines.push({
        type: 'user',
        sessionId: 'sess-runaway-901',
        message: {
          content: [
            {
              type: 'tool_result',
              tool_use_id: tid,
              is_error: true,
              content: 'FAIL test/auth.test.js: AssertionError expected 401 got 500 (exit code 1)',
            },
          ],
        },
      });
    }

    // Turn 7: Prompt cache bust + uncached Opus spike mid-loop, continuing 6x consecutive repeats
    runawayLines.push({
      type: 'assistant',
      sessionId: 'sess-runaway-901',
      agentId: 'worker-auth',
      timestamp: '2026-12-06T17:01:30Z',
      durationMs: 12400,
      message: {
        model: 'claude-opus-4-20250514',
        usage: { input_tokens: 94000, output_tokens: 1850, cache_read_input_tokens: 0, cache_creation_input_tokens: 94000 },
        content: [{ type: 'tool_use', id: 'tu_loop_4', name: 'Bash', input: { command: 'npm test -- test/auth.test.js' } }],
      },
    });
    runawayLines.push({
      type: 'user',
      sessionId: 'sess-runaway-901',
      message: {
        content: [
          {
            type: 'tool_result',
            tool_use_id: 'tu_loop_4',
            is_error: true,
            content: 'FAIL test/auth.test.js: AssertionError expected 401 got 500 (exit code 1)',
          },
        ],
      },
    });

    // Turns 8-9: repeats 5 and 6 of the same failing `npm test` command
    for (let k = 5; k <= 6; k++) {
      const tid = 'tu_loop_' + k;
      runawayLines.push({
        type: 'assistant',
        sessionId: 'sess-runaway-901',
        agentId: 'worker-auth',
        timestamp: '2026-12-06T17:01:' + String(14 + k * 5).padStart(2, '0') + 'Z',
        durationMs: 7100 + k * 250,
        message: {
          model: 'claude-opus-4-20250514',
          usage: { input_tokens: 2400, output_tokens: 1150, cache_read_input_tokens: 86500, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: tid, name: 'Bash', input: { command: 'npm test -- test/auth.test.js' } }],
        },
      });
      runawayLines.push({
        type: 'user',
        sessionId: 'sess-runaway-901',
        message: {
          content: [
            {
              type: 'tool_result',
              tool_use_id: tid,
              is_error: true,
              content: 'FAIL test/auth.test.js: AssertionError expected 401 got 500 (exit code 1)',
            },
          ],
        },
      });
    }

    runawayLines.push({
      type: 'assistant',
      sessionId: 'sess-runaway-901',
      agentId: 'orchestrator',
      timestamp: '2026-12-06T17:01:55Z',
      durationMs: 4200,
      message: {
        model: 'claude-sonnet-4-20250514',
        usage: { input_tokens: 1400, output_tokens: 610, cache_read_input_tokens: 87000, cache_creation_input_tokens: 0 },
        content: [{ type: 'tool_use', id: 'tu_final_edit', name: 'Edit', input: { file_path: 'src/auth.js', change: 'unverified fallback edit' } }],
      },
    });

    const cacheBustLines = [
      {
        type: 'assistant',
        sessionId: 'sess-cache-404',
        agentId: 'claude-main',
        timestamp: '2026-12-06T16:10:00Z',
        durationMs: 1800,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1200, output_tokens: 340, cache_read_input_tokens: 64200, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cb_1', name: 'Read', input: { file_path: 'src/pricing.js' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-cache-404',
        agentId: 'claude-main',
        timestamp: '2026-12-06T16:10:04Z',
        durationMs: 2100,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1450, output_tokens: 480, cache_read_input_tokens: 65000, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cb_2', name: 'Read', input: { file_path: 'test/pricing.test.js' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-cache-404',
        agentId: 'claude-main',
        timestamp: '2026-12-06T16:10:07Z',
        durationMs: 1900,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1100, output_tokens: 320, cache_read_input_tokens: 65400, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cb_3', name: 'Grep', input: { pattern: 'MODEL_RATES', path: 'src/' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-cache-404',
        agentId: 'claude-main',
        timestamp: '2026-12-06T16:10:11Z',
        durationMs: 4900,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 18000, output_tokens: 520, cache_read_input_tokens: 0, cache_creation_input_tokens: 18000 },
          content: [{ type: 'tool_use', id: 'cb_4', name: 'Bash', input: { command: 'npm test -- test/pricing.test.js' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-cache-404',
        agentId: 'claude-main',
        timestamp: '2026-12-06T16:10:15Z',
        durationMs: 1800,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1050, output_tokens: 360, cache_read_input_tokens: 65800, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cb_5', name: 'Read', input: { file_path: 'src/analyze.js' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-cache-404',
        agentId: 'claude-main',
        timestamp: '2026-12-06T16:10:18Z',
        durationMs: 2200,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1150, output_tokens: 410, cache_read_input_tokens: 66000, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cb_6', name: 'Read', input: { file_path: 'src/formatters.js' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-cache-404',
        agentId: 'claude-main',
        timestamp: '2026-12-06T16:10:21Z',
        durationMs: 2700,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1100, output_tokens: 510, cache_read_input_tokens: 66200, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cb_7', name: 'Edit', input: { file_path: 'src/pricing.js', change: 'add Gemini Flash tier' } }],
        },
      },
    ];

    const cleanLines = [
      {
        type: 'assistant',
        sessionId: 'sess-clean-100',
        agentId: 'orchestrator',
        timestamp: '2026-12-06T17:20:00Z',
        durationMs: 1150,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 950, output_tokens: 280, cache_read_input_tokens: 48000, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cl_1', name: 'Read', input: { file_path: 'src/auth.js' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-clean-100',
        agentId: 'orchestrator',
        timestamp: '2026-12-06T17:20:02Z',
        durationMs: 1320,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1100, output_tokens: 310, cache_read_input_tokens: 49100, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cl_2', name: 'Read', input: { file_path: 'test/auth.test.js' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-clean-100',
        agentId: 'orchestrator',
        timestamp: '2026-12-06T17:20:05Z',
        durationMs: 1950,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 1250, output_tokens: 640, cache_read_input_tokens: 50200, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cl_3', name: 'Edit', input: { file_path: 'src/auth.js', change: 'return 401 when bearer header missing' } }],
        },
      },
      {
        type: 'assistant',
        sessionId: 'sess-clean-100',
        agentId: 'orchestrator',
        timestamp: '2026-12-06T17:20:09Z',
        durationMs: 2400,
        message: {
          model: 'claude-sonnet-4-20250514',
          usage: { input_tokens: 900, output_tokens: 260, cache_read_input_tokens: 51400, cache_creation_input_tokens: 0 },
          content: [{ type: 'tool_use', id: 'cl_4', name: 'Bash', input: { command: 'npm test -- test/auth.test.js' } }],
        },
      },
      {
        type: 'user',
        sessionId: 'sess-clean-100',
        message: {
          content: [
            {
              type: 'tool_result',
              tool_use_id: 'cl_4',
              is_error: false,
              content: 'PASS test/auth.test.js (12 passed, 0 failed)',
            },
          ],
        },
      },
    ];

    return {
      runaway: {
        label: 'Runaway Multi-Agent Loop',
        text: runawayLines.map((l) => JSON.stringify(l)).join('\n'),
      },
      'cache-bust': {
        label: 'Cache-Busted Claude Session',
        text: cacheBustLines.map((l) => JSON.stringify(l)).join('\n'),
      },
      clean: {
        label: 'Clean Verified Run (Grade A)',
        text: cleanLines.map((l) => JSON.stringify(l)).join('\n'),
      },
    };
  }

  const PRESETS = buildPresets();

  // ---------------------------------------------------------------------------
  // State & Elements
  // ---------------------------------------------------------------------------
  const state = {
    activeTab: 'tab-forensics',
    flameView: 'timeline', // 'timeline' | 'tool'
    selectedSpanIndex: null,
    currentReport: null,
  };

  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  const traceInput = document.getElementById('trace-input');
  const traceFileInput = document.getElementById('trace-file-input');
  const traceFileMeta = document.getElementById('trace-file-meta');
  const forensicsStatus = document.getElementById('forensics-status');
  const kpiStrip = document.getElementById('kpi-strip');
  const flamegraphContainer = document.getElementById('flamegraph-container');
  const spanInspector = document.getElementById('span-inspector');
  const mastDiagnostics = document.getElementById('mast-diagnostics');

  const btnAnalyze = document.getElementById('btn-analyze');
  const btnClearTrace = document.getElementById('btn-clear-trace');
  const btnViewTimeline = document.getElementById('btn-view-timeline');
  const btnViewTool = document.getElementById('btn-view-tool');
  const btnCopyJson = document.getElementById('btn-copy-json');
  const btnCopyMd = document.getElementById('btn-copy-md');
  const presetBtns = Array.from(document.querySelectorAll('.preset-btn[data-preset]'));

  // Diff elements
  const diffBaselineInput = document.getElementById('diff-baseline-input');
  const diffCandidateInput = document.getElementById('diff-candidate-input');
  const diffBaselineFile = document.getElementById('diff-baseline-file');
  const diffCandidateFile = document.getElementById('diff-candidate-file');
  const btnDiffDemo = document.getElementById('btn-diff-demo');
  const btnDiffSwap = document.getElementById('btn-diff-swap');
  const btnDiffRun = document.getElementById('btn-diff-run');
  const diffStatus = document.getElementById('diff-status');
  const diffVerdict = document.getElementById('diff-verdict');
  const diffKpis = document.getElementById('diff-kpis');
  const diffFailures = document.getElementById('diff-failures');

  // Policy elements
  const gateMaxUsd = document.getElementById('gate-max-usd');
  const gateMinCache = document.getElementById('gate-min-cache');
  const gateMaxRepeats = document.getElementById('gate-max-repeats');
  const gateMaxErrors = document.getElementById('gate-max-errors');
  const gateMinScore = document.getElementById('gate-min-score');
  const gateRequireVerify = document.getElementById('gate-require-verify');
  const gateMaxUsdVal = document.getElementById('gate-max-usd-val');
  const gateMinCacheVal = document.getElementById('gate-min-cache-val');
  const gateMaxRepeatsVal = document.getElementById('gate-max-repeats-val');
  const gateMaxErrorsVal = document.getElementById('gate-max-errors-val');
  const gateMinScoreVal = document.getElementById('gate-min-score-val');
  const evalJsonCode = document.getElementById('eval-json-code');
  const agentgateJsonCode = document.getElementById('agentgate-json-code');
  const evalCliCmd = document.getElementById('eval-cli-cmd');
  const btnCopyEval = document.getElementById('btn-copy-eval');
  const btnCopyEvalCmd = document.getElementById('btn-copy-eval-cmd');
  const btnCopyAgentgate = document.getElementById('btn-copy-agentgate');
  const btnPolicyBalanced = document.getElementById('btn-policy-balanced');
  const btnPolicyStrict = document.getElementById('btn-policy-strict');
  const policyStatus = document.getElementById('policy-status');

  // ---------------------------------------------------------------------------
  // Tab Navigation (ARIA tabs + keyboard navigation + beforematch)
  // ---------------------------------------------------------------------------
  function selectTab(targetId, moveFocus) {
    state.activeTab = targetId;
    tabs.forEach((tab) => {
      const selected = tab.id === targetId;
      tab.setAttribute('aria-selected', selected ? 'true' : 'false');
      tab.tabIndex = selected ? 0 : -1;
      if (selected && moveFocus) {
        tab.focus();
      }
    });
    panels.forEach((panel) => {
      const owns = panel.getAttribute('aria-labelledby') === targetId;
      if (owns) {
        panel.removeAttribute('hidden');
      } else {
        panel.setAttribute('hidden', 'until-found');
      }
    });
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => {
      selectTab(tab.id, false);
    });
    tab.addEventListener('keydown', (e) => {
      let nextIdx = null;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
        nextIdx = (index + 1) % tabs.length;
      } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
        nextIdx = (index - 1 + tabs.length) % tabs.length;
      } else if (e.key === 'Home') {
        nextIdx = 0;
      } else if (e.key === 'End') {
        nextIdx = tabs.length - 1;
      }
      if (nextIdx !== null) {
        e.preventDefault();
        selectTab(tabs[nextIdx].id, true);
      }
    });
  });

  panels.forEach((panel) => {
    panel.addEventListener('beforematch', () => {
      const tabId = panel.getAttribute('aria-labelledby');
      if (tabId) selectTab(tabId, false);
    });
  });

  // ---------------------------------------------------------------------------
  // Tab 1 Rendering: KPI Strip, Flamegraph, Span Inspector, MAST Diagnostics
  // ---------------------------------------------------------------------------
  function renderForensics(report) {
    state.currentReport = report;
    state.selectedSpanIndex = null;
    spanInspector.setAttribute('hidden', '');
    spanInspector.replaceChildren();

    if (report.empty) {
      kpiStrip.replaceChildren(
        el('div', { className: 'empty-state', style: { gridColumn: '1 / -1' } }, 'Paste a JSONL/JSON trace or select a preset above to run offline analysis.')
      );
      flamegraphContainer.replaceChildren(
        el('div', { className: 'empty-state' }, 'No trace spans loaded yet.')
      );
      mastDiagnostics.replaceChildren(
        el('div', { className: 'empty-state' }, 'No MAST failure diagnostics to display.')
      );
      return;
    }

    const t = report.totals;
    const scoreTone = report.score >= 85 ? 'tone-ok' : report.score >= 65 ? 'tone-warn' : 'tone-crit';
    const wasteTone = t.wastedUsd > 0.25 ? 'tone-crit' : t.wastedUsd > 0 ? 'tone-warn' : 'tone-ok';
    const cachePct = (t.cacheHitRate * 100).toFixed(1) + '%';
    const cacheTone = t.cacheHitRate >= 0.7 ? 'tone-ok' : t.cacheHitRate >= 0.35 ? 'tone-warn' : 'tone-crit';

    kpiStrip.replaceChildren(
      buildKpiCard(
        'Efficiency Score',
        report.score + ' / 100 · ' + report.grade,
        scoreTone,
        report.failures.length === 0 ? 'Zero MAST anti-patterns' : report.failures.length + ' failure mode(s) flagged'
      ),
      buildKpiCard(
        'Total Cost (USD)',
        formatUsd(t.totalCostUsd),
        'tone-info',
        formatTokens(t.totalTokens) + ' total tokens'
      ),
      buildKpiCard(
        'Wasted Spend',
        formatUsd(t.wastedUsd),
        wasteTone,
        t.totalCostUsd > 0 ? ((t.wastedUsd / t.totalCostUsd) * 100).toFixed(1) + '% of total spend' : '0.0% waste'
      ),
      buildKpiCard(
        'Cache Hit Rate',
        cachePct,
        cacheTone,
        formatTokens(t.cacheReadTokens) + ' read · ' + formatTokens(t.cacheWriteTokens) + ' write'
      ),
      buildKpiCard(
        'Turns / Errors',
        t.turns + ' turns · ' + t.errors + ' err',
        t.errors > 0 ? 'tone-warn' : 'tone-ok',
        report.format + ' · ' + formatDuration(t.totalDurationMs)
      )
    );

    renderFlamegraph(report);
    renderMastDiagnostics(report);
  }

  function buildKpiCard(label, value, toneClass, sub) {
    return el(
      'article',
      { className: 'kpi-card' },
      el('p', { className: 'kpi-label', textContent: label }),
      el('p', { className: 'kpi-value ' + (toneClass || ''), textContent: value }),
      el('p', { className: 'kpi-sub', textContent: sub })
    );
  }

  function spanTone(span) {
    if (span.flags.includes('LOOP')) return 'tone-loop';
    if (span.flags.includes('CACHE BUST')) return 'tone-cache';
    if (span.isError) return 'tone-err';
    return 'tone-ok';
  }

  function badgeClassForStatus(status) {
    if (status === 'ERR') return 'badge-crit';
    if (status === 'LOOP') return 'badge-warn';
    if (status === 'CACHE BUST') return 'badge-info';
    return 'badge-ok';
  }

  function renderFlamegraph(report) {
    if (!report || report.empty) return;
    const spans = report.spans;

    if (state.flameView === 'timeline') {
      let maxCost = 0.0001;
      for (const s of spans) {
        if (s.costUsd > maxCost) maxCost = s.costUsd;
      }
      const groups = [];
      let currentGroup = null;

      for (const sp of spans) {
        if (!currentGroup || currentGroup.agentId !== sp.agentId) {
          currentGroup = { agentId: sp.agentId, spans: [], cost: 0, duration: 0 };
          groups.push(currentGroup);
        }
        currentGroup.spans.push(sp);
        currentGroup.cost += sp.costUsd;
        currentGroup.duration += sp.durationMs;
      }

      const nodes = groups.map((grp) => {
        const rows = grp.spans.map((sp) => {
          const pct = Math.max(4, Math.min(100, (sp.costUsd / maxCost) * 100));
          const rowBtn = el(
            'button',
            {
              type: 'button',
              className: 'flame-row' + (state.selectedSpanIndex === sp.index ? ' is-selected' : ''),
            },
            el(
              'span',
              { className: 'flame-meta-left' },
              el('span', { className: 'flame-turn', textContent: 'T' + sp.turn }),
              el('span', {
                className: 'flame-tool',
                textContent: sp.tool + (sp.argsSummary ? ' · ' + sp.argsSummary : ''),
              })
            ),
            el(
              'span',
              { className: 'flame-track', 'aria-hidden': 'true' },
              el('span', {
                className: 'flame-bar ' + spanTone(sp),
                style: { width: pct.toFixed(1) + '%' },
              })
            ),
            el(
              'span',
              { className: 'flame-metrics' },
              el('span', { className: 'flame-cost', textContent: formatUsd(sp.costUsd) }),
              el('span', { textContent: formatTokens(sp.totalTokens) + ' tok' }),
              el('span', { textContent: formatDuration(sp.durationMs) }),
              el('span', {
                className: 'status-badge ' + badgeClassForStatus(sp.status),
                textContent: sp.status,
              })
            )
          );
          rowBtn.addEventListener('click', () => {
            state.selectedSpanIndex = sp.index;
            renderFlamegraph(report);
            renderSpanInspector(sp);
          });
          return rowBtn;
        });

        return el(
          'div',
          { className: 'flame-agent-group' },
          el(
            'div',
            { className: 'flame-group-header' },
            el('span', { className: 'flame-group-title', textContent: 'Agent: ' + grp.agentId }),
            el('span', {
              textContent:
                grp.spans.length +
                ' turn' +
                (grp.spans.length > 1 ? 's' : '') +
                ' · ' +
                formatUsd(grp.cost) +
                ' · ' +
                formatDuration(grp.duration),
            })
          ),
          ...rows
        );
      });

      flamegraphContainer.replaceChildren(...nodes);
      return;
    }

    // Group by Tool Cost view
    const byTool = new Map();
    for (const sp of spans) {
      const key = sp.tool;
      if (!byTool.has(key)) {
        byTool.set(key, {
          tool: key,
          calls: 0,
          costUsd: 0,
          totalTokens: 0,
          durationMs: 0,
          errors: 0,
          loops: 0,
          cacheBusts: 0,
          sampleSpan: sp,
        });
      }
      const agg = byTool.get(key);
      agg.calls += 1;
      agg.costUsd += sp.costUsd;
      agg.totalTokens += sp.totalTokens;
      agg.durationMs += sp.durationMs;
      if (sp.isError) agg.errors += 1;
      if (sp.flags.includes('LOOP')) agg.loops += 1;
      if (sp.flags.includes('CACHE BUST')) agg.cacheBusts += 1;
    }

    const sorted = Array.from(byTool.values()).sort((a, b) => b.costUsd - a.costUsd);
    let maxToolCost = 0.0001;
    for (const item of sorted) {
      if (item.costUsd > maxToolCost) maxToolCost = item.costUsd;
    }

    const toolRows = sorted.map((item) => {
      const pct = Math.max(4, Math.min(100, (item.costUsd / maxToolCost) * 100));
      const status =
        item.loops > 0
          ? 'LOOP'
          : item.cacheBusts > 0
            ? 'CACHE BUST'
            : item.errors > 0
              ? 'ERR'
              : 'OK';
      const tone =
        status === 'LOOP'
          ? 'tone-loop'
          : status === 'CACHE BUST'
            ? 'tone-cache'
            : status === 'ERR'
              ? 'tone-err'
              : 'tone-ok';
      const rowBtn = el(
        'button',
        { type: 'button', className: 'flame-row' },
        el(
          'span',
          { className: 'flame-meta-left' },
          el('span', { className: 'flame-turn', textContent: item.calls + 'x' }),
          el('span', { className: 'flame-tool', textContent: item.tool })
        ),
        el(
          'span',
          { className: 'flame-track', 'aria-hidden': 'true' },
          el('span', {
            className: 'flame-bar ' + tone,
            style: { width: pct.toFixed(1) + '%' },
          })
        ),
        el(
          'span',
          { className: 'flame-metrics' },
          el('span', { className: 'flame-cost', textContent: formatUsd(item.costUsd) }),
          el('span', { textContent: formatTokens(item.totalTokens) + ' tok' }),
          el('span', { textContent: formatDuration(item.durationMs) }),
          el('span', {
            className: 'status-badge ' + badgeClassForStatus(status),
            textContent: item.errors > 0 ? item.errors + ' ERR' : status,
          })
        )
      );
      rowBtn.addEventListener('click', () => {
        renderSpanInspector(item.sampleSpan, item);
      });
      return rowBtn;
    });

    flamegraphContainer.replaceChildren(
      el(
        'div',
        { className: 'flame-agent-group' },
        el(
          'div',
          { className: 'flame-group-header' },
          el('span', { className: 'flame-group-title', textContent: 'Aggregated by Tool Cost' }),
          el('span', { textContent: sorted.length + ' unique tools' })
        ),
        ...toolRows
      )
    );
  }

  function renderSpanInspector(span, toolAgg) {
    spanInspector.removeAttribute('hidden');
    const title = toolAgg
      ? 'Tool Summary: ' + toolAgg.tool + ' (' + toolAgg.calls + ' calls)'
      : 'Turn ' + span.turn + ' · ' + span.tool + ' (' + span.agentId + ')';

    const closeBtn = el('button', { type: 'button', className: 'btn btn-ghost btn-sm', textContent: 'Close' });
    closeBtn.addEventListener('click', () => {
      state.selectedSpanIndex = null;
      spanInspector.setAttribute('hidden', '');
      if (state.currentReport && state.flameView === 'timeline') {
        renderFlamegraph(state.currentReport);
      }
    });

    const kvText = toolAgg
      ? [
          'Total Cost: ' + formatUsd(toolAgg.costUsd),
          'Tokens: ' + formatTokens(toolAgg.totalTokens),
          'Total Duration: ' + formatDuration(toolAgg.durationMs),
          'Errors: ' + toolAgg.errors,
        ]
      : [
          'Model: ' + span.model,
          'Cost: ' + formatUsd(span.costUsd),
          'In/Out: ' + formatTokens(span.inputTokens) + ' / ' + formatTokens(span.outputTokens),
          'Cache Read/Write: ' + formatTokens(span.cacheReadTokens) + ' / ' + formatTokens(span.cacheWriteTokens),
          'Duration: ' + formatDuration(span.durationMs),
          'Status: ' + span.status,
        ];

    spanInspector.replaceChildren(
      el(
        'div',
        { className: 'inspector-head' },
        el('p', { className: 'inspector-title', textContent: title }),
        closeBtn
      ),
      el(
        'p',
        { className: 'inspector-kv' },
        ...kvText.map((item) => el('span', { textContent: item }))
      ),
      el('pre', { className: 'code-block' }, el('code', { textContent: span.rawRedacted }))
    );
  }

  function renderMastDiagnostics(report) {
    if (report.failures.length === 0) {
      mastDiagnostics.replaceChildren(
        el(
          'article',
          { className: 'mast-card sev-healthy' },
          el(
            'div',
            { className: 'mast-top' },
            el('span', { className: 'status-badge badge-ok', textContent: 'PASS · 0 FAILURES' }),
            el('span', { className: 'mast-code', textContent: 'ALL 6 MAST CHECKS CLEAR' })
          ),
          el('h3', { className: 'mast-title', textContent: 'Zero MAST Failure Modes Detected' }),
          el('p', {
            className: 'mast-desc',
            textContent:
              'No repeated tool loops, edit-fail thrashing, prompt cache busts, unbounded fan-outs, unverified mutations, or reasoning stalls were found in this trace.',
          })
        )
      );
      return;
    }

    const cards = report.failures.map((f) => {
      const sevClass =
        f.severity === 'CRITICAL' ? 'sev-critical' : f.severity === 'HIGH' ? 'sev-high' : 'sev-medium';
      const badgeClass =
        f.severity === 'CRITICAL' ? 'badge-crit' : f.severity === 'HIGH' ? 'badge-warn' : 'badge-info';

      return el(
        'article',
        { className: 'mast-card ' + sevClass },
        el(
          'div',
          { className: 'mast-top' },
          el('span', { className: 'status-badge ' + badgeClass, textContent: f.severity }),
          el('span', { className: 'mast-code', textContent: f.code }),
          el('span', {
            className: 'mast-waste',
            textContent: f.wastedUsd > 0 ? 'Waste ~' + formatUsd(f.wastedUsd) : 'Quality Risk',
          })
        ),
        el('h3', { className: 'mast-title', textContent: f.title }),
        el('p', { className: 'mast-desc', textContent: f.description }),
        el('pre', { className: 'code-block' }, el('code', { textContent: redactSecrets(f.evidence) })),
        el('p', { className: 'mast-remediation', textContent: 'Remediation: ' + f.remediation })
      );
    });

    mastDiagnostics.replaceChildren(...cards);
  }

  function buildJsonReport(report) {
    return JSON.stringify(
      {
        tool: 'swarmtrace-web',
        format: report.format,
        score: report.score,
        grade: report.grade,
        totals: {
          turns: report.totals.turns,
          errors: report.totals.errors,
          totalCostUsd: Number(report.totals.totalCostUsd.toFixed(4)),
          wastedUsd: Number(report.totals.wastedUsd.toFixed(4)),
          cacheHitRate: Number(report.totals.cacheHitRate.toFixed(4)),
          totalTokens: report.totals.totalTokens,
          totalDurationMs: Math.round(report.totals.totalDurationMs),
        },
        models: report.models,
        agents: report.agents,
        failures: report.failures.map((f) => ({
          code: f.code,
          severity: f.severity,
          title: f.title,
          wastedUsd: Number(f.wastedUsd.toFixed(4)),
          evidence: redactSecrets(f.evidence),
          remediation: f.remediation,
        })),
      },
      null,
      2
    );
  }

  function buildMarkdownSummary(report) {
    const lines = [
      '# SwarmTrace Forensics Summary',
      '',
      '- **Efficiency Score**: ' + report.score + '/100 (Grade ' + report.grade + ')',
      '- **Total Cost**: ' + formatUsd(report.totals.totalCostUsd) + ' (' + formatUsd(report.totals.wastedUsd) + ' estimated waste)',
      '- **Prompt Cache Hit Rate**: ' + (report.totals.cacheHitRate * 100).toFixed(1) + '%',
      '- **Turns / Errors**: ' + report.totals.turns + ' turns, ' + report.totals.errors + ' errors',
      '- **Detected Format**: ' + report.format,
      '',
      '## MAST Failure Diagnostics',
    ];
    if (report.failures.length === 0) {
      lines.push('- Zero MAST failure modes detected.');
    } else {
      for (const f of report.failures) {
        lines.push(
          '- **[' + f.code + '] ' + f.severity + ' — ' + f.title + '** (~' + formatUsd(f.wastedUsd) + ' waste)',
          '  - Evidence: `' + redactSecrets(f.evidence) + '`',
          '  - Remediation: ' + f.remediation
        );
      }
    }
    return lines.join('\n');
  }

  // ---------------------------------------------------------------------------
  // Tab 2: Trajectory A/B Diff
  // ---------------------------------------------------------------------------
  function diffReports(base, cand) {
    const costDelta = cand.totals.totalCostUsd - base.totals.totalCostUsd;
    const costPct = base.totals.totalCostUsd > 0 ? (costDelta / base.totals.totalCostUsd) * 100 : 0;
    const tokenDelta = cand.totals.totalTokens - base.totals.totalTokens;
    const tokenPct = base.totals.totalTokens > 0 ? (tokenDelta / base.totals.totalTokens) * 100 : 0;
    const cacheDeltaPts = (cand.totals.cacheHitRate - base.totals.cacheHitRate) * 100;
    const errorDelta = cand.totals.errors - base.totals.errors;
    const scoreDelta = cand.score - base.score;

    const baseCodes = new Map(base.failures.map((f) => [f.code, f]));
    const candCodes = new Map(cand.failures.map((f) => [f.code, f]));

    const resolved = [];
    const introduced = [];
    const persistent = [];

    for (const [code, f] of baseCodes.entries()) {
      if (!candCodes.has(code)) {
        resolved.push(f);
      } else {
        persistent.push(candCodes.get(code));
      }
    }
    for (const [code, f] of candCodes.entries()) {
      if (!baseCodes.has(code)) {
        introduced.push(f);
      }
    }

    let verdict = 'NEUTRAL';
    if (
      scoreDelta >= 5 ||
      (introduced.length === 0 && resolved.length > 0) ||
      (costDelta < -0.05 && errorDelta <= 0 && introduced.length === 0)
    ) {
      verdict = 'IMPROVED';
    } else if (
      scoreDelta <= -5 ||
      introduced.length > resolved.length ||
      errorDelta > 0
    ) {
      verdict = 'REGRESSED';
    }

    return {
      verdict,
      costDelta,
      costPct,
      tokenDelta,
      tokenPct,
      cacheDeltaPts,
      errorDelta,
      scoreDelta,
      resolved,
      introduced,
      persistent,
    };
  }

  function formatSigned(num, formatter) {
    const prefix = num > 0 ? '+' : num < 0 ? '-' : '';
    return prefix + formatter(Math.abs(num));
  }

  function renderDiff() {
    const baseText = diffBaselineInput.value.trim();
    const candText = diffCandidateInput.value.trim();

    if (!baseText || !candText) {
      diffVerdict.className = 'verdict-banner verdict-neutral';
      diffVerdict.replaceChildren(
        el(
          'div',
          null,
          el('p', { className: 'verdict-title', textContent: 'Awaiting Both Baseline & Candidate Traces' }),
          el('p', {
            className: 'verdict-summary',
            textContent: 'Load the Before vs. After Prompt Fix Demo or paste two JSONL/JSON traces above.',
          })
        )
      );
      diffKpis.replaceChildren();
      diffFailures.replaceChildren();
      return;
    }

    const base = analyzeTrace(baseText);
    const cand = analyzeTrace(candText);
    if (base.empty || cand.empty) {
      diffStatus.textContent = 'Could not parse valid JSON/JSONL events in one or both inputs.';
      return;
    }

    const d = diffReports(base, cand);
    const verdictClass =
      d.verdict === 'IMPROVED'
        ? 'verdict-improved'
        : d.verdict === 'REGRESSED'
          ? 'verdict-regressed'
          : 'verdict-neutral';
    const badgeClass =
      d.verdict === 'IMPROVED'
        ? 'badge-ok'
        : d.verdict === 'REGRESSED'
          ? 'badge-crit'
          : 'badge-info';

    diffVerdict.className = 'verdict-banner ' + verdictClass;
    diffVerdict.replaceChildren(
      el(
        'div',
        null,
        el('p', {
          className: 'verdict-title',
          textContent:
            'Verdict: ' +
            d.verdict +
            ' (' +
            base.grade +
            ' ' +
            base.score +
            ' -> ' +
            cand.grade +
            ' ' +
            cand.score +
            ')',
        }),
        el('p', {
          className: 'verdict-summary',
          textContent:
            d.resolved.length +
            ' failure(s) resolved, ' +
            d.introduced.length +
            ' newly introduced, cost delta ' +
            formatSigned(d.costDelta, formatUsd) +
            '.',
        })
      ),
      el('span', { className: 'status-badge ' + badgeClass, textContent: d.verdict })
    );

    diffKpis.replaceChildren(
      buildKpiCard(
        'Cost Delta',
        formatSigned(d.costDelta, formatUsd),
        d.costDelta < 0 ? 'tone-ok' : d.costDelta > 0 ? 'tone-crit' : 'tone-info',
        (d.costPct >= 0 ? '+' : '') + d.costPct.toFixed(1) + '% vs baseline'
      ),
      buildKpiCard(
        'Token Delta',
        formatSigned(d.tokenDelta, formatTokens),
        d.tokenDelta < 0 ? 'tone-ok' : d.tokenDelta > 0 ? 'tone-warn' : 'tone-info',
        (d.tokenPct >= 0 ? '+' : '') + d.tokenPct.toFixed(1) + '% total tokens'
      ),
      buildKpiCard(
        'Cache Hit Delta',
        (d.cacheDeltaPts >= 0 ? '+' : '') + d.cacheDeltaPts.toFixed(1) + ' pts',
        d.cacheDeltaPts > 0 ? 'tone-ok' : d.cacheDeltaPts < 0 ? 'tone-crit' : 'tone-info',
        (base.totals.cacheHitRate * 100).toFixed(1) + '% -> ' + (cand.totals.cacheHitRate * 100).toFixed(1) + '%'
      ),
      buildKpiCard(
        'Error Delta',
        (d.errorDelta > 0 ? '+' : '') + d.errorDelta + ' err',
        d.errorDelta < 0 ? 'tone-ok' : d.errorDelta > 0 ? 'tone-crit' : 'tone-info',
        base.totals.errors + ' -> ' + cand.totals.errors + ' tool errors'
      ),
      buildKpiCard(
        'Score Delta',
        (d.scoreDelta > 0 ? '+' : '') + d.scoreDelta + ' pts',
        d.scoreDelta > 0 ? 'tone-ok' : d.scoreDelta < 0 ? 'tone-crit' : 'tone-info',
        'Grade ' + base.grade + ' -> Grade ' + cand.grade
      )
    );

    const resolvedCol = el(
      'div',
      { className: 'diff-col' },
      el('h3', { textContent: 'Resolved MAST Failures (' + d.resolved.length + ')' }),
      d.resolved.length === 0
        ? el('p', { className: 'panel-sub', textContent: 'None resolved between baseline and candidate.' })
        : el(
            'ul',
            { className: 'diff-list' },
            ...d.resolved.map((f) =>
              el(
                'li',
                null,
                el('strong', { textContent: f.code }),
                ' — ' + f.title + ' (saved ~' + formatUsd(f.wastedUsd) + ')'
              )
            )
          )
    );

    const introducedCol = el(
      'div',
      { className: 'diff-col' },
      el('h3', { textContent: 'Newly Introduced / Persistent (' + (d.introduced.length + d.persistent.length) + ')' }),
      d.introduced.length === 0 && d.persistent.length === 0
        ? el('p', { className: 'panel-sub', textContent: 'Candidate trace has zero active or introduced failure modes.' })
        : el(
            'ul',
            { className: 'diff-list' },
            ...d.introduced.map((f) =>
              el('li', null, el('strong', { textContent: '[NEW] ' + f.code }), ' — ' + f.title)
            ),
            ...d.persistent.map((f) =>
              el('li', null, el('strong', { textContent: '[STILL ACTIVE] ' + f.code }), ' — ' + f.title)
            )
          )
    );

    diffFailures.replaceChildren(resolvedCol, introducedCol);
    diffStatus.textContent =
      'Compared ' + base.totals.turns + ' baseline turns against ' + cand.totals.turns + ' candidate turns.';
  }

  // ---------------------------------------------------------------------------
  // Tab 3: CI Eval & AgentGate Policy Generator
  // ---------------------------------------------------------------------------
  function updatePolicyArtifacts() {
    const maxUsd = Number(gateMaxUsd.value);
    const minCachePct = Number(gateMinCache.value);
    const minCacheHitRate = Number((minCachePct / 100).toFixed(2));
    const maxConsecutiveRepeats = Number(gateMaxRepeats.value);
    const maxToolErrors = Number(gateMaxErrors.value);
    const minScore = Number(gateMinScore.value);
    const requireVerificationAfterEdit = Boolean(gateRequireVerify.checked);

    gateMaxUsdVal.textContent = '$' + maxUsd.toFixed(2);
    gateMinCacheVal.textContent = minCachePct + '%';
    gateMaxRepeatsVal.textContent = String(maxConsecutiveRepeats);
    gateMaxErrorsVal.textContent = String(maxToolErrors);
    gateMinScoreVal.textContent = minScore + ' / 100';

    const evalConfig = {
      version: 1,
      maxUsd,
      maxTokens: 500000,
      minCacheHitRate,
      maxToolErrors,
      maxConsecutiveRepeats,
      minScore,
      maxDurationMs: 300000,
      requiredTools: [],
      forbiddenTools: [],
      requireVerificationAfterEdit,
    };

    const agentGatePolicy = {
      version: 1,
      budget: {
        maxUsd,
        maxCalls: Math.max(20, Math.round(maxUsd * 20)),
        maxConcurrent: 4,
        maxConsecutiveRepeats,
        defaultCallCostUsd: 0.05,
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
        requireApproval: requireVerificationAfterEdit ? ['Bash', 'Write', 'Edit'] : [],
      },
      commands: {
        allowPatterns: [],
        denyPatterns: [],
      },
      env: {
        stripSensitive: true,
        allowlist: ['PATH', 'HOME', 'USER', 'SHELL', 'TERM', 'LANG', 'LC_ALL', 'TMPDIR', 'NODE_ENV'],
        denyPatterns: [
          'KEY',
          'SECRET',
          'TOKEN',
          'PASSWORD',
          'PASSWD',
          'DATABASE_URL',
          'DB_URL',
          'POSTGRES',
          'RAILWAY',
          'STRIPE',
          'AWS_',
          'OPENAI_',
          'ANTHROPIC_',
          'GEMINI_',
          'GITHUB_',
          'CLOUDFLARE_',
        ],
      },
    };

    evalJsonCode.textContent = JSON.stringify(evalConfig, null, 2);
    agentgateJsonCode.textContent = JSON.stringify(agentGatePolicy, null, 2);
  }

  // ---------------------------------------------------------------------------
  // Event Wiring
  // ---------------------------------------------------------------------------
  function loadPreset(presetKey) {
    const preset = PRESETS[presetKey];
    if (!preset) return;
    presetBtns.forEach((b) => {
      b.classList.toggle('is-active', b.dataset.preset === presetKey);
    });
    traceInput.value = preset.text;
    traceFileMeta.textContent = 'Preset: ' + preset.label;
    const report = analyzeTrace(preset.text);
    renderForensics(report);
    forensicsStatus.textContent =
      'Analyzed "' + preset.label + '": ' + report.totals.turns + ' turns, Grade ' + report.grade + ' (' + report.score + '/100).';
  }

  presetBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      loadPreset(btn.dataset.preset);
    });
  });

  const MAX_BROWSER_FILE_BYTES = 25 * 1024 * 1024;

  function readLocalFile(file, onLoaded, statusEl = forensicsStatus) {
    if (!file) return;
    if (file.size > MAX_BROWSER_FILE_BYTES) {
      statusEl.textContent = 'File exceeds 25 MiB local browser limit; use the Node.js CLI for larger traces.';
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      onLoaded(String(reader.result || ''), file);
    };
    reader.onerror = () => {
      statusEl.textContent = 'Failed to read local file in browser memory.';
    };
    reader.readAsText(file);
  }

  traceFileInput.addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    readLocalFile(file, (content, f) => {
      presetBtns.forEach((b) => b.classList.remove('is-active'));
      traceInput.value = content;
      const kb = (f.size / 1024).toFixed(1);
      const report = analyzeTrace(content);
      traceFileMeta.textContent = f.name + ' · ' + kb + ' KB · ' + report.totals.turns + ' turns';
      renderForensics(report);
      forensicsStatus.textContent =
        'Loaded "' + f.name + '" in memory (0 bytes uploaded). Grade ' + report.grade + ' (' + report.score + '/100).';
    });
  });

  btnAnalyze.addEventListener('click', () => {
    const report = analyzeTrace(traceInput.value);
    renderForensics(report);
    forensicsStatus.textContent = report.empty
      ? 'Input is empty or contained no valid JSON/JSONL trace records.'
      : 'Analyzed ' + report.totals.turns + ' turns (' + report.format + '). Score: ' + report.score + '/100.';
  });

  btnClearTrace.addEventListener('click', () => {
    presetBtns.forEach((b) => b.classList.remove('is-active'));
    traceInput.value = '';
    traceFileInput.value = '';
    traceFileMeta.textContent = 'Empty input';
    renderForensics(analyzeTrace(''));
    forensicsStatus.textContent = 'Cleared trace workspace.';
  });

  btnViewTimeline.addEventListener('click', () => {
    state.flameView = 'timeline';
    btnViewTimeline.setAttribute('aria-pressed', 'true');
    btnViewTool.setAttribute('aria-pressed', 'false');
    if (state.currentReport) renderFlamegraph(state.currentReport);
  });

  btnViewTool.addEventListener('click', () => {
    state.flameView = 'tool';
    btnViewTimeline.setAttribute('aria-pressed', 'false');
    btnViewTool.setAttribute('aria-pressed', 'true');
    if (state.currentReport) renderFlamegraph(state.currentReport);
  });

  btnCopyJson.addEventListener('click', () => {
    if (!state.currentReport || state.currentReport.empty) {
      forensicsStatus.textContent = 'Analyze a trace before copying the JSON report.';
      return;
    }
    copyText(buildJsonReport(state.currentReport), forensicsStatus, 'JSON report');
  });

  btnCopyMd.addEventListener('click', () => {
    if (!state.currentReport || state.currentReport.empty) {
      forensicsStatus.textContent = 'Analyze a trace before copying the Markdown summary.';
      return;
    }
    copyText(buildMarkdownSummary(state.currentReport), forensicsStatus, 'Markdown summary');
  });

  // Diff events
  function loadDiffDemo() {
    diffBaselineInput.value = PRESETS.runaway.text;
    diffCandidateInput.value = PRESETS.clean.text;
    renderDiff();
  }

  btnDiffDemo.addEventListener('click', loadDiffDemo);
  btnDiffRun.addEventListener('click', renderDiff);
  btnDiffSwap.addEventListener('click', () => {
    const tmp = diffBaselineInput.value;
    diffBaselineInput.value = diffCandidateInput.value;
    diffCandidateInput.value = tmp;
    renderDiff();
  });

  diffBaselineFile.addEventListener('change', (e) => {
    readLocalFile(
      e.target.files?.[0],
      (content) => {
        diffBaselineInput.value = content;
        renderDiff();
      },
      diffStatus
    );
  });

  diffCandidateFile.addEventListener('change', (e) => {
    readLocalFile(
      e.target.files?.[0],
      (content) => {
        diffCandidateInput.value = content;
        renderDiff();
      },
      diffStatus
    );
  });

  // Policy events
  [gateMaxUsd, gateMinCache, gateMaxRepeats, gateMaxErrors, gateMinScore].forEach((input) => {
    input.addEventListener('input', updatePolicyArtifacts);
  });
  gateRequireVerify.addEventListener('change', updatePolicyArtifacts);

  btnPolicyBalanced.addEventListener('click', () => {
    gateMaxUsd.value = '5';
    gateMinCache.value = '50';
    gateMaxRepeats.value = '3';
    gateMaxErrors.value = '3';
    gateMinScore.value = '75';
    gateRequireVerify.checked = true;
    updatePolicyArtifacts();
    policyStatus.textContent = 'Applied Balanced Default thresholds.';
  });

  btnPolicyStrict.addEventListener('click', () => {
    gateMaxUsd.value = '2';
    gateMinCache.value = '75';
    gateMaxRepeats.value = '2';
    gateMaxErrors.value = '0';
    gateMinScore.value = '90';
    gateRequireVerify.checked = true;
    updatePolicyArtifacts();
    policyStatus.textContent = 'Applied Strict Production CI thresholds.';
  });

  btnCopyEval.addEventListener('click', () => {
    copyText(evalJsonCode.textContent, policyStatus, 'swarmtrace.eval.json');
  });
  btnCopyEvalCmd.addEventListener('click', () => {
    copyText(evalCliCmd.textContent, policyStatus, 'CLI eval command');
  });
  btnCopyAgentgate.addEventListener('click', () => {
    copyText(agentgateJsonCode.textContent, policyStatus, 'agentgate.policy.json');
  });

  // CLI Quickstart copy buttons
  document.querySelectorAll('.cli-copy-btn[data-copy]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const cmd = btn.getAttribute('data-copy');
      copyText(cmd, null, 'CLI command');
      const prev = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(() => {
        btn.textContent = prev;
      }, 1500);
    });
  });

  // ---------------------------------------------------------------------------
  // Initial Hydration
  // ---------------------------------------------------------------------------
  loadPreset('runaway');
  loadDiffDemo();
  updatePolicyArtifacts();
})();
