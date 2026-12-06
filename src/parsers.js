import fs from 'node:fs';
import crypto from 'node:crypto';

export const MAX_FILE_BYTES = 25 * 1024 * 1024; // 25 MiB

const ENV_PLACEHOLDER_RE = /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/;

const PEM_BLOCK_RE = new RegExp(
  '-----BEGIN\\s+[A-Z0-9 ]*PRIVATE\\s+KEY-----[\\s\\S]*?-----END\\s+[A-Z0-9 ]*PRIVATE\\s+KEY-----',
  'g'
);

const URI_AUTH_RE = /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^:\s/@]*:)([^@\s/]+)@/g;
const BEARER_RE = /(\bBearer\s+)(?!\$\{[A-Za-z_][A-Za-z0-9_]*\}|\[REDACTED:)([A-Za-z0-9._~+/-]{8,}=*)/gi;
const BASIC_RE = /(\bBasic\s+)(?!\$\{[A-Za-z_][A-Za-z0-9_]*\}|\[REDACTED:)([A-Za-z0-9+/=]{8,})/gi;
const INLINE_KV_RE = /(\b(?:[A-Z0-9_]*?(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|AUTHORIZATION|DATABASE_URL))\b\s*=\s*["']?)(?!\$\{[A-Za-z_][A-Za-z0-9_]*\}|\[REDACTED:)([^\s"',;}{]+)(["']?)/gi;

const TOKEN_PATTERNS = [
  [/\bsk-ant-(?:api\d+-)?[A-Za-z0-9_-]{16,255}\b/g, '[REDACTED:anthropic_key]'],
  [/\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,255}\b/g, '[REDACTED:openai_key]'],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b/g, '[REDACTED:github_token]'],
  [/\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g, '[REDACTED:github_token]'],
  [/\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b/g, '[REDACTED:aws_key]'],
  [/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}\b/g, '[REDACTED:stripe_key]'],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,255}\b/g, '[REDACTED:slack_token]'],
  [/\bAIza[0-9A-Za-z_-]{35}\b/g, '[REDACTED:google_api_key]'],
];

const SENSITIVE_KEY_EXACT = new Set([
  'token',
  'secret',
  'password',
  'passwd',
  'pwd',
  'api_key',
  'apikey',
  'access_key',
  'secret_key',
  'private_key',
  'client_secret',
  'authorization',
  'auth_header',
  'database_url',
  'connection_string',
  'dsn',
  'bearer',
  'credential',
  'credentials',
  'cookie',
  'set_cookie',
  'x_api_key',
  'openai_api_key',
  'anthropic_api_key',
  'github_token',
  'aws_secret_access_key',
  'aws_session_token',
]);

function isSensitiveKey(key) {
  if (!key) return false;
  const normalized = String(key)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();

  if (SENSITIVE_KEY_EXACT.has(normalized)) return true;
  if (
    normalized.endsWith('_token') ||
    normalized.endsWith('_secret') ||
    normalized.endsWith('_password') ||
    normalized.endsWith('_passwd') ||
    normalized.endsWith('_api_key') ||
    normalized.endsWith('_apikey') ||
    normalized.endsWith('_private_key') ||
    normalized.endsWith('_access_key') ||
    normalized.endsWith('_database_url') ||
    normalized.endsWith('_authorization')
  ) {
    return true;
  }
  return false;
}

/**
 * Redacts credentials, tokens, PEM private keys, and basic-auth URI passwords from text
 * while preserving `${ENV_VAR}` placeholders.
 */
export function redactSecrets(text) {
  if (typeof text !== 'string' || text.length === 0) return text;
  if (ENV_PLACEHOLDER_RE.test(text.trim())) return text;

  let out = text.replace(PEM_BLOCK_RE, '[REDACTED:private_key]');
  out = out.replace(URI_AUTH_RE, (full, prefix, pass) => {
    if (ENV_PLACEHOLDER_RE.test(pass)) return full;
    return `${prefix}[REDACTED:uri_password]@`;
  });
  for (const [pattern, replacement] of TOKEN_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  out = out.replace(BEARER_RE, '$1[REDACTED:bearer_token]');
  out = out.replace(BASIC_RE, '$1[REDACTED:basic_auth]');
  out = out.replace(INLINE_KV_RE, '$1[REDACTED:secret]$3');
  return out;
}

/**
 * Recursively clones and redacts secrets in objects/arrays based on key names and string patterns.
 */
export function redactObject(obj, forceSensitive = false, seen = new WeakSet()) {
  if (obj === null || obj === undefined) return obj;

  if (typeof obj === 'string') {
    if (forceSensitive) {
      if (ENV_PLACEHOLDER_RE.test(obj.trim()) || obj.startsWith('[REDACTED:')) {
        return obj;
      }
      return '[REDACTED:sensitive_key]';
    }
    return redactSecrets(obj);
  }

  if (typeof obj === 'number' || typeof obj === 'boolean') {
    return forceSensitive ? '[REDACTED:sensitive_key]' : obj;
  }

  if (typeof obj !== 'object') {
    return forceSensitive ? '[REDACTED:sensitive_key]' : String(obj);
  }

  if (obj instanceof Date) {
    return obj.toISOString();
  }

  if (seen.has(obj)) {
    return '[Circular]';
  }
  seen.add(obj);

  if (Array.isArray(obj)) {
    return obj.map((item) => redactObject(item, forceSensitive, seen));
  }

  const result = {};
  for (const [k, v] of Object.entries(obj)) {
    const childSensitive = forceSensitive || isSensitiveKey(k);
    result[k] = redactObject(v, childSensitive, seen);
  }
  return result;
}

/**
 * Deterministic sorted-key JSON serialization.
 */
export function canonicalize(value) {
  if (value === null) return 'null';
  if (value === undefined) return undefined;

  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') return Number.isFinite(value) ? JSON.stringify(value) : 'null';
  if (t === 'string') return JSON.stringify(value);
  if (t !== 'object') return undefined;

  if (value instanceof Date) {
    return JSON.stringify(value.toISOString());
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => {
      const serialized = canonicalize(item);
      return serialized === undefined ? 'null' : serialized;
    });
    return `[${items.join(',')}]`;
  }

  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const key of keys) {
    const serialized = canonicalize(value[key]);
    if (serialized !== undefined) {
      pairs.push(`${JSON.stringify(key)}:${serialized}`);
    }
  }
  return `{${pairs.join(',')}}`;
}

/**
 * Reads a regular file safely, refusing symlinks and enforcing a size cap.
 */
export function readSafeFile(filePath, maxBytes = MAX_FILE_BYTES) {
  const lstat = fs.lstatSync(filePath);
  if (lstat.isSymbolicLink()) {
    throw new Error(`Refusing to read symlink: ${filePath}`);
  }
  if (!lstat.isFile()) {
    throw new Error(`Path is not a regular file: ${filePath}`);
  }
  if (lstat.size > maxBytes) {
    throw new Error(`File exceeds ${maxBytes} byte limit (${lstat.size} bytes): ${filePath}`);
  }

  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new Error(`Path is not a regular file: ${filePath}`);
    }
    if (fstat.size > maxBytes) {
      throw new Error(`File exceeds ${maxBytes} byte limit (${fstat.size} bytes): ${filePath}`);
    }
    const buf = fs.readFileSync(fd);
    if (buf.byteLength > maxBytes) {
      throw new Error(`File exceeds ${maxBytes} byte limit: ${filePath}`);
    }
    return buf.toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function computeFingerprint(toolName, redactedArgs) {
  const canonical = canonicalize({
    toolName: toolName || null,
    redactedArgs: redactedArgs ?? null,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function toNonNegNumber(val, fallback = 0) {
  const num = Number(val);
  return Number.isFinite(num) && num >= 0 ? num : fallback;
}

function parseTimestampMs(raw) {
  if (raw === null || raw === undefined || raw === '') return null;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    if (raw > 1e15) return Math.floor(raw / 1e6); // ns -> ms
    if (raw > 1e12) return Math.floor(raw); // ms
    if (raw > 1e9) return Math.floor(raw * 1000); // s -> ms
    return raw;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^\d+$/.test(trimmed)) {
      if (trimmed.length >= 16) {
        return Number(BigInt(trimmed) / 1000000n);
      }
      return parseTimestampMs(Number(trimmed));
    }
    const ms = Date.parse(trimmed);
    return Number.isFinite(ms) ? ms : null;
  }
  return null;
}

function toIsoTimestamp(raw) {
  const ms = parseTimestampMs(raw);
  if (ms === null || !Number.isFinite(ms)) return null;
  try {
    return new Date(ms).toISOString();
  } catch {
    return null;
  }
}

function tryParseJson(val) {
  if (typeof val !== 'string') return val;
  const trimmed = val.trim();
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return val;
    }
  }
  return val;
}

function extractErrorSnippet(val) {
  if (val === null || val === undefined) return null;
  if (typeof val === 'string') {
    const redacted = redactSecrets(val);
    return redacted.length > 500 ? `${redacted.slice(0, 497)}...` : redacted;
  }
  if (Array.isArray(val)) {
    const text = val
      .map((part) => (typeof part === 'string' ? part : part?.text || JSON.stringify(redactObject(part))))
      .join('\n');
    return extractErrorSnippet(text);
  }
  if (typeof val === 'object') {
    return extractErrorSnippet(val.message || val.error || JSON.stringify(redactObject(val)));
  }
  return String(val);
}

function unwrapOtelValue(val) {
  if (val === null || val === undefined) return undefined;
  if (typeof val !== 'object') return val;
  if ('stringValue' in val) return val.stringValue;
  if ('intValue' in val) return Number(val.intValue);
  if ('doubleValue' in val) return Number(val.doubleValue);
  if ('boolValue' in val) return Boolean(val.boolValue);
  if ('arrayValue' in val && Array.isArray(val.arrayValue?.values)) {
    return val.arrayValue.values.map(unwrapOtelValue);
  }
  if ('kvlistValue' in val && Array.isArray(val.kvlistValue?.values)) {
    const obj = {};
    for (const kv of val.kvlistValue.values) {
      if (kv?.key) obj[kv.key] = unwrapOtelValue(kv.value);
    }
    return obj;
  }
  return val;
}

function extractOtelAttributes(attrs) {
  const map = {};
  if (!attrs) return map;
  if (Array.isArray(attrs)) {
    for (const item of attrs) {
      if (item && typeof item.key === 'string') {
        map[item.key] = unwrapOtelValue(item.value);
      }
    }
  } else if (typeof attrs === 'object') {
    for (const [k, v] of Object.entries(attrs)) {
      map[k] = unwrapOtelValue(v);
    }
  }
  return map;
}

function parseOtelRecords(docs) {
  const rawEvents = [];
  let sessionId = null;

  for (const doc of docs) {
    const resourceSpans = Array.isArray(doc?.resourceSpans) ? doc.resourceSpans : [];
    for (const rs of resourceSpans) {
      const resourceAttrs = extractOtelAttributes(rs?.resource?.attributes);
      const scopeSpans = Array.isArray(rs?.scopeSpans)
        ? rs.scopeSpans
        : Array.isArray(rs?.instrumentationLibrarySpans)
          ? rs.instrumentationLibrarySpans
          : [];

      for (const ss of scopeSpans) {
        const spans = Array.isArray(ss?.spans) ? ss.spans : [];
        for (const span of spans) {
          const spanAttrs = extractOtelAttributes(span?.attributes);
          const attrs = { ...resourceAttrs, ...spanAttrs };

          if (!sessionId) {
            sessionId =
              attrs['gen_ai.conversation.id'] ||
              attrs['session.id'] ||
              span.traceId ||
              null;
          }

          const startNs = span.startTimeUnixNano ?? span.startTimeNs ?? null;
          const endNs = span.endTimeUnixNano ?? span.endTimeNs ?? null;
          const startMs = parseTimestampMs(startNs);
          let durationMs = 0;
          if (startNs !== null && endNs !== null) {
            try {
              const diffNs = BigInt(String(endNs)) - BigInt(String(startNs));
              if (diffNs > 0n) {
                durationMs = Number(diffNs) / 1e6;
              }
            } catch {
              const endMs = parseTimestampMs(endNs);
              if (startMs !== null && endMs !== null && endMs >= startMs) {
                durationMs = endMs - startMs;
              }
            }
          } else if (span.durationMs !== undefined) {
            durationMs = toNonNegNumber(span.durationMs, 0);
          }

          const toolName =
            attrs['gen_ai.tool.name'] ||
            attrs['tool.name'] ||
            null;

          const agent =
            attrs['gen_ai.agent.name'] ||
            attrs['agent.name'] ||
            attrs['service.name'] ||
            'main';

          const model =
            attrs['gen_ai.response.model'] ||
            attrs['gen_ai.request.model'] ||
            attrs['llm.model_name'] ||
            null;

          const inputTokens = toNonNegNumber(
            attrs['gen_ai.usage.input_tokens'] ?? attrs['gen_ai.usage.prompt_tokens'],
            0
          );
          const outputTokens = toNonNegNumber(
            attrs['gen_ai.usage.output_tokens'] ?? attrs['gen_ai.usage.completion_tokens'],
            0
          );
          const cacheReadTokens = toNonNegNumber(
            attrs['gen_ai.usage.cache_read_input_tokens'] ?? attrs['gen_ai.usage.cached_tokens'],
            0
          );
          const cacheWriteTokens = toNonNegNumber(
            attrs['gen_ai.usage.cache_creation_input_tokens'],
            0
          );

          const rawArgs =
            attrs['gen_ai.tool.call.arguments'] ??
            attrs['gen_ai.tool.arguments'] ??
            attrs['tool.input'] ??
            attrs['tool.arguments'] ??
            null;
          const parsedArgs = rawArgs !== null ? tryParseJson(rawArgs) : null;
          const redactedArgs = parsedArgs !== null ? redactObject(parsedArgs) : null;

          const statusCode = span?.status?.code;
          const isErr =
            statusCode === 2 ||
            statusCode === 'STATUS_CODE_ERROR' ||
            statusCode === 'ERROR';
          const error = isErr
            ? extractErrorSnippet(span?.status?.message || attrs['error.type'] || 'OTel span error')
            : null;

          const explicitCost =
            attrs['gen_ai.usage.cost_usd'] ?? attrs['llm.cost_usd'] ?? null;
          const explicitCostUsd =
            typeof explicitCost === 'number' && Number.isFinite(explicitCost)
              ? explicitCost
              : null;

          rawEvents.push({
            _sortMs: startMs ?? 0,
            ts: toIsoTimestamp(startNs),
            agent: String(agent),
            role: toolName ? 'tool' : 'assistant',
            type: toolName ? 'tool_call' : String(attrs['gen_ai.operation.name'] || 'span'),
            toolName: toolName ? String(toolName) : null,
            redactedArgs,
            ok: !isErr,
            error,
            durationMs,
            inputTokens,
            outputTokens,
            cacheReadTokens,
            cacheWriteTokens,
            model: model ? String(model) : null,
            explicitCostUsd,
          });
        }
      }
    }
  }

  rawEvents.sort((a, b) => a._sortMs - b._sortMs);
  return { sessionId, rawEvents };
}

function parseClaudeCodeRecords(records) {
  const rawEvents = [];
  const pendingTools = new Map();
  let sessionId = null;

  for (const rec of records) {
    if (!rec || typeof rec !== 'object') continue;
    if (!sessionId && rec.sessionId) sessionId = String(rec.sessionId);

    const tsMs = parseTimestampMs(rec.timestamp ?? rec.ts);
    const ts = toIsoTimestamp(rec.timestamp ?? rec.ts);
    const agent = rec.agentId
      ? String(rec.agentId)
      : rec.agent
        ? String(rec.agent)
        : rec.isSidechain
          ? 'subagent'
          : 'main';

    const msg = rec.message;
    if (!msg || typeof msg !== 'object') continue;

    const content = Array.isArray(msg.content) ? msg.content : [];
    const usage = msg.usage || rec.usage || {};
    const inputTokens = toNonNegNumber(usage.input_tokens, 0);
    const outputTokens = toNonNegNumber(usage.output_tokens, 0);
    const cacheReadTokens = toNonNegNumber(usage.cache_read_input_tokens, 0);
    const cacheWriteTokens = toNonNegNumber(usage.cache_creation_input_tokens, 0);
    const model = msg.model ? String(msg.model) : rec.model ? String(rec.model) : null;
    const explicitCostUsd =
      typeof rec.costUSD === 'number' && Number.isFinite(rec.costUSD)
        ? rec.costUSD
        : typeof rec.costUsd === 'number' && Number.isFinite(rec.costUsd)
          ? rec.costUsd
          : null;

    if (rec.type === 'assistant' || msg.role === 'assistant') {
      const toolUses = content.filter((b) => b && b.type === 'tool_use');
      if (toolUses.length > 0) {
        toolUses.forEach((tu, idx) => {
          const isFirst = idx === 0;
          const redactedArgs =
            tu.input !== undefined ? redactObject(tu.input) : null;
          const ev = {
            _tsMs: tsMs,
            ts,
            agent,
            role: 'assistant',
            type: 'tool_call',
            toolName: tu.name ? String(tu.name) : null,
            redactedArgs,
            ok: true,
            error: null,
            durationMs: isFirst ? toNonNegNumber(rec.durationMs, 0) : 0,
            inputTokens: isFirst ? inputTokens : 0,
            outputTokens: isFirst ? outputTokens : 0,
            cacheReadTokens: isFirst ? cacheReadTokens : 0,
            cacheWriteTokens: isFirst ? cacheWriteTokens : 0,
            model,
            explicitCostUsd: isFirst ? explicitCostUsd : null,
          };
          rawEvents.push(ev);
          if (tu.id) {
            pendingTools.set(String(tu.id), ev);
          }
        });
      } else {
        rawEvents.push({
          _tsMs: tsMs,
          ts,
          agent,
          role: 'assistant',
          type: 'llm_turn',
          toolName: null,
          redactedArgs: null,
          ok: true,
          error: null,
          durationMs: toNonNegNumber(rec.durationMs, 0),
          inputTokens,
          outputTokens,
          cacheReadTokens,
          cacheWriteTokens,
          model,
          explicitCostUsd,
        });
      }
      continue;
    }

    if (rec.type === 'user' || msg.role === 'user') {
      const toolResults = content.filter((b) => b && b.type === 'tool_result');
      if (toolResults.length > 0) {
        for (const tr of toolResults) {
          const isErr = Boolean(tr.is_error);
          const errText = isErr ? extractErrorSnippet(tr.content || 'Tool execution failed') : null;
          const target = tr.tool_use_id ? pendingTools.get(String(tr.tool_use_id)) : null;
          if (target) {
            if (isErr) {
              target.ok = false;
              target.error = errText;
            }
            const resDur = toNonNegNumber(rec.toolUseResult?.durationMs ?? rec.durationMs, 0);
            if (resDur > 0 && target.durationMs === 0) {
              target.durationMs = resDur;
            } else if (target.durationMs === 0 && tsMs !== null && target._tsMs !== null && tsMs >= target._tsMs) {
              target.durationMs = tsMs - target._tsMs;
            }
          } else {
            rawEvents.push({
              _tsMs: tsMs,
              ts,
              agent,
              role: 'tool',
              type: 'tool_result',
              toolName: tr.name ? String(tr.name) : null,
              redactedArgs: null,
              ok: !isErr,
              error: errText,
              durationMs: toNonNegNumber(rec.toolUseResult?.durationMs ?? rec.durationMs, 0),
              inputTokens: 0,
              outputTokens: 0,
              cacheReadTokens: 0,
              cacheWriteTokens: 0,
              model,
              explicitCostUsd: null,
            });
          }
        }
      } else if (typeof msg.content === 'string' || content.some((b) => b?.type === 'text')) {
        rawEvents.push({
          _tsMs: tsMs,
          ts,
          agent,
          role: 'user',
          type: 'user_message',
          toolName: null,
          redactedArgs: null,
          ok: true,
          error: null,
          durationMs: 0,
          inputTokens: 0,
          outputTokens: 0,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          model,
          explicitCostUsd: null,
        });
      }
    }
  }

  return { sessionId, rawEvents };
}

function parseCodexUsage(usageObj) {
  if (!usageObj || typeof usageObj !== 'object') {
    return { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 };
  }
  const rawInput = toNonNegNumber(usageObj.input_tokens ?? usageObj.prompt_tokens, 0);
  const cached = toNonNegNumber(
    usageObj.input_tokens_details?.cached_tokens ??
      usageObj.prompt_tokens_details?.cached_tokens ??
      usageObj.cached_input_tokens,
    0
  );
  // OpenAI/Codex reports cached_tokens as a subset of input_tokens when cached <= rawInput.
  const uncachedInput = cached > 0 && cached <= rawInput ? rawInput - cached : rawInput;
  const outputTokens = toNonNegNumber(usageObj.output_tokens ?? usageObj.completion_tokens, 0);
  return {
    inputTokens: uncachedInput,
    outputTokens,
    cacheReadTokens: cached,
    cacheWriteTokens: 0,
  };
}

function parseCodexRecords(records) {
  const rawEvents = [];
  const pendingCalls = new Map();
  let sessionId = null;
  let lastUnattributedIdx = -1;

  for (const rec of records) {
    if (!rec || typeof rec !== 'object') continue;
    if (!sessionId) {
      sessionId = rec.session_id || rec.sessionId || rec.thread_id || rec.response?.id || null;
      if (sessionId) sessionId = String(sessionId);
    }

    const tsRaw = rec.timestamp ?? rec.ts ?? rec.created_at ?? null;
    const tsMs = parseTimestampMs(tsRaw);
    const ts = toIsoTimestamp(tsRaw);
    const agent = rec.agent ? String(rec.agent) : 'main';
    const item = rec.item && typeof rec.item === 'object' ? rec.item : null;
    const recType = rec.type || '';
    const itemType = item?.type || '';

    const recModel =
      rec.model || rec.response?.model || item?.model || null;

    if (
      recType === 'function_call' ||
      (item && (itemType === 'function_call' || itemType === 'mcp_tool_call' || itemType === 'command_execution' || itemType === 'file_change'))
    ) {
      const src = item || rec;
      let toolName = src.name || src.tool || null;
      let args = src.arguments !== undefined ? tryParseJson(src.arguments) : src.input ?? src.args ?? null;
      let ok = true;
      let error = null;

      if (itemType === 'command_execution') {
        toolName = toolName || 'command_execution';
        args = args ?? (src.command ? { command: src.command } : null);
        if (typeof src.exit_code === 'number' && src.exit_code !== 0) {
          ok = false;
          error = extractErrorSnippet(src.aggregated_output || `Exit code ${src.exit_code}`);
        } else if (src.status === 'failed' || src.status === 'error') {
          ok = false;
          error = extractErrorSnippet(src.error || src.aggregated_output || 'Command execution failed');
        }
      } else if (itemType === 'file_change') {
        toolName = toolName || 'apply_patch';
        args = args ?? (src.changes ? { changes: src.changes } : null);
        if (src.status === 'failed') {
          ok = false;
          error = extractErrorSnippet(src.error || 'File change failed');
        }
      } else if (src.status === 'failed' || src.status === 'error' || src.error) {
        ok = false;
        error = extractErrorSnippet(src.error || 'Tool call failed');
      }

      const usage = parseCodexUsage(rec.usage || src.usage);
      const ev = {
        _tsMs: tsMs,
        ts,
        agent,
        role: 'assistant',
        type: 'tool_call',
        toolName: toolName ? String(toolName) : null,
        redactedArgs: args !== null && args !== undefined ? redactObject(args) : null,
        ok,
        error,
        durationMs: toNonNegNumber(src.duration_ms ?? src.durationMs ?? rec.durationMs, 0),
        inputTokens: usage.inputTokens,
        outputTokens: usage.outputTokens,
        cacheReadTokens: usage.cacheReadTokens,
        cacheWriteTokens: usage.cacheWriteTokens,
        model: recModel ? String(recModel) : null,
        explicitCostUsd:
          typeof rec.cost_usd === 'number' && Number.isFinite(rec.cost_usd)
            ? rec.cost_usd
            : typeof rec.costUsd === 'number' && Number.isFinite(rec.costUsd)
              ? rec.costUsd
              : null,
      };
      const idx = rawEvents.length;
      rawEvents.push(ev);
      if (
        usage.inputTokens === 0 &&
        usage.outputTokens === 0 &&
        usage.cacheReadTokens === 0
      ) {
        lastUnattributedIdx = idx;
      } else {
        lastUnattributedIdx = -1;
      }
      const callId = src.call_id || src.id;
      if (callId) {
        pendingCalls.set(String(callId), ev);
      }
      continue;
    }

    if (recType === 'function_call_output') {
      const callId = rec.call_id || rec.id;
      const target = callId ? pendingCalls.get(String(callId)) : null;
      let isErr = rec.status === 'failed' || rec.status === 'error' || Boolean(rec.error);
      let errMsg = rec.error ? extractErrorSnippet(rec.error) : null;

      if (!isErr && typeof rec.output === 'string') {
        const parsedOut = tryParseJson(rec.output);
        if (parsedOut && typeof parsedOut === 'object' && (parsedOut.error || parsedOut.is_error)) {
          isErr = true;
          errMsg = extractErrorSnippet(parsedOut.error || parsedOut.message || rec.output);
        }
      }

      if (target) {
        if (isErr) {
          target.ok = false;
          target.error = errMsg || 'Function call failed';
        }
        const dur = toNonNegNumber(rec.duration_ms ?? rec.durationMs, 0);
        if (dur > 0 && target.durationMs === 0) {
          target.durationMs = dur;
        } else if (target.durationMs === 0 && tsMs !== null && target._tsMs !== null && tsMs >= target._tsMs) {
          target.durationMs = tsMs - target._tsMs;
        }
      } else {
        rawEvents.push({
          _tsMs: tsMs,
          ts,
          agent,
          role: 'tool',
          type: 'tool_result',
          toolName: rec.name ? String(rec.name) : null,
          redactedArgs: null,
          ok: !isErr,
          error: errMsg,
          durationMs: toNonNegNumber(rec.duration_ms ?? rec.durationMs, 0),
          inputTokens: 0,
          outputTokens: 0,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          model: recModel ? String(recModel) : null,
          explicitCostUsd: null,
        });
      }
      continue;
    }

    if (recType === 'response.completed' || recType === 'turn.completed' || rec.usage) {
      const usageObj = rec.response?.usage || rec.usage;
      const usage = parseCodexUsage(usageObj);
      const explicitCost =
        rec.cost_usd ?? rec.costUsd ?? rec.response?.cost_usd ?? null;
      const explicitCostUsd =
        typeof explicitCost === 'number' && Number.isFinite(explicitCost) ? explicitCost : null;

      if (lastUnattributedIdx >= 0) {
        const target = rawEvents[lastUnattributedIdx];
        target.inputTokens += usage.inputTokens;
        target.outputTokens += usage.outputTokens;
        target.cacheReadTokens += usage.cacheReadTokens;
        target.cacheWriteTokens += usage.cacheWriteTokens;
        if (!target.model && recModel) target.model = String(recModel);
        if (target.explicitCostUsd === null && explicitCostUsd !== null) {
          target.explicitCostUsd = explicitCostUsd;
        }
        lastUnattributedIdx = -1;
      } else {
        rawEvents.push({
          _tsMs: tsMs,
          ts,
          agent,
          role: 'assistant',
          type: 'llm_turn',
          toolName: null,
          redactedArgs: null,
          ok: true,
          error: null,
          durationMs: toNonNegNumber(rec.duration_ms ?? rec.durationMs, 0),
          inputTokens: usage.inputTokens,
          outputTokens: usage.outputTokens,
          cacheReadTokens: usage.cacheReadTokens,
          cacheWriteTokens: usage.cacheWriteTokens,
          model: recModel ? String(recModel) : null,
          explicitCostUsd,
        });
      }
    }
  }

  return { sessionId, rawEvents };
}

function parseGenericRecords(records) {
  const rawEvents = [];
  let sessionId = null;

  for (const rec of records) {
    if (!rec || typeof rec !== 'object') continue;
    if (!sessionId && (rec.sessionId || rec.session_id)) {
      sessionId = String(rec.sessionId || rec.session_id);
    }

    const toolName = rec.toolName ?? rec.tool ?? null;
    const rawArgs = rec.redactedArgs ?? rec.args ?? rec.input ?? null;
    const redactedArgs = rawArgs !== null && rawArgs !== undefined ? redactObject(rawArgs) : null;

    let ok = true;
    if (typeof rec.ok === 'boolean') {
      ok = rec.ok;
    } else if (typeof rec.status === 'string') {
      const s = rec.status.toLowerCase();
      if (s === 'error' || s === 'failed' || s === 'fail' || s === 'denied' || s === 'blocked') {
        ok = false;
      }
    } else if (typeof rec.decision === 'string') {
      const d = rec.decision.toLowerCase();
      if (d === 'deny' || d === 'block' || d === 'blocked' || d === 'error' || d === 'fail' || d === 'failed') {
        ok = false;
      }
    } else if (rec.error) {
      ok = false;
    }

    const error = !ok
      ? extractErrorSnippet(rec.error || rec.reason || rec.decision || 'Operation failed')
      : rec.error
        ? extractErrorSnippet(rec.error)
        : null;

    const rawCost = rec.explicitCostUsd ?? rec.costUsd ?? rec.cost_usd ?? null;
    const explicitCostUsd =
      typeof rawCost === 'number' && Number.isFinite(rawCost) ? rawCost : null;

    rawEvents.push({
      ts: toIsoTimestamp(rec.ts ?? rec.timestamp),
      agent: rec.agent ? String(rec.agent) : 'main',
      role: rec.role ? String(rec.role) : toolName ? 'tool' : 'assistant',
      type: rec.type ? String(rec.type) : rec.event ? String(rec.event) : toolName ? 'tool_call' : 'event',
      toolName: toolName ? String(toolName) : null,
      redactedArgs,
      ok,
      error,
      durationMs: toNonNegNumber(rec.durationMs ?? rec.duration_ms, 0),
      inputTokens: toNonNegNumber(rec.inputTokens ?? rec.input_tokens, 0),
      outputTokens: toNonNegNumber(rec.outputTokens ?? rec.output_tokens, 0),
      cacheReadTokens: toNonNegNumber(rec.cacheReadTokens ?? rec.cache_read_tokens ?? rec.cacheRead, 0),
      cacheWriteTokens: toNonNegNumber(rec.cacheWriteTokens ?? rec.cache_write_tokens ?? rec.cacheWrite, 0),
      model: rec.model ? String(rec.model) : null,
      explicitCostUsd,
    });
  }

  return { sessionId, rawEvents };
}

function detectFormat(records, isSingleObject) {
  if (isSingleObject && records.length === 1 && Array.isArray(records[0]?.resourceSpans)) {
    return 'otel';
  }
  for (const r of records) {
    if (!r || typeof r !== 'object') continue;
    if (Array.isArray(r.resourceSpans)) return 'otel';
    if ((r.type === 'assistant' || r.type === 'user') && r.message && Array.isArray(r.message.content)) {
      return 'claude-code';
    }
    if (
      r.type === 'function_call' ||
      r.type === 'function_call_output' ||
      r.type === 'response.completed' ||
      r.type === 'turn.completed' ||
      r.type === 'item.completed' ||
      r.type === 'response.output_item.done' ||
      (r.item && typeof r.item.type === 'string') ||
      r.usage?.input_tokens_details !== undefined
    ) {
      return 'codex';
    }
  }
  return 'generic';
}

function finalizeEvents(rawEvents) {
  const events = [];
  const modelCounts = new Map();

  for (let i = 0; i < rawEvents.length; i++) {
    const ev = rawEvents[i];
    const safeAgent = redactSecrets(String(ev.agent || 'main'));
    const safeToolName = ev.toolName ? redactSecrets(String(ev.toolName)) : null;
    const safeModel = ev.model ? redactSecrets(String(ev.model)) : null;
    if (safeModel) {
      modelCounts.set(safeModel, (modelCounts.get(safeModel) || 0) + 1);
    }
    events.push({
      seq: i + 1,
      ts: ev.ts ?? null,
      agent: safeAgent,
      role: redactSecrets(String(ev.role || 'assistant')),
      type: redactSecrets(String(ev.type || 'event')),
      toolName: safeToolName,
      redactedArgs: ev.redactedArgs ?? null,
      argsFingerprint: computeFingerprint(safeToolName, ev.redactedArgs ?? null),
      ok: Boolean(ev.ok),
      error: ev.error ? redactSecrets(String(ev.error)) : null,
      durationMs: toNonNegNumber(ev.durationMs, 0),
      inputTokens: toNonNegNumber(ev.inputTokens, 0),
      outputTokens: toNonNegNumber(ev.outputTokens, 0),
      cacheReadTokens: toNonNegNumber(ev.cacheReadTokens, 0),
      cacheWriteTokens: toNonNegNumber(ev.cacheWriteTokens, 0),
      model: safeModel,
      explicitCostUsd:
        typeof ev.explicitCostUsd === 'number' && Number.isFinite(ev.explicitCostUsd)
          ? ev.explicitCostUsd
          : null,
    });
  }

  let primaryModel = null;
  let maxCount = 0;
  for (const [m, c] of modelCounts.entries()) {
    if (c > maxCount) {
      maxCount = c;
      primaryModel = m;
    }
  }

  return { events, primaryModel };
}

/**
 * Parses and normalizes trace text (OTel JSON, Claude Code JSONL, Codex JSONL, Generic/AgentGate JSON/JSONL).
 */
export function parseTraceContent(rawText, options = {}) {
  const text = typeof rawText === 'string' ? rawText.trim() : '';
  const parseErrors = [];

  if (!text) {
    return {
      format: options.format && options.format !== 'auto' ? options.format : 'generic',
      sessionId: null,
      model: null,
      parseErrors,
      events: [],
    };
  }

  let records = [];
  let isSingleObject = false;

  if (text.startsWith('{') || text.startsWith('[')) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) {
        records = parsed;
      } else if (parsed && typeof parsed === 'object') {
        records = [parsed];
        isSingleObject = true;
      }
    } catch {
      // Fall through to JSONL line-by-line parsing
    }
  }

  if (records.length === 0) {
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;
      try {
        records.push(JSON.parse(line));
      } catch (err) {
        parseErrors.push({
          line: i + 1,
          message: redactSecrets(err instanceof Error ? err.message : String(err)),
        });
      }
    }
  }

  const format =
    options.format && options.format !== 'auto'
      ? options.format
      : detectFormat(records, isSingleObject);

  let parsedResult;
  switch (format) {
    case 'otel':
      parsedResult = parseOtelRecords(records);
      break;
    case 'claude-code':
      parsedResult = parseClaudeCodeRecords(records);
      break;
    case 'codex':
      parsedResult = parseCodexRecords(records);
      break;
    case 'generic':
    default:
      parsedResult = parseGenericRecords(records);
      break;
  }

  const { events, primaryModel } = finalizeEvents(parsedResult.rawEvents);

  return {
    format,
    sessionId: parsedResult.sessionId ? redactSecrets(String(parsedResult.sessionId)) : null,
    model: primaryModel,
    parseErrors,
    events,
  };
}

/**
 * Reads and parses a trace file safely (refuses symlinks and enforces 25 MiB cap).
 */
export function parseTraceFile(filePath, options = {}) {
  const rawText = readSafeFile(filePath, options.maxBytes ?? MAX_FILE_BYTES);
  return parseTraceContent(rawText, options);
}
