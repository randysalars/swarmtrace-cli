import { redactSecrets } from './parsers.js';

function escapeHtml(val) {
  if (val === null || val === undefined) return '';
  return redactSecrets(String(val))
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeXml(val) {
  if (val === null || val === undefined) return '';
  return redactSecrets(String(val))
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function escapeMdCell(val) {
  if (val === null || val === undefined) return '';
  return redactSecrets(String(val))
    .replace(/\r?\n/g, ' ')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function escapeMdText(val) {
  if (val === null || val === undefined) return '';
  return redactSecrets(String(val))
    .replace(/\r?\n/g, ' ')
    .replace(/`/g, '\\`')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function fmtUsd(n) {
  const v = Number(n || 0);
  return `$${v.toFixed(4)}`;
}

function fmtPct(ratio) {
  const v = Number(ratio || 0) * 100;
  return `${v.toFixed(1)}%`;
}

function fmtSigned(n, digits = 0, prefix = '', suffix = '') {
  const v = Number(n || 0);
  const sign = v > 0 ? '+' : v < 0 ? '-' : '';
  return `${sign}${prefix}${Math.abs(v).toFixed(digits)}${suffix}`;
}

function fmtDuration(ms) {
  const v = Number(ms || 0);
  if (v >= 60000) return `${(v / 60000).toFixed(2)}m`;
  if (v >= 1000) return `${(v / 1000).toFixed(2)}s`;
  return `${Math.round(v)}ms`;
}

export function formatAnalysisText(analysis) {
  const lines = [];
  lines.push(
    `SwarmTrace Analysis | Score: ${analysis.score}/100 (Grade ${analysis.grade}) | Format: ${analysis.format}`
  );
  if (analysis.sessionId) lines.push(`Session: ${analysis.sessionId}`);
  if (analysis.model) lines.push(`Model:   ${analysis.model}`);
  lines.push(
    `Events: ${analysis.eventCount} | Tool Calls: ${analysis.toolCallCount} | Errors: ${analysis.errorCount} | Duration: ${fmtDuration(analysis.totalDurationMs)}`
  );
  lines.push(
    `Cost:   ${fmtUsd(analysis.totalCostUsd)} (Wasted: ${fmtUsd(analysis.totalWastedUsd)}, ${fmtPct(analysis.wastedShare)})`
  );
  lines.push(
    `Tokens: ${analysis.tokens.total.toLocaleString('en-US')} (in=${analysis.tokens.input}, out=${analysis.tokens.output}, cacheRead=${analysis.tokens.cacheRead}, cacheWrite=${analysis.tokens.cacheWrite}, cacheHit=${fmtPct(analysis.cacheHitRate)})`
  );

  lines.push('');
  lines.push(`MAST Findings (${analysis.findings.length}):`);
  if (analysis.findings.length === 0) {
    lines.push('  None — no MAST failure modes detected.');
  } else {
    for (const f of analysis.findings) {
      lines.push(
        `  [${f.severity.toUpperCase()}] ${f.id} ${f.title}: ${f.message}`
      );
    }
  }

  if (analysis.agents.length > 0) {
    lines.push('');
    lines.push('Agents:');
    for (const a of analysis.agents) {
      lines.push(
        `  - ${a.agent}: ${a.events} events, ${a.tokens} tokens, ${fmtUsd(a.costUsd)} (${fmtPct(a.shareOfCost)})`
      );
    }
  }

  if (analysis.tools.length > 0) {
    lines.push('');
    lines.push('Top Tools:');
    for (const t of analysis.tools.slice(0, 15)) {
      lines.push(
        `  - ${t.toolName}: ${t.calls} calls, ${t.errors} err, ${fmtUsd(t.costUsd)}, ${fmtDuration(t.durationMs)}`
      );
    }
  }

  return redactSecrets(`${lines.join('\n')}\n`);
}

export function formatAnalysisJson(analysis) {
  return `${JSON.stringify(analysis, null, 2)}\n`;
}

export function formatAnalysisMarkdown(analysis) {
  const lines = [];
  lines.push(`## SwarmTrace Scorecard — Grade ${escapeMdText(analysis.grade)} (${analysis.score}/100)`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Format | ${escapeMdCell(analysis.format)} |`);
  lines.push(`| Session | ${escapeMdCell(analysis.sessionId || 'n/a')} |`);
  lines.push(`| Model | ${escapeMdCell(analysis.model || 'default')} |`);
  lines.push(`| Total Cost | ${fmtUsd(analysis.totalCostUsd)} |`);
  lines.push(`| Wasted Cost | ${fmtUsd(analysis.totalWastedUsd)} (${fmtPct(analysis.wastedShare)}) |`);
  lines.push(`| Total Tokens | ${analysis.tokens.total} |`);
  lines.push(`| Cache Hit Rate | ${fmtPct(analysis.cacheHitRate)} |`);
  lines.push(`| Events / Errors | ${analysis.eventCount} / ${analysis.errorCount} |`);
  lines.push(`| Duration | ${fmtDuration(analysis.totalDurationMs)} |`);
  lines.push('');

  lines.push(`### MAST Failure-Mode Findings (${analysis.findings.length})`);
  lines.push('');
  if (analysis.findings.length === 0) {
    lines.push('No MAST failure modes detected.');
  } else {
    lines.push('| ID | Severity | Title | Wasted USD | Details |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of analysis.findings) {
      lines.push(
        `| ${escapeMdCell(f.id)} | ${escapeMdCell(f.severity)} | ${escapeMdCell(f.title)} | ${fmtUsd(f.wastedUsd)} | ${escapeMdCell(f.message)} |`
      );
    }
  }

  if (analysis.agents.length > 0) {
    lines.push('');
    lines.push('### Agent Breakdown');
    lines.push('');
    lines.push('| Agent | Events | Tokens | Cost USD | Share |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const a of analysis.agents) {
      lines.push(
        `| ${escapeMdCell(a.agent)} | ${a.events} | ${a.tokens} | ${fmtUsd(a.costUsd)} | ${fmtPct(a.shareOfCost)} |`
      );
    }
  }

  if (analysis.tools.length > 0) {
    lines.push('');
    lines.push('### Tool Breakdown');
    lines.push('');
    lines.push('| Tool | Calls | Errors | Tokens | Cost USD | Duration |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const t of analysis.tools) {
      lines.push(
        `| ${escapeMdCell(t.toolName)} | ${t.calls} | ${t.errors} | ${t.tokens} | ${fmtUsd(t.costUsd)} | ${fmtDuration(t.durationMs)} |`
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

export function formatAnalysisHtml(analysis, { version = '0.1.0' } = {}) {
  let maxEventCost = 1e-9;
  let maxEventDuration = 1;
  for (const e of analysis.events) {
    const c = Number(e.costUsd || 0);
    const d = Number(e.durationMs || 0);
    if (c > maxEventCost) maxEventCost = c;
    if (d > maxEventDuration) maxEventDuration = d;
  }
  let maxToolCost = 1e-9;
  for (const t of analysis.tools) {
    const c = Number(t.costUsd || 0);
    if (c > maxToolCost) maxToolCost = c;
  }

  const findingsHtml =
    analysis.findings.length === 0
      ? '<p class="empty">No MAST failure modes detected.</p>'
      : analysis.findings
          .map(
            (f) => `<div class="finding sev-${escapeHtml(f.severity)}">
  <div class="finding-head">
    <span class="badge">${escapeHtml(f.severity.toUpperCase())}</span>
    <strong>${escapeHtml(f.id)} — ${escapeHtml(f.title)}</strong>
    <span class="mono">Wasted: ${escapeHtml(fmtUsd(f.wastedUsd))}</span>
  </div>
  <p>${escapeHtml(f.message)}</p>
</div>`
          )
          .join('\n');

  const agentsHtml = analysis.agents
    .map((a) => {
      const pct = Math.max(0, Math.min(100, (a.shareOfCost || 0) * 100));
      return `<tr>
  <td>${escapeHtml(a.agent)}</td>
  <td class="num">${a.events}</td>
  <td class="num">${a.errors}</td>
  <td class="num">${a.tokens.toLocaleString('en-US')}</td>
  <td class="num">${escapeHtml(fmtUsd(a.costUsd))}</td>
  <td><div class="bar-track"><div class="bar-fill bar-cost" style="width:${pct.toFixed(1)}%"></div></div><span class="mono">${escapeHtml(fmtPct(a.shareOfCost))}</span></td>
</tr>`;
    })
    .join('\n');

  const toolsHtml = analysis.tools
    .map((t) => {
      const pct = Math.max(0, Math.min(100, ((t.costUsd || 0) / maxToolCost) * 100));
      return `<tr>
  <td class="mono">${escapeHtml(t.toolName)}</td>
  <td class="num">${t.calls}</td>
  <td class="num">${t.errors}</td>
  <td class="num">${t.tokens.toLocaleString('en-US')}</td>
  <td class="num">${escapeHtml(fmtDuration(t.durationMs))}</td>
  <td><div class="bar-track"><div class="bar-fill bar-cost" style="width:${pct.toFixed(1)}%"></div></div><span class="mono">${escapeHtml(fmtUsd(t.costUsd))}</span></td>
</tr>`;
    })
    .join('\n');

  const flameRowsHtml = analysis.events
    .slice(0, 250)
    .map((ev) => {
      const costPct = Math.max(0, Math.min(100, ((ev.costUsd || 0) / maxEventCost) * 100));
      const latPct = Math.max(0, Math.min(100, ((ev.durationMs || 0) / maxEventDuration) * 100));
      const label = ev.toolName ? `${ev.agent}:${ev.toolName}` : `${ev.agent}:${ev.type}`;
      const statusCls = ev.ok ? 'ok' : 'err';
      const errNote = ev.error ? ` — ${ev.error}` : '';
      return `<div class="flame-row ${statusCls}">
  <div class="flame-meta mono">#${ev.seq} ${escapeHtml(label)}${escapeHtml(errNote)}</div>
  <div class="flame-bars">
    <div class="bar-track" title="Cost"><div class="bar-fill bar-cost" style="width:${costPct.toFixed(1)}%"></div></div>
    <div class="bar-track" title="Latency"><div class="bar-fill bar-lat" style="width:${latPct.toFixed(1)}%"></div></div>
  </div>
  <div class="flame-val mono">${escapeHtml(fmtUsd(ev.costUsd))} / ${escapeHtml(fmtDuration(ev.durationMs))}</div>
</div>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
  <title>SwarmTrace Report — ${escapeHtml(analysis.sessionId || analysis.format)}</title>
  <style>
    :root { --bg:#0f172a; --panel:#1e293b; --border:#334155; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --cost:#f59e0b; --lat:#818cf8; --crit:#ef4444; --high:#f97316; --med:#eab308; --ok:#22c55e; }
    * { box-sizing: border-box; }
    body { margin:0; padding:24px; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
    .wrap { max-width:1120px; margin:0 auto; }
    h1, h2 { margin:0 0 12px; font-weight:600; }
    header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:baseline; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; }
    .meta { color:var(--muted); font-size:0.9rem; }
    .kpis { display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:12px; margin-bottom:24px; }
    .card { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:14px; }
    .kpi-label { font-size:0.78rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.04em; }
    .kpi-val { font-size:1.35rem; font-weight:700; margin-top:4px; }
    section { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:16px; margin-bottom:20px; }
    table { width:100%; border-collapse:collapse; font-size:0.9rem; }
    th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }
    th { color:var(--muted); font-weight:600; }
    td.num { text-align:right; font-variant-numeric:tabular-nums; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:0.85em; }
    .bar-track { display:inline-block; width:140px; height:10px; background:#0b1220; border-radius:4px; overflow:hidden; vertical-align:middle; margin-right:8px; }
    .bar-fill { height:100%; border-radius:4px; }
    .bar-cost { background:var(--cost); }
    .bar-lat { background:var(--lat); }
    .finding { border-left:4px solid var(--accent); background:#0b1220; padding:10px 12px; border-radius:4px; margin-bottom:10px; }
    .finding.sev-critical { border-left-color:var(--crit); }
    .finding.sev-high { border-left-color:var(--high); }
    .finding.sev-medium { border-left-color:var(--med); }
    .finding-head { display:flex; flex-wrap:wrap; gap:10px; align-items:center; justify-content:space-between; }
    .badge { font-size:0.72rem; font-weight:700; padding:2px 6px; border-radius:4px; background:var(--panel); border:1px solid var(--border); }
    .flame-row { display:grid; grid-template-columns:2fr 2fr 1fr; gap:10px; align-items:center; padding:6px 0; border-bottom:1px solid #162033; }
    .flame-row.err .flame-meta { color:#fca5a5; }
    .flame-bars { display:flex; flex-direction:column; gap:3px; }
    .flame-bars .bar-track { width:100%; margin:0; }
    .flame-val { text-align:right; color:var(--muted); }
    .empty { color:var(--ok); }
    footer { color:var(--muted); font-size:0.8rem; text-align:right; margin-top:16px; }
    @media (max-width:720px) { .flame-row { grid-template-columns:1fr; } }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>SwarmTrace Forensics Report</h1>
        <div class="meta">Format: ${escapeHtml(analysis.format)} | Session: ${escapeHtml(analysis.sessionId || 'n/a')} | Model: ${escapeHtml(analysis.model || 'default')}</div>
      </div>
      <div class="meta">Score: <strong>${analysis.score}/100 (Grade ${escapeHtml(analysis.grade)})</strong></div>
    </header>

    <div class="kpis">
      <div class="card"><div class="kpi-label">Efficiency Score</div><div class="kpi-val">${analysis.score}/100 (${escapeHtml(analysis.grade)})</div></div>
      <div class="card"><div class="kpi-label">Total Cost</div><div class="kpi-val">${escapeHtml(fmtUsd(analysis.totalCostUsd))}</div></div>
      <div class="card"><div class="kpi-label">Wasted Cost</div><div class="kpi-val">${escapeHtml(fmtUsd(analysis.totalWastedUsd))} (${escapeHtml(fmtPct(analysis.wastedShare))})</div></div>
      <div class="card"><div class="kpi-label">Cache Hit Rate</div><div class="kpi-val">${escapeHtml(fmtPct(analysis.cacheHitRate))}</div></div>
      <div class="card"><div class="kpi-label">Total Tokens</div><div class="kpi-val">${analysis.tokens.total.toLocaleString('en-US')}</div></div>
      <div class="card"><div class="kpi-label">Duration / Errors</div><div class="kpi-val">${escapeHtml(fmtDuration(analysis.totalDurationMs))} / ${analysis.errorCount}</div></div>
    </div>

    <section>
      <h2>MAST Failure-Mode Findings (${analysis.findings.length})</h2>
      ${findingsHtml}
    </section>

    <section>
      <h2>Agent Cost Attribution</h2>
      <table>
        <thead><tr><th>Agent</th><th class="num">Events</th><th class="num">Errors</th><th class="num">Tokens</th><th class="num">Cost</th><th>Share</th></tr></thead>
        <tbody>${agentsHtml}</tbody>
      </table>
    </section>

    <section>
      <h2>Tool Breakdown</h2>
      <table>
        <thead><tr><th>Tool</th><th class="num">Calls</th><th class="num">Errors</th><th class="num">Tokens</th><th class="num">Duration</th><th>Cost</th></tr></thead>
        <tbody>${toolsHtml}</tbody>
      </table>
    </section>

    <section>
      <h2>Event Cost &amp; Latency Flamegraph (Amber = Cost, Indigo = Latency)</h2>
      ${flameRowsHtml || '<p class="meta">No events in trace.</p>'}
    </section>

    <footer>Generated offline by swarmtrace-cli v${escapeHtml(version)}</footer>
  </div>
</body>
</html>
`;
}

export function formatDiffText(diff) {
  const lines = [];
  lines.push(`SwarmTrace Trajectory Diff | Verdict: ${diff.verdict.toUpperCase()}`);
  lines.push(
    `Score:     ${diff.baseline.score} -> ${diff.candidate.score} (${fmtSigned(diff.scoreDelta, 0)})`
  );
  lines.push(
    `Cost USD:  ${fmtUsd(diff.baseline.totalCostUsd)} -> ${fmtUsd(diff.candidate.totalCostUsd)} (${fmtSigned(diff.costDeltaUsd, 4, '$')}, ${fmtSigned(diff.costDeltaPct, 1, '', '%')})`
  );
  lines.push(
    `Tokens:    ${diff.baseline.tokens} -> ${diff.candidate.tokens} (${fmtSigned(diff.tokenDelta, 0)}, ${fmtSigned(diff.tokenDeltaPct, 1, '', '%')})`
  );
  lines.push(
    `Cache Hit: ${fmtPct(diff.baseline.cacheHitRate)} -> ${fmtPct(diff.candidate.cacheHitRate)} (${fmtSigned(diff.cacheHitDelta * 100, 1, '', '%')})`
  );
  lines.push(
    `Errors:    ${diff.baseline.errorCount} -> ${diff.candidate.errorCount} (${fmtSigned(diff.errorDelta, 0)})`
  );
  lines.push(
    `Duration:  ${fmtDuration(diff.baseline.totalDurationMs)} -> ${fmtDuration(diff.candidate.totalDurationMs)} (${fmtSigned(diff.durationDeltaMs, 0, '', 'ms')})`
  );

  lines.push(
    `New Findings (${diff.newFindings.length}): ${diff.newFindings.map((f) => `${f.id}(${f.severity})`).join(', ') || 'none'}`
  );
  lines.push(
    `Resolved Findings (${diff.resolvedFindings.length}): ${diff.resolvedFindings.map((f) => f.id).join(', ') || 'none'}`
  );
  lines.push(`Added Tools:   ${diff.addedTools.join(', ') || 'none'}`);
  lines.push(`Removed Tools: ${diff.removedTools.join(', ') || 'none'}`);
  return redactSecrets(`${lines.join('\n')}\n`);
}

export function formatDiffMarkdown(diff) {
  const lines = [];
  lines.push(`## SwarmTrace Trajectory Diff — Verdict: **${escapeMdText(diff.verdict.toUpperCase())}**`);
  lines.push('');
  lines.push('| Metric | Baseline | Candidate | Delta |');
  lines.push('| --- | --- | --- | --- |');
  lines.push(`| Score | ${diff.baseline.score} | ${diff.candidate.score} | ${fmtSigned(diff.scoreDelta, 0)} |`);
  lines.push(
    `| Cost USD | ${fmtUsd(diff.baseline.totalCostUsd)} | ${fmtUsd(diff.candidate.totalCostUsd)} | ${fmtSigned(diff.costDeltaUsd, 4, '$')} (${fmtSigned(diff.costDeltaPct, 1, '', '%')}) |`
  );
  lines.push(
    `| Tokens | ${diff.baseline.tokens} | ${diff.candidate.tokens} | ${fmtSigned(diff.tokenDelta, 0)} (${fmtSigned(diff.tokenDeltaPct, 1, '', '%')}) |`
  );
  lines.push(
    `| Cache Hit Rate | ${fmtPct(diff.baseline.cacheHitRate)} | ${fmtPct(diff.candidate.cacheHitRate)} | ${fmtSigned(diff.cacheHitDelta * 100, 1, '', '%')} |`
  );
  lines.push(`| Errors | ${diff.baseline.errorCount} | ${diff.candidate.errorCount} | ${fmtSigned(diff.errorDelta, 0)} |`);
  lines.push(
    `| Duration | ${fmtDuration(diff.baseline.totalDurationMs)} | ${fmtDuration(diff.candidate.totalDurationMs)} | ${fmtSigned(diff.durationDeltaMs, 0, '', 'ms')} |`
  );
  lines.push('');
  lines.push(
    `- **New Findings (${diff.newFindings.length}):** ${diff.newFindings.map((f) => escapeMdText(`${f.id} (${f.severity})`)).join(', ') || 'none'}`
  );
  lines.push(
    `- **Resolved Findings (${diff.resolvedFindings.length}):** ${diff.resolvedFindings.map((f) => escapeMdText(f.id)).join(', ') || 'none'}`
  );
  lines.push(
    `- **Added Tools:** ${diff.addedTools.map((t) => escapeMdText(t)).join(', ') || 'none'}`
  );
  lines.push(
    `- **Removed Tools:** ${diff.removedTools.map((t) => escapeMdText(t)).join(', ') || 'none'}`
  );
  return `${lines.join('\n')}\n`;
}

export function formatEvalText(evalResult) {
  const lines = [];
  lines.push(
    `SwarmTrace Eval | Status: ${evalResult.ok ? 'PASS' : 'FAIL'} (${evalResult.passed}/${evalResult.total} checks passed)`
  );
  for (const c of evalResult.checks) {
    lines.push(`  [${c.passed ? 'PASS' : 'FAIL'}] ${c.id}: ${c.message}`);
  }
  return redactSecrets(`${lines.join('\n')}\n`);
}

export function formatEvalMarkdown(evalResult) {
  const lines = [];
  lines.push(
    `## SwarmTrace CI Eval — ${evalResult.ok ? 'PASS' : 'FAIL'} (${evalResult.passed}/${evalResult.total})`
  );
  lines.push('');
  lines.push('| Check | Status | Actual | Expected | Message |');
  lines.push('| --- | --- | --- | --- | --- |');
  for (const c of evalResult.checks) {
    const actualStr = Array.isArray(c.actual) ? c.actual.join(', ') : String(c.actual);
    const expectedStr = Array.isArray(c.expected) ? c.expected.join(', ') : String(c.expected);
    lines.push(
      `| ${escapeMdCell(c.id)} | ${c.passed ? 'PASS' : 'FAIL'} | ${escapeMdCell(actualStr)} | ${escapeMdCell(expectedStr)} | ${escapeMdCell(c.message)} |`
    );
  }
  return `${lines.join('\n')}\n`;
}

export function formatEvalJunit(evalResult) {
  const lines = [];
  lines.push('<?xml version="1.0" encoding="UTF-8"?>');
  lines.push(
    `<testsuites name="swarmtrace-eval" tests="${evalResult.total}" failures="${evalResult.failed}">`
  );
  lines.push(
    `  <testsuite name="swarmtrace-eval" tests="${evalResult.total}" failures="${evalResult.failed}" errors="0">`
  );
  for (const c of evalResult.checks) {
    const nameAttr = escapeXml(`${c.id}: ${c.name}`);
    if (c.passed) {
      lines.push(`    <testcase classname="swarmtrace.eval" name="${nameAttr}" />`);
    } else {
      const msgAttr = escapeXml(c.message);
      const body = escapeXml(`Actual: ${JSON.stringify(c.actual)} | Expected: ${JSON.stringify(c.expected)}`);
      lines.push(`    <testcase classname="swarmtrace.eval" name="${nameAttr}">`);
      lines.push(`      <failure message="${msgAttr}" type="AssertionError">${body}</failure>`);
      lines.push('    </testcase>');
    }
  }
  lines.push('  </testsuite>');
  lines.push('</testsuites>');
  return `${lines.join('\n')}\n`;
}
