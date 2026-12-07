import type { ScanReport } from "../types.ts";

function sanitizeControlChars(text: string): string {
  return text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
}

function escapeHtml(text: string): string {
  return sanitizeControlChars(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function formatHtmlReport(report: ScanReport): string {
  const { summary, graphStats, findings } = report;

  const rows = findings
    .map((f) => {
      const pathStr = f.dependencyPath && f.dependencyPath.length > 1
        ? `<div class="path">Path: ${escapeHtml(f.dependencyPath.join(" -> "))}</div>`
        : "";
      const mlStr = f.mlRisk
        ? `<span class="badge ml">ML ${f.mlRisk.riskScore}/100</span>`
        : "";
      const refs = [f.cwe, f.mitre]
        .filter((x): x is string => Boolean(x))
        .map(escapeHtml)
        .join(" · ");
      return `<tr data-severity="${f.severity}">
        <td><span class="badge sev-${f.severity}">${f.severity.toUpperCase()}</span></td>
        <td><code>${escapeHtml(f.ruleId)}</code><br><small>${escapeHtml(f.ecosystem)}</small></td>
        <td><strong>${escapeHtml(f.packageName)}</strong><br><small>${escapeHtml(f.sourceFile)}${f.line ? `:${f.line}` : ""}</small></td>
        <td><div><strong>${escapeHtml(f.title)}</strong> ${mlStr}</div><div>${escapeHtml(f.message)}</div>${pathStr}<div class="fix">Fix: ${escapeHtml(f.recommendation)}</div></td>
        <td><small>${refs}</small></td>
      </tr>`;
    })
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>depsentry Supply-Chain Report</title>
  <style>
    :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; }
    body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--fg); padding:24px; }
    .container { max-width: 1180px; margin: 0 auto; }
    h1 { margin: 0 0 6px; font-size: 1.6rem; }
    .sub { color: var(--muted); margin-bottom: 20px; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
    .card .label { color: var(--muted); font-size: 0.8rem; }
    .card .val { font-size: 1.45rem; font-weight: 700; margin-top: 4px; }
    .controls { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; }
    input, select { background: var(--card); color: var(--fg); border:1px solid var(--border); border-radius:6px; padding:8px 10px; }
    table { width:100%; border-collapse: collapse; background: var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; }
    th, td { text-align:left; padding:12px; border-bottom:1px solid var(--border); vertical-align:top; font-size:0.9rem; }
    th { background:#1c2128; color:var(--muted); font-weight:600; }
    .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:700; }
    .sev-critical { background:#6e1414; color:#ff9492; }
    .sev-high { background:#5c2810; color:#ffb482; }
    .sev-medium { background:#4e3a0a; color:#f2cc60; }
    .sev-low { background:#123552; color:#79c0ff; }
    .sev-info { background:#272e36; color:#9da7b3; }
    .badge.ml { background:#1f2d4d; color:#a5d6ff; margin-left:6px; }
    .path { color:#79c0ff; font-family:monospace; font-size:0.82rem; margin-top:4px; }
    .fix { color:var(--muted); font-size:0.84rem; margin-top:4px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  </style>
</head>
<body>
  <div class="container">
    <h1>depsentry Supply-Chain Security Report</h1>
    <div class="sub">Target: ${escapeHtml(summary.targetDir)} · Scanned: ${escapeHtml(summary.scannedAt)} · v${escapeHtml(report.toolVersion)}</div>
    <div class="cards">
      <div class="card"><div class="label">Overall Risk Score</div><div class="val">${summary.overallRiskScore}/100</div></div>
      <div class="card"><div class="label">Dependencies</div><div class="val">${summary.totalDependencies}</div></div>
      <div class="card"><div class="label">Critical / High</div><div class="val">${summary.countsBySeverity.critical} / ${summary.countsBySeverity.high}</div></div>
      <div class="card"><div class="label">Medium / Low</div><div class="val">${summary.countsBySeverity.medium} / ${summary.countsBySeverity.low}</div></div>
      <div class="card"><div class="label">Graph Edges / Max Depth</div><div class="val">${graphStats.edges} / ${graphStats.maxDepth}</div></div>
    </div>
    <div class="controls">
      <input id="q" type="search" placeholder="Filter by package, rule, or message..." oninput="applyFilter()" />
      <select id="sev" onchange="applyFilter()">
        <option value="all">All Severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
    </div>
    <table>
      <thead>
        <tr><th>Severity</th><th>Rule</th><th>Package</th><th>Finding &amp; Remediation</th><th>Refs</th></tr>
      </thead>
      <tbody id="rows">
        ${rows || '<tr><td colspan="5">No findings detected.</td></tr>'}
      </tbody>
    </table>
  </div>
  <script>
    function applyFilter() {
      const q = document.getElementById('q').value.toLowerCase();
      const sev = document.getElementById('sev').value;
      for (const tr of document.querySelectorAll('#rows tr')) {
        const matchSev = sev === 'all' || tr.dataset.severity === sev;
        const matchQ = !q || tr.textContent.toLowerCase().includes(q);
        tr.style.display = (matchSev && matchQ) ? '' : 'none';
      }
    }
  </script>
</body>
</html>`;
}
