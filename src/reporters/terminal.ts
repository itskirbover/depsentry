import type { Finding, ScanReport, Severity } from "../types.ts";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  brightRed: "\x1b[91m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  gray: "\x1b[90m",
} as const;

function colorForSeverity(severity: Severity, useColor: boolean): string {
  if (!useColor) return "";
  switch (severity) {
    case "critical":
      return ANSI.bold + ANSI.brightRed;
    case "high":
      return ANSI.red;
    case "medium":
      return ANSI.yellow;
    case "low":
      return ANSI.cyan;
    case "info":
      return ANSI.gray;
  }
}

function formatFinding(f: Finding, useColor: boolean): string {
  const c = colorForSeverity(f.severity, useColor);
  const reset = useColor ? ANSI.reset : "";
  const bold = useColor ? ANSI.bold : "";
  const dim = useColor ? ANSI.dim : "";

  const lines: string[] = [];
  const loc = f.line ? `${f.sourceFile}:${f.line}` : f.sourceFile;
  lines.push(
    `${c}[${f.severity.toUpperCase()}]${reset} ${bold}${f.ruleId}${reset} ${f.title} ${dim}(${f.ecosystem}: ${f.packageName})${reset}`
  );
  lines.push(`  Location : ${loc}`);
  lines.push(`  Detail   : ${f.message}`);
  if (f.dependencyPath && f.dependencyPath.length > 1) {
    lines.push(`  Path     : ${f.dependencyPath.join(" -> ")}`);
  }
  if (f.mlRisk && f.mlRisk.topContributors.length > 0) {
    const factors = f.mlRisk.topContributors
      .map((x) => `${x.feature}=${x.value} (${x.contribution >= 0 ? "+" : ""}${x.contribution})`)
      .join(", ");
    lines.push(`  ML Risk  : ${f.mlRisk.riskScore}/100 [top drivers: ${factors}]`);
  }
  if (f.cwe || f.mitre) {
    const tags = [f.cwe, f.mitre].filter(Boolean).join(" | ");
    lines.push(`  Refs     : ${tags}`);
  }
  lines.push(`  Fix      : ${f.recommendation}`);
  return lines.join("\n");
}

export function formatTerminalReport(report: ScanReport, useColor = Boolean(process.stdout.isTTY)): string {
  const bold = useColor ? ANSI.bold : "";
  const green = useColor ? ANSI.green : "";
  const reset = useColor ? ANSI.reset : "";
  const { summary, graphStats, findings } = report;

  const out: string[] = [];
  out.push(`${bold}depsentry v${report.toolVersion} — Supply-Chain Security Report${reset}`);
  out.push(`Target       : ${summary.targetDir}`);
  out.push(`Manifests    : ${summary.manifestsScanned} (${summary.ecosystems.join(", ") || "none"})`);
  out.push(
    `Dependencies : ${summary.totalDependencies} total (${summary.directDependencies} direct, ${summary.transitiveDependencies} transitive)`
  );
  out.push(
    `Dep Graph    : ${graphStats.nodes} nodes, ${graphStats.edges} edges, max depth ${graphStats.maxDepth}, cycles ${graphStats.cycles.length}`
  );
  out.push(
    `Findings     : critical=${summary.countsBySeverity.critical} high=${summary.countsBySeverity.high} medium=${summary.countsBySeverity.medium} low=${summary.countsBySeverity.low} info=${summary.countsBySeverity.info}`
  );
  out.push(`Risk Score   : ${summary.overallRiskScore}/100`);
  out.push("");

  if (findings.length === 0) {
    out.push(`${green}No supply-chain security findings detected.${reset}`);
    return out.join("\n");
  }

  for (const finding of findings) {
    out.push(formatFinding(finding, useColor));
    out.push("");
  }

  return out.join("\n");
}
