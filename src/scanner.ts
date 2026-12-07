import { auditDependencyEntry, auditLifecycleScripts } from "./detectors/audit.ts";
import { detectTyposquat, type TyposquatMatch } from "./detectors/typosquat.ts";
import { buildDependencyGraph, findShortestDependencyPath } from "./graph.ts";
import { explainRisk, extractFeaturesFromDependency, getDefaultRiskModel } from "./ml/risk_model.ts";
import { discoverAndParseManifests } from "./parsers/index.ts";
import {
  SEVERITY_ORDER,
  type Ecosystem,
  type Finding,
  type ParsedManifest,
  type ScanOptions,
  type ScanReport,
  type Severity,
} from "./types.ts";

export const TOOL_VERSION = "0.1.0";

function typosquatSeverity(match: TyposquatMatch): Severity {
  if (match.technique === "homoglyph") return "critical";
  if (match.confidence >= 0.88 || match.editDistance === 1) return "high";
  return "medium";
}

function computeOverallRiskScore(findings: readonly Finding[]): number {
  if (findings.length === 0) return 0;
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === "critical") penalty += 32;
    else if (f.severity === "high") penalty += 18;
    else if (f.severity === "medium") penalty += 8;
    else if (f.severity === "low") penalty += 3;
    else penalty += 1;
  }
  return Math.min(100, penalty);
}

export function scanManifests(
  manifests: readonly ParsedManifest[],
  targetDir: string,
  options: ScanOptions = {}
): ScanReport {
  const includeDev = options.includeDev ?? true;
  const minSeverity = options.minSeverity ?? "info";
  const model = getDefaultRiskModel();
  const graph = buildDependencyGraph(manifests);

  // Collect scoped npm base names (e.g. @acme/auth-core -> auth-core) for confusion detection
  const scopedBaseNames = new Set<string>();
  for (const manifest of manifests) {
    for (const dep of manifest.dependencies) {
      if (dep.ecosystem === "npm" && dep.name.startsWith("@") && dep.name.includes("/")) {
        const base = dep.name.split("/")[1]?.toLowerCase();
        if (base) scopedBaseNames.add(base);
      }
    }
  }

  const findings: Finding[] = [];
  const seenDepIds = new Set<string>();
  const ecosystems = new Set<Ecosystem>();
  let directCount = 0;
  let transitiveCount = 0;

  for (const manifest of manifests) {
    ecosystems.add(manifest.ecosystem);

    // 1. Audit manifest lifecycle scripts
    findings.push(...auditLifecycleScripts(manifest.lifecycleScripts));

    // 2. Audit each dependency entry
    for (const dep of manifest.dependencies) {
      if (!includeDev && dep.scope === "dev") continue;

      if (!seenDepIds.has(dep.id)) {
        seenDepIds.add(dep.id);
        if (dep.isDirect) directCount++;
        else transitiveCount++;
      }

      const graphNode = graph.nodes.get(dep.id);
      const depth = graphNode?.depth ?? 0;
      const depPath = findShortestDependencyPath(graph, dep.id);

      const typoMatch = detectTyposquat(dep.name, dep.ecosystem, options.privatePackageNames ?? []);
      const features = extractFeaturesFromDependency(dep, depth, typoMatch);
      const mlRisk = explainRisk(features, model);

      if (typoMatch) {
        findings.push({
          ruleId: `DS-TYPO-${typoMatch.technique.toUpperCase()}`,
          title: `Suspected ${typoMatch.technique} targeting '${typoMatch.targetPackage}'`,
          severity: typosquatSeverity(typoMatch),
          ecosystem: dep.ecosystem,
          packageName: dep.name,
          versionSpec: dep.versionSpec,
          sourceFile: dep.sourceFile,
          line: dep.line,
          message: typoMatch.reason,
          recommendation: `Verify that '${dep.name}' is intentional and not a typosquat of '${typoMatch.targetPackage}'.`,
          cwe: "CWE-1357",
          mitre: "T1195.001",
          targetPackage: typoMatch.targetPackage,
          dependencyPath: depPath,
          mlRisk,
          metadata: {
            technique: typoMatch.technique,
            editDistance: typoMatch.editDistance,
            keyboardDistance: typoMatch.keyboardDistance,
            similarity: typoMatch.similarity,
            confidence: typoMatch.confidence,
          },
        });
      }

      const auditFindings = auditDependencyEntry(dep, options, scopedBaseNames);
      for (const af of auditFindings) {
        findings.push({
          ...af,
          dependencyPath: depPath,
          mlRisk,
        });
      }

      // 3. Pure ML anomaly alert if compound risk signals cross threshold without a single typosquat match
      if (!typoMatch && auditFindings.length === 0 && mlRisk.probability >= 0.72) {
        findings.push({
          ruleId: "DS-ML-001",
          title: "Compound supply-chain risk score elevated",
          severity: "medium",
          ecosystem: dep.ecosystem,
          packageName: dep.name,
          versionSpec: dep.versionSpec,
          sourceFile: dep.sourceFile,
          line: dep.line,
          message: `ML risk classifier scored '${dep.name}' at ${mlRisk.riskScore}/100 based on combined structural and manifest risk features.`,
          recommendation: "Manually inspect package provenance, maintainer reputation, and lockfile integrity.",
          cwe: "CWE-1357",
          mitre: "T1195.001",
          dependencyPath: depPath,
          mlRisk,
        });
      }
    }
  }

  // Add info/low finding if dependency cycles exist
  for (const cycle of graph.cycles) {
    findings.push({
      ruleId: "DS-GRAPH-001",
      title: "Circular dependency chain detected",
      severity: "low",
      ecosystem: "npm",
      packageName: cycle[0] ?? "unknown",
      sourceFile: manifests[0]?.sourceFile ?? "lockfile",
      message: `Detected circular dependency chain: ${cycle.join(" -> ")}`,
      recommendation: "Inspect circular dependency edges to ensure deterministic installs and bounded blast radius.",
      cwe: "CWE-835",
    });
  }

  const minRank = SEVERITY_ORDER[minSeverity];
  const filteredFindings = findings
    .filter((f) => SEVERITY_ORDER[f.severity] >= minRank)
    .sort((a, b) => {
      const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (sevDiff !== 0) return sevDiff;
      return a.packageName.localeCompare(b.packageName);
    });

  const countsBySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of filteredFindings) {
    countsBySeverity[f.severity]++;
  }

  return {
    toolVersion: TOOL_VERSION,
    summary: {
      targetDir,
      scannedAt: new Date().toISOString(),
      manifestsScanned: manifests.length,
      totalDependencies: seenDepIds.size,
      directDependencies: directCount,
      transitiveDependencies: transitiveCount,
      ecosystems: [...ecosystems].sort(),
      countsBySeverity,
      overallRiskScore: computeOverallRiskScore(filteredFindings),
      cyclesDetected: graph.cycles.length,
    },
    manifests,
    graphStats: {
      nodes: graph.nodes.size,
      edges: graph.totalEdges,
      maxDepth: graph.maxDepth,
      cycles: graph.cycles,
    },
    findings: filteredFindings,
  };
}

export function scanDirectory(targetPath: string, options: ScanOptions = {}): ScanReport {
  const manifests = discoverAndParseManifests(targetPath);
  return scanManifests(manifests, targetPath, options);
}
