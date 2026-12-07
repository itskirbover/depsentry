export type Ecosystem = "npm" | "pypi" | "cargo" | "go";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type DependencyScope = "runtime" | "dev" | "optional" | "peer" | "build";

export interface LifecycleScript {
  readonly hook: string;
  readonly command: string;
  readonly sourceFile: string;
  readonly packageName: string;
}

export interface DependencyEntry {
  readonly id: string;
  readonly name: string;
  readonly versionSpec: string;
  readonly ecosystem: Ecosystem;
  readonly scope: DependencyScope;
  readonly isDirect: boolean;
  readonly sourceFile: string;
  readonly line?: number;
  readonly integrity?: string;
  readonly resolvedUrl?: string;
  readonly customRegistry?: string;
  readonly hasInstallScript?: boolean;
  readonly dependencies: readonly string[];
}

export interface ParsedManifest {
  readonly ecosystem: Ecosystem;
  readonly sourceFile: string;
  readonly projectName?: string;
  readonly projectVersion?: string;
  readonly dependencies: readonly DependencyEntry[];
  readonly lifecycleScripts: readonly LifecycleScript[];
  readonly warnings: readonly string[];
}

export interface GraphNode {
  readonly id: string;
  readonly name: string;
  readonly versionSpec: string;
  readonly ecosystem: Ecosystem;
  readonly isDirect: boolean;
  readonly depth: number;
  readonly fanIn: number;
  readonly fanOut: number;
  readonly dependencies: readonly string[];
}

export interface DependencyGraph {
  readonly nodes: ReadonlyMap<string, GraphNode>;
  readonly roots: readonly string[];
  readonly cycles: readonly (readonly string[])[];
  readonly maxDepth: number;
  readonly totalEdges: number;
}

export interface FeatureContribution {
  readonly feature: string;
  readonly value: number;
  readonly weight: number;
  readonly contribution: number;
}

export interface RiskExplanation {
  readonly probability: number;
  readonly riskScore: number;
  readonly topContributors: readonly FeatureContribution[];
}

export interface Finding {
  readonly ruleId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly ecosystem: Ecosystem;
  readonly packageName: string;
  readonly versionSpec?: string;
  readonly sourceFile: string;
  readonly line?: number;
  readonly message: string;
  readonly recommendation: string;
  readonly cwe?: string;
  readonly mitre?: string;
  readonly targetPackage?: string;
  readonly dependencyPath?: readonly string[];
  readonly mlRisk?: RiskExplanation;
  readonly metadata?: Readonly<Record<string, string | number | boolean>>;
}

export interface ScanSummary {
  readonly targetDir: string;
  readonly scannedAt: string;
  readonly manifestsScanned: number;
  readonly totalDependencies: number;
  readonly directDependencies: number;
  readonly transitiveDependencies: number;
  readonly ecosystems: readonly Ecosystem[];
  readonly countsBySeverity: Readonly<Record<Severity, number>>;
  readonly overallRiskScore: number;
  readonly cyclesDetected: number;
}

export interface ScanReport {
  readonly toolVersion: string;
  readonly summary: ScanSummary;
  readonly manifests: readonly ParsedManifest[];
  readonly graphStats: {
    readonly nodes: number;
    readonly edges: number;
    readonly maxDepth: number;
    readonly cycles: readonly (readonly string[])[];
  };
  readonly findings: readonly Finding[];
}

export interface ScanOptions {
  readonly internalScopes?: readonly string[];
  readonly privatePackageNames?: readonly string[];
  readonly includeDev?: boolean;
  readonly minSeverity?: Severity;
}

export const SEVERITY_ORDER: Readonly<Record<Severity, number>> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
} as const;
