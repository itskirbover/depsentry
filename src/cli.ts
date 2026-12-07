#!/usr/bin/env node
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { generateDemoWorkspace } from "./demo.ts";
import { detectTyposquat } from "./detectors/typosquat.ts";
import { evaluateRiskModel } from "./ml/risk_model.ts";
import { formatReport, type OutputFormat } from "./reporters/index.ts";
import { scanDirectory, TOOL_VERSION } from "./scanner.ts";
import { SEVERITY_ORDER, type Ecosystem, type ScanOptions, type Severity } from "./types.ts";

const VALID_FORMATS = new Set<OutputFormat>(["text", "json", "sarif", "html", "sbom"]);
const VALID_SEVERITIES = new Set<Severity>(["critical", "high", "medium", "low", "info"]);
const VALID_ECOSYSTEMS = new Set<Ecosystem>(["npm", "pypi", "cargo", "go"]);

function printHelp(): void {
  console.log(`depsentry v${TOOL_VERSION} — Offline Software Supply-Chain Security Scanner

Usage:
  depsentry scan <path> [options]          Scan manifests & lockfiles in a directory or file
  depsentry sbom <path> [--output <file>]  Export CycloneDX 1.5 JSON SBOM
  depsentry check-name <eco> <pkg>         Check a single package name before installing
  depsentry eval [--json]                  Run offline ML risk classifier evaluation harness
  depsentry demo [options]                 Generate and scan a synthetic vulnerable workspace

Options:
  -f, --format <fmt>        Output format: text | json | sarif | html | sbom (default: text)
  -o, --output <file>       Write output to a file instead of stdout
  --min-severity <sev>      Filter findings: critical | high | medium | low | info
  --fail-on <sev>           Exit with code 1 if any finding >= severity is found
  --internal-scope <scope>  Flag unscoped packages matching an internal org prefix (repeatable)
  --private-name <name>     Flag a private package name lacking a private registry (repeatable)
  --no-dev                  Exclude devDependencies from scanning
  --no-color                Disable ANSI colors in terminal output
  -h, --help                Show this help message
  -v, --version             Show version`);
}

interface ParsedArgs {
  command: string;
  positionals: string[];
  format: OutputFormat;
  output?: string;
  minSeverity: Severity;
  failOn?: Severity;
  internalScopes: string[];
  privatePackageNames: string[];
  includeDev: boolean;
  noColor: boolean;
  json: boolean;
  demoDir?: string;
}

function parseCliArgs(argv: readonly string[]): ParsedArgs {
  const args = [...argv];
  const command = args.shift() ?? "help";
  const parsed: ParsedArgs = {
    command,
    positionals: [],
    format: "text",
    minSeverity: "info",
    internalScopes: [],
    privatePackageNames: [],
    includeDev: true,
    noColor: false,
    json: false,
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "-f" || arg === "--format") {
      const next = args[++i] as OutputFormat | undefined;
      if (!next || !VALID_FORMATS.has(next)) {
        throw new Error(`Invalid --format '${next ?? ""}'. Expected: text, json, sarif, html, sbom.`);
      }
      parsed.format = next;
    } else if (arg === "-o" || arg === "--output") {
      const next = args[++i];
      if (!next) throw new Error("Missing value for --output");
      parsed.output = next;
    } else if (arg === "--min-severity") {
      const next = args[++i] as Severity | undefined;
      if (!next || !VALID_SEVERITIES.has(next)) {
        throw new Error(`Invalid --min-severity '${next ?? ""}'.`);
      }
      parsed.minSeverity = next;
    } else if (arg === "--fail-on") {
      const next = args[++i] as Severity | undefined;
      if (!next || !VALID_SEVERITIES.has(next)) {
        throw new Error(`Invalid --fail-on '${next ?? ""}'.`);
      }
      parsed.failOn = next;
    } else if (arg === "--internal-scope") {
      const next = args[++i];
      if (!next) throw new Error("Missing value for --internal-scope");
      parsed.internalScopes.push(next);
    } else if (arg === "--private-name") {
      const next = args[++i];
      if (!next) throw new Error("Missing value for --private-name");
      parsed.privatePackageNames.push(next);
    } else if (arg === "--dir") {
      const next = args[++i];
      if (!next) throw new Error("Missing value for --dir");
      parsed.demoDir = next;
    } else if (arg === "--no-dev") {
      parsed.includeDev = false;
    } else if (arg === "--no-color") {
      parsed.noColor = true;
    } else if (arg === "--json") {
      parsed.json = true;
    } else if (arg === "-h" || arg === "--help") {
      parsed.command = "help";
    } else if (arg === "-v" || arg === "--version") {
      parsed.command = "version";
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      parsed.positionals.push(arg);
    }
  }

  return parsed;
}

function writeOutput(content: string, outputPath?: string): void {
  if (outputPath) {
    writeFileSync(outputPath, content, "utf8");
    console.log(`Wrote output to ${outputPath}`);
  } else {
    process.stdout.write(content.endsWith("\n") ? content : `${content}\n`);
  }
}

function runCheckName(positionals: readonly string[], asJson: boolean): number {
  const eco = positionals[0] as Ecosystem | undefined;
  const pkgName = positionals[1];
  if (!eco || !VALID_ECOSYSTEMS.has(eco) || !pkgName) {
    console.error("Usage: depsentry check-name <npm|pypi|cargo|go> <package-name>");
    return 2;
  }

  const match = detectTyposquat(pkgName, eco);
  if (asJson) {
    console.log(JSON.stringify({ ecosystem: eco, packageName: pkgName, suspicious: Boolean(match), match }, null, 2));
    return match ? 1 : 0;
  }

  if (!match) {
    console.log(`OK: '${pkgName}' (${eco}) did not match any known typosquatting or homoglyph pattern.`);
    return 0;
  }

  console.log(`WARNING: '${pkgName}' (${eco}) looks like a ${match.technique} of '${match.targetPackage}'`);
  console.log(`  Confidence : ${(match.confidence * 100).toFixed(1)}%`);
  console.log(`  Edit Dist  : ${match.editDistance} (QWERTY distance: ${match.keyboardDistance})`);
  console.log(`  Reason     : ${match.reason}`);
  return 1;
}

function runEval(asJson: boolean): number {
  const metrics = evaluateRiskModel();
  if (asJson) {
    console.log(JSON.stringify(metrics, null, 2));
    return 0;
  }

  console.log(`depsentry v${TOOL_VERSION} — Offline ML Risk Classifier Evaluation`);
  console.log(`Dataset   : ${metrics.samplesTotal} samples (train=${metrics.trainSize}, holdout test=${metrics.testSize})`);
  console.log(`Accuracy  : ${(metrics.accuracy * 100).toFixed(2)}%`);
  console.log(`Precision : ${(metrics.precision * 100).toFixed(2)}%`);
  console.log(`Recall    : ${(metrics.recall * 100).toFixed(2)}%`);
  console.log(`F1 Score  : ${(metrics.f1 * 100).toFixed(2)}%`);
  console.log(`ROC-AUC   : ${metrics.rocAuc.toFixed(4)}`);
  console.log(
    `Confusion : TP=${metrics.confusionMatrix.tp} FP=${metrics.confusionMatrix.fp} TN=${metrics.confusionMatrix.tn} FN=${metrics.confusionMatrix.fn}`
  );
  console.log("\nLearned Feature Weights (bias=" + metrics.bias + "):");
  const sorted = Object.entries(metrics.weights).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  for (const [name, weight] of sorted) {
    const sign = weight >= 0 ? "+" : "";
    console.log(`  ${name.padEnd(30)} ${sign}${weight.toFixed(4)}`);
  }
  return 0;
}

function main(): void {
  try {
    const parsed = parseCliArgs(process.argv.slice(2));

    if (parsed.command === "help" || parsed.command === "-h" || parsed.command === "--help") {
      printHelp();
      return;
    }

    if (parsed.command === "version" || parsed.command === "-v" || parsed.command === "--version") {
      console.log(`depsentry ${TOOL_VERSION}`);
      return;
    }

    if (parsed.command === "check-name") {
      process.exitCode = runCheckName(parsed.positionals, parsed.json || parsed.format === "json");
      return;
    }

    if (parsed.command === "eval") {
      process.exitCode = runEval(parsed.json || parsed.format === "json");
      return;
    }

    if (parsed.command === "demo") {
      const ephemeral = !parsed.demoDir;
      const target = parsed.demoDir
        ? resolve(parsed.demoDir)
        : mkdtempSync(join(tmpdir(), "depsentry-demo-"));
      try {
        generateDemoWorkspace(target);
        const report = scanDirectory(target, {
          internalScopes: ["@campus"],
          minSeverity: parsed.minSeverity,
        });
        const rendered = formatReport(
          report,
          parsed.format,
          !parsed.noColor && !parsed.output && Boolean(process.stdout.isTTY)
        );
        writeOutput(rendered, parsed.output);
      } finally {
        if (ephemeral) {
          rmSync(target, { recursive: true, force: true });
        }
      }
      return;
    }

    if (parsed.command === "scan" || parsed.command === "sbom") {
      const targetPath = resolve(parsed.positionals[0] ?? ".");
      const format: OutputFormat = parsed.command === "sbom" ? "sbom" : parsed.format;
      const options: ScanOptions = {
        internalScopes: parsed.internalScopes,
        privatePackageNames: parsed.privatePackageNames,
        includeDev: parsed.includeDev,
        minSeverity: parsed.minSeverity,
      };

      const report = scanDirectory(targetPath, options);
      const rendered = formatReport(
        report,
        format,
        !parsed.noColor && !parsed.output && Boolean(process.stdout.isTTY)
      );
      writeOutput(rendered, parsed.output);

      if (parsed.failOn) {
        const threshold = SEVERITY_ORDER[parsed.failOn];
        const triggered = report.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold);
        if (triggered) {
          process.exitCode = 1;
        }
      }
      return;
    }

    console.error(`Unknown command: '${parsed.command}'. Run 'depsentry --help' for usage.`);
    process.exitCode = 2;
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 2;
  }
}

main();
