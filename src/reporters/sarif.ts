import type { ScanReport, Severity } from "../types.ts";

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function sarifScore(severity: Severity): string {
  switch (severity) {
    case "critical":
      return "9.5";
    case "high":
      return "8.0";
    case "medium":
      return "5.5";
    case "low":
      return "3.0";
    case "info":
      return "1.0";
  }
}

function stripControlChars(text: string): string {
  return text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
}

export function formatSarifReport(report: ScanReport): string {
  const ruleMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      help: { text: string };
      properties: { tags: string[]; "security-severity": string };
    }
  >();

  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      const tags = ["security", "supply-chain", f.ecosystem];
      if (f.cwe) tags.push(f.cwe);
      if (f.mitre) tags.push(`MITRE:${f.mitre}`);
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId.replace(/[^A-Za-z0-9]/g, ""),
        shortDescription: { text: f.title },
        help: { text: f.recommendation },
        properties: {
          tags,
          "security-severity": sarifScore(f.severity),
        },
      });
    }
  }

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    message: {
      text: stripControlChars(
        f.dependencyPath && f.dependencyPath.length > 1
          ? `${f.message} (Dependency path: ${f.dependencyPath.join(" -> ")})`
          : f.message
      ),
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.sourceFile.replace(/\\/g, "/"),
          },
          region: {
            startLine: f.line ?? 1,
          },
        },
      },
    ],
    properties: {
      ecosystem: f.ecosystem,
      packageName: f.packageName,
      versionSpec: f.versionSpec ?? "",
      severity: f.severity,
      mlRiskScore: f.mlRisk?.riskScore ?? 0,
      cwe: f.cwe ?? "",
      mitre: f.mitre ?? "",
    },
  }));

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "depsentry",
            version: report.toolVersion,
            informationUri: "https://github.com/itskirbover/depsentry",
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
