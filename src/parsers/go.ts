import type { DependencyEntry, ParsedManifest } from "../types.ts";

export function parseGoMod(content: string, sourceFile: string): ParsedManifest {
  const dependencies: DependencyEntry[] = [];
  const warnings: string[] = [];
  const lines = content.split(/\r?\n/);

  let projectName: string | undefined;
  let inRequireBlock = false;
  let inReplaceBlock = false;

  for (let i = 0; i < lines.length; i++) {
    const raw = (lines[i] ?? "").trim();
    if (!raw || raw.startsWith("//")) continue;

    const moduleMatch = /^module\s+(\S+)/.exec(raw);
    if (moduleMatch?.[1]) {
      projectName = moduleMatch[1];
      continue;
    }

    if (/^require\s*\($/.test(raw)) {
      inRequireBlock = true;
      continue;
    }
    if (/^replace\s*\($/.test(raw)) {
      inReplaceBlock = true;
      continue;
    }
    if (raw === ")") {
      inRequireBlock = false;
      inReplaceBlock = false;
      continue;
    }

    if (inReplaceBlock || raw.startsWith("replace ")) {
      continue;
    }

    let reqLine: string | null = null;
    if (inRequireBlock) {
      reqLine = raw;
    } else if (raw.startsWith("require ")) {
      reqLine = raw.slice("require ".length).trim();
    }

    if (!reqLine) continue;

    const isIndirect = /\/\/\s*indirect\b/.test(reqLine);
    const cleaned = reqLine.replace(/\/\/.*$/, "").trim();
    const parts = cleaned.split(/\s+/);
    const modPath = parts[0];
    const versionSpec = parts[1];
    if (!modPath || !versionSpec) continue;

    dependencies.push({
      id: `go:${modPath}@${versionSpec}`,
      name: modPath,
      versionSpec,
      ecosystem: "go",
      scope: "runtime",
      isDirect: !isIndirect,
      sourceFile,
      line: i + 1,
      dependencies: [],
    });
  }

  return {
    ecosystem: "go",
    sourceFile,
    projectName,
    dependencies,
    lifecycleScripts: [],
    warnings,
  };
}
