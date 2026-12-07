import type { DependencyEntry, ParsedManifest } from "../types.ts";

function parseRequirementSpec(
  rawLine: string
): { name: string; versionSpec: string; resolvedUrl?: string } | null {
  let line = rawLine.trim();
  if (!line || line.startsWith("#")) return null;

  // Strip environment markers (e.g., ; python_version >= "3.8")
  const markerIdx = line.indexOf(";");
  if (markerIdx !== -1) {
    line = line.slice(0, markerIdx).trim();
  }
  if (!line) return null;

  // Direct URL reference: pkg @ https://...
  const directUrlMatch = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*@\s*(\S+)/.exec(line);
  if (directUrlMatch && directUrlMatch[1] && directUrlMatch[2]) {
    return {
      name: directUrlMatch[1],
      versionSpec: directUrlMatch[2],
      resolvedUrl: directUrlMatch[2],
    };
  }

  // Raw git/http URL line
  if (/^(git\+|https?:\/\/)/.test(line)) {
    const eggMatch = /#egg=([A-Za-z0-9._-]+)/.exec(line);
    const name = eggMatch?.[1] ?? line.split("/").pop()?.replace(/\.git.*$/, "") ?? "unknown-url-pkg";
    return { name, versionSpec: line, resolvedUrl: line };
  }

  // Standard PEP 508 name + optional extras + version specifier
  const match = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(.*)$/.exec(line);
  if (!match || !match[1]) return null;
  const name = match[1];
  const versionSpec = (match[2] ?? "").trim() || "*";
  return { name, versionSpec };
}

export function parseRequirementsTxt(content: string, sourceFile: string): ParsedManifest {
  const dependencies: DependencyEntry[] = [];
  const warnings: string[] = [];
  let activeCustomRegistry: string | undefined;

  // Strip UTF-8 BOM if present
  const cleanedContent = content.startsWith("\uFEFF") ? content.slice(1) : content;
  const rawLines = cleanedContent.split(/\r?\n/);

  // Join backslash line continuations (common in pip-compile --generate-hashes output)
  const logicalLines: Array<{ text: string; startLine: number }> = [];
  let acc = "";
  let accStart = 1;
  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i] ?? "";
    if (!acc) accStart = i + 1;
    if (line.trimEnd().endsWith("\\")) {
      acc += line.trimEnd().slice(0, -1) + " ";
    } else {
      acc += line;
      logicalLines.push({ text: acc, startLine: accStart });
      acc = "";
    }
  }
  if (acc.trim()) {
    logicalLines.push({ text: acc, startLine: accStart });
  }

  for (const { text, startLine } of logicalLines) {
    // Strip inline comments while preserving `#egg=` fragments inside URLs
    const withoutComment = text.replace(/\s+#(?!egg=).*$/, "").trim();
    if (!withoutComment || withoutComment.startsWith("#")) continue;

    // Handle pip options such as --index-url or --extra-index-url
    const indexMatch = /^(--index-url|--extra-index-url|-i)\s+(\S+)/.exec(withoutComment);
    if (indexMatch && indexMatch[2]) {
      const url = indexMatch[2];
      if (!url.startsWith("https://pypi.org/")) {
        activeCustomRegistry = url;
      }
      continue;
    }

    if (withoutComment.startsWith("-")) continue;

    // Extract pip --hash=sha256:... digest if present and strip hash flags from spec
    const hashMatch = /--hash=(sha256|sha384|sha512):([a-fA-F0-9]+)/.exec(withoutComment);
    const integrity = hashMatch && hashMatch[1] && hashMatch[2]
      ? `${hashMatch[1].toLowerCase()}-${hashMatch[2]}`
      : undefined;
    const withoutHashes = withoutComment.replace(/\s+--hash=\S+/g, "").trim();

    const spec = parseRequirementSpec(withoutHashes);
    if (!spec) continue;

    dependencies.push({
      id: `pypi:${spec.name.toLowerCase()}@${spec.versionSpec}`,
      name: spec.name,
      versionSpec: spec.versionSpec,
      ecosystem: "pypi",
      scope: "runtime",
      isDirect: true,
      sourceFile,
      line: startLine,
      integrity,
      resolvedUrl: spec.resolvedUrl,
      customRegistry: activeCustomRegistry,
      dependencies: [],
    });
  }

  return {
    ecosystem: "pypi",
    sourceFile,
    dependencies,
    lifecycleScripts: [],
    warnings,
  };
}

export function parsePyprojectToml(content: string, sourceFile: string): ParsedManifest {
  const dependencies: DependencyEntry[] = [];
  const warnings: string[] = [];
  const lines = content.split(/\r?\n/);

  let projectName: string | undefined;
  let projectVersion: string | undefined;
  let section = "";
  let inDepsArray = false;

  for (let i = 0; i < lines.length; i++) {
    const raw = (lines[i] ?? "").trim();
    if (!raw || raw.startsWith("#")) continue;

    const sectionMatch = /^\[([^\]]+)\]/.exec(raw);
    if (sectionMatch && sectionMatch[1]) {
      section = sectionMatch[1].trim();
      inDepsArray = false;
      continue;
    }

    if (section === "project") {
      const nameMatch = /^name\s*=\s*["']([^"']+)["']/.exec(raw);
      if (nameMatch?.[1]) projectName = nameMatch[1];

      const versionMatch = /^version\s*=\s*["']([^"']+)["']/.exec(raw);
      if (versionMatch?.[1]) projectVersion = versionMatch[1];

      if (/^dependencies\s*=\s*\[/.test(raw)) {
        inDepsArray = true;
      }

      if (inDepsArray) {
        const quotedStrings = [...raw.matchAll(/["']([^"']+)["']/g)];
        for (const m of quotedStrings) {
          const item = m[1];
          if (!item) continue;
          const spec = parseRequirementSpec(item);
          if (!spec) continue;
          dependencies.push({
            id: `pypi:${spec.name.toLowerCase()}@${spec.versionSpec}`,
            name: spec.name,
            versionSpec: spec.versionSpec,
            ecosystem: "pypi",
            scope: "runtime",
            isDirect: true,
            sourceFile,
            line: i + 1,
            resolvedUrl: spec.resolvedUrl,
            dependencies: [],
          });
        }
        if (raw.includes("]")) {
          inDepsArray = false;
        }
      }
    } else if (
      section === "tool.poetry.dependencies" ||
      section === "tool.poetry.dev-dependencies" ||
      section === "tool.poetry.group.dev.dependencies"
    ) {
      const kvMatch = /^([A-Za-z0-9._-]+)\s*=\s*(.+)$/.exec(raw);
      if (kvMatch && kvMatch[1] && kvMatch[2]) {
        const pkgName = kvMatch[1];
        if (pkgName.toLowerCase() === "python") continue;
        const val = kvMatch[2].replace(/^["']|["']$/g, "").trim();
        const verFromTable = /version\s*=\s*["']([^"']+)["']/.exec(val)?.[1];
        const gitFromTable = /git\s*=\s*["']([^"']+)["']/.exec(val)?.[1];
        const versionSpec = verFromTable ?? gitFromTable ?? val;
        dependencies.push({
          id: `pypi:${pkgName.toLowerCase()}@${versionSpec}`,
          name: pkgName,
          versionSpec,
          ecosystem: "pypi",
          scope: section.includes("dev") ? "dev" : "runtime",
          isDirect: true,
          sourceFile,
          line: i + 1,
          resolvedUrl: gitFromTable,
          dependencies: [],
        });
      }
    }
  }

  return {
    ecosystem: "pypi",
    sourceFile,
    projectName,
    projectVersion,
    dependencies,
    lifecycleScripts: [],
    warnings,
  };
}
