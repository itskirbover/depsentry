import type { DependencyEntry, DependencyScope, ParsedManifest } from "../types.ts";

export function parseCargoToml(content: string, sourceFile: string): ParsedManifest {
  const dependencies: DependencyEntry[] = [];
  const warnings: string[] = [];
  const lines = content.split(/\r?\n/);

  let projectName: string | undefined;
  let projectVersion: string | undefined;
  let section = "";

  for (let i = 0; i < lines.length; i++) {
    const raw = (lines[i] ?? "").trim();
    if (!raw || raw.startsWith("#")) continue;

    const sectionMatch = /^\[([^\]]+)\]/.exec(raw);
    if (sectionMatch && sectionMatch[1]) {
      section = sectionMatch[1].trim();
      continue;
    }

    if (section === "package") {
      const nameMatch = /^name\s*=\s*"([^"]+)"/.exec(raw);
      if (nameMatch?.[1]) projectName = nameMatch[1];
      const versionMatch = /^version\s*=\s*"([^"]+)"/.exec(raw);
      if (versionMatch?.[1]) projectVersion = versionMatch[1];
      continue;
    }

    let scope: DependencyScope | null = null;
    if (section === "dependencies" || section.endsWith(".dependencies")) {
      scope = "runtime";
    } else if (section === "dev-dependencies" || section.endsWith(".dev-dependencies")) {
      scope = "dev";
    } else if (section === "build-dependencies" || section.endsWith(".build-dependencies")) {
      scope = "build";
    }
    if (!scope) continue;

    const kvMatch = /^([A-Za-z0-9_-]+)\s*=\s*(.+)$/.exec(raw);
    if (!kvMatch || !kvMatch[1] || !kvMatch[2]) continue;

    const name = kvMatch[1];
    const rhs = kvMatch[2].trim();
    let versionSpec = "*";
    let resolvedUrl: string | undefined;

    if (rhs.startsWith('"')) {
      versionSpec = rhs.slice(1, rhs.indexOf('"', 1));
    } else if (rhs.startsWith("{")) {
      const verMatch = /version\s*=\s*"([^"]+)"/.exec(rhs);
      const gitMatch = /git\s*=\s*"([^"]+)"/.exec(rhs);
      if (verMatch?.[1]) versionSpec = verMatch[1];
      if (gitMatch?.[1]) {
        resolvedUrl = gitMatch[1];
        if (versionSpec === "*") versionSpec = gitMatch[1];
      }
    }

    dependencies.push({
      id: `cargo:${name}@${versionSpec}`,
      name,
      versionSpec,
      ecosystem: "cargo",
      scope,
      isDirect: true,
      sourceFile,
      line: i + 1,
      resolvedUrl,
      dependencies: [],
    });
  }

  return {
    ecosystem: "cargo",
    sourceFile,
    projectName,
    projectVersion,
    dependencies,
    lifecycleScripts: [],
    warnings,
  };
}

interface RawCargoLockPkg {
  name: string;
  version: string;
  source?: string;
  checksum?: string;
  deps: string[];
}

export function parseCargoLock(content: string, sourceFile: string): ParsedManifest {
  const rawPackages: RawCargoLockPkg[] = [];
  const lines = content.split(/\r?\n/);

  let current: RawCargoLockPkg | null = null;
  let inDeps = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    if (line === "[[package]]") {
      if (current && current.name) {
        rawPackages.push(current);
      }
      current = { name: "", version: "0.0.0", deps: [] };
      inDeps = false;
      continue;
    }

    if (!current) continue;

    if (inDeps) {
      if (line.startsWith("]")) {
        inDeps = false;
        continue;
      }
      const depMatch = /"([^"]+)"/.exec(line);
      if (depMatch?.[1]) {
        current.deps.push(depMatch[1]);
      }
      if (line.includes("]")) {
        inDeps = false;
      }
      continue;
    }

    const nameMatch = /^name\s*=\s*"([^"]+)"/.exec(line);
    if (nameMatch?.[1]) {
      current.name = nameMatch[1];
      continue;
    }
    const verMatch = /^version\s*=\s*"([^"]+)"/.exec(line);
    if (verMatch?.[1]) {
      current.version = verMatch[1];
      continue;
    }
    const srcMatch = /^source\s*=\s*"([^"]+)"/.exec(line);
    if (srcMatch?.[1]) {
      current.source = srcMatch[1];
      continue;
    }
    const chkMatch = /^checksum\s*=\s*"([^"]+)"/.exec(line);
    if (chkMatch?.[1]) {
      current.checksum = chkMatch[1];
      continue;
    }
    if (/^dependencies\s*=\s*\[/.test(line)) {
      inDeps = true;
      const inlineMatches = [...line.matchAll(/"([^"]+)"/g)];
      for (const m of inlineMatches) {
        if (m[1]) current.deps.push(m[1]);
      }
      if (line.includes("]")) {
        inDeps = false;
      }
    }
  }

  if (current && current.name) {
    rawPackages.push(current);
  }

  const nameToId = new Map<string, string>();
  for (const pkg of rawPackages) {
    if (!nameToId.has(pkg.name)) {
      nameToId.set(pkg.name, `cargo:${pkg.name}@${pkg.version}`);
    }
  }

  // Packages with no `source` field in Cargo.lock are workspace root crates
  const rootDepNames = new Set<string>();
  for (const pkg of rawPackages) {
    if (!pkg.source) {
      for (const d of pkg.deps) {
        const depName = d.split(/\s+/)[0];
        if (depName) rootDepNames.add(depName);
      }
    }
  }

  const dependencies: DependencyEntry[] = [];
  for (const pkg of rawPackages) {
    if (!pkg.source) continue; // skip root workspace member itself

    const childIds: string[] = [];
    for (const d of pkg.deps) {
      const parts = d.split(/\s+/);
      const depName = parts[0];
      const depVer = parts[1];
      if (!depName) continue;
      const id = depVer ? `cargo:${depName}@${depVer}` : nameToId.get(depName);
      if (id) childIds.push(id);
    }

    const customRegistry =
      pkg.source && !pkg.source.startsWith("registry+https://github.com/rust-lang/crates.io-index")
        ? pkg.source
        : undefined;

    dependencies.push({
      id: `cargo:${pkg.name}@${pkg.version}`,
      name: pkg.name,
      versionSpec: pkg.version,
      ecosystem: "cargo",
      scope: "runtime",
      isDirect: rootDepNames.size === 0 || rootDepNames.has(pkg.name),
      sourceFile,
      integrity: pkg.checksum ? `sha256-${pkg.checksum}` : undefined,
      resolvedUrl: pkg.source,
      customRegistry,
      dependencies: childIds,
    });
  }

  return {
    ecosystem: "cargo",
    sourceFile,
    dependencies,
    lifecycleScripts: [],
    warnings: [],
  };
}
