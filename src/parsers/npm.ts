import type {
  DependencyEntry,
  DependencyScope,
  LifecycleScript,
  ParsedManifest,
} from "../types.ts";

interface PackageJsonShape {
  name?: unknown;
  version?: unknown;
  dependencies?: Record<string, unknown>;
  devDependencies?: Record<string, unknown>;
  optionalDependencies?: Record<string, unknown>;
  peerDependencies?: Record<string, unknown>;
  scripts?: Record<string, unknown>;
}

interface LockfileV2Package {
  name?: unknown;
  version?: unknown;
  resolved?: unknown;
  integrity?: unknown;
  dev?: unknown;
  optional?: unknown;
  hasInstallScript?: unknown;
  dependencies?: Record<string, unknown>;
  optionalDependencies?: Record<string, unknown>;
}

interface PackageLockShape {
  name?: unknown;
  version?: unknown;
  lockfileVersion?: unknown;
  packages?: Record<string, LockfileV2Package>;
}

const LIFECYCLE_HOOKS = new Set([
  "preinstall",
  "install",
  "postinstall",
  "preuninstall",
  "postuninstall",
  "prepare",
  "prepublish",
  "prepublishOnly",
]);

function extractPackageNameFromLockPath(lockPath: string): string {
  const parts = lockPath.split("node_modules/");
  const last = parts[parts.length - 1] ?? lockPath;
  return last.replace(/^\/+|\/+$/g, "");
}

function findLineNumber(content: string, needle: string): number | undefined {
  const lines = content.split(/\r?\n/);
  const quoted = `"${needle}"`;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i]?.includes(quoted)) {
      return i + 1;
    }
  }
  return undefined;
}

export function parsePackageJson(content: string, sourceFile: string): ParsedManifest {
  const warnings: string[] = [];
  let parsed: PackageJsonShape;
  try {
    parsed = JSON.parse(content) as PackageJsonShape;
  } catch (err) {
    return {
      ecosystem: "npm",
      sourceFile,
      dependencies: [],
      lifecycleScripts: [],
      warnings: [`Failed to parse JSON in ${sourceFile}: ${String(err)}`],
    };
  }

  const projectName = typeof parsed.name === "string" ? parsed.name : undefined;
  const projectVersion = typeof parsed.version === "string" ? parsed.version : undefined;
  const dependencies: DependencyEntry[] = [];
  const lifecycleScripts: LifecycleScript[] = [];

  const groups: ReadonlyArray<readonly [Record<string, unknown> | undefined, DependencyScope]> = [
    [parsed.dependencies, "runtime"],
    [parsed.devDependencies, "dev"],
    [parsed.optionalDependencies, "optional"],
    [parsed.peerDependencies, "peer"],
  ];

  for (const [group, scope] of groups) {
    if (!group || typeof group !== "object") continue;
    for (const [name, rawSpec] of Object.entries(group)) {
      const versionSpec = typeof rawSpec === "string" ? rawSpec.trim() : String(rawSpec);
      const isUrl =
        versionSpec.startsWith("http://") ||
        versionSpec.startsWith("https://") ||
        versionSpec.startsWith("git+") ||
        versionSpec.startsWith("github:");
      dependencies.push({
        id: `npm:${name}@${versionSpec}`,
        name,
        versionSpec,
        ecosystem: "npm",
        scope,
        isDirect: true,
        sourceFile,
        line: findLineNumber(content, name),
        resolvedUrl: isUrl ? versionSpec : undefined,
        dependencies: [],
      });
    }
  }

  if (parsed.scripts && typeof parsed.scripts === "object") {
    for (const [hook, rawCmd] of Object.entries(parsed.scripts)) {
      if (typeof rawCmd !== "string") continue;
      if (LIFECYCLE_HOOKS.has(hook)) {
        lifecycleScripts.push({
          hook,
          command: rawCmd,
          sourceFile,
          packageName: projectName ?? "root",
        });
      }
    }
  }

  return {
    ecosystem: "npm",
    sourceFile,
    projectName,
    projectVersion,
    dependencies,
    lifecycleScripts,
    warnings,
  };
}

export function parsePackageLockJson(content: string, sourceFile: string): ParsedManifest {
  let parsed: PackageLockShape;
  try {
    parsed = JSON.parse(content) as PackageLockShape;
  } catch (err) {
    return {
      ecosystem: "npm",
      sourceFile,
      dependencies: [],
      lifecycleScripts: [],
      warnings: [`Failed to parse package-lock.json in ${sourceFile}: ${String(err)}`],
    };
  }

  const warnings: string[] = [];
  const projectName = typeof parsed.name === "string" ? parsed.name : undefined;
  const projectVersion = typeof parsed.version === "string" ? parsed.version : undefined;
  const dependencies: DependencyEntry[] = [];

  if (!parsed.packages || typeof parsed.packages !== "object") {
    warnings.push(`${sourceFile} does not contain a v2/v3 "packages" map.`);
    return {
      ecosystem: "npm",
      sourceFile,
      projectName,
      projectVersion,
      dependencies,
      lifecycleScripts: [],
      warnings,
    };
  }

  const rootEntry = parsed.packages[""];
  const directNames = new Set<string>([
    ...Object.keys(rootEntry?.dependencies ?? {}),
    ...Object.keys(rootEntry?.optionalDependencies ?? {}),
  ]);

  const nameToId = new Map<string, string>();
  const rawNodes: Array<{
    name: string;
    version: string;
    entry: LockfileV2Package;
    isDirect: boolean;
  }> = [];

  for (const [lockPath, entry] of Object.entries(parsed.packages)) {
    if (lockPath === "") continue;
    const name =
      typeof entry.name === "string" && entry.name.length > 0
        ? entry.name
        : extractPackageNameFromLockPath(lockPath);
    if (!name) continue;
    const version = typeof entry.version === "string" ? entry.version : "0.0.0";
    const isTopLevel =
      lockPath.startsWith("node_modules/") &&
      lockPath.indexOf("node_modules/", "node_modules/".length) === -1;
    const isDirect = isTopLevel && (directNames.size === 0 || directNames.has(name));
    const id = `npm:${name}@${version}`;
    if (!nameToId.has(name)) {
      nameToId.set(name, id);
    }
    rawNodes.push({ name, version, entry, isDirect });
  }

  for (const { name, version, entry, isDirect } of rawNodes) {
    const resolvedUrl = typeof entry.resolved === "string" ? entry.resolved : undefined;
    const integrity = typeof entry.integrity === "string" ? entry.integrity : undefined;
    const customRegistry =
      resolvedUrl &&
      !resolvedUrl.startsWith("https://registry.npmjs.org/") &&
      !resolvedUrl.startsWith("https://registry.yarnpkg.com/")
        ? resolvedUrl
        : undefined;

    const childNames = [
      ...Object.keys(entry.dependencies ?? {}),
      ...Object.keys(entry.optionalDependencies ?? {}),
    ];
    const childIds: string[] = [];
    for (const childName of childNames) {
      const targetId = nameToId.get(childName);
      if (targetId) {
        childIds.push(targetId);
      }
    }

    const scope: DependencyScope = entry.dev
      ? "dev"
      : entry.optional
        ? "optional"
        : "runtime";

    dependencies.push({
      id: `npm:${name}@${version}`,
      name,
      versionSpec: version,
      ecosystem: "npm",
      scope,
      isDirect,
      sourceFile,
      integrity,
      resolvedUrl,
      customRegistry,
      hasInstallScript: entry.hasInstallScript === true,
      dependencies: childIds,
    });
  }

  return {
    ecosystem: "npm",
    sourceFile,
    projectName,
    projectVersion,
    dependencies,
    lifecycleScripts: [],
    warnings,
  };
}
