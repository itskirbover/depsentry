import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, relative } from "node:path";
import type { ParsedManifest } from "../types.ts";
import { parseCargoLock, parseCargoToml } from "./cargo.ts";
import { parseGoMod } from "./go.ts";
import { parsePackageJson, parsePackageLockJson } from "./npm.ts";
import { parsePyprojectToml, parseRequirementsTxt } from "./pypi.ts";

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "target",
  "dist",
  "build",
  ".venv",
  "venv",
  "__pycache__",
  ".next",
  ".cache",
]);

export function parseManifestFile(filePath: string, rootDir?: string): ParsedManifest | null {
  const name = basename(filePath);
  const displayPath = rootDir ? relative(rootDir, filePath) || name : filePath;
  const content = readFileSync(filePath, "utf8");

  if (name === "package.json") {
    return parsePackageJson(content, displayPath);
  }
  if (name === "package-lock.json") {
    return parsePackageLockJson(content, displayPath);
  }
  if (name === "requirements.txt" || /^requirements-[A-Za-z0-9_-]+\.txt$/.test(name)) {
    return parseRequirementsTxt(content, displayPath);
  }
  if (name === "pyproject.toml") {
    return parsePyprojectToml(content, displayPath);
  }
  if (name === "Cargo.toml") {
    return parseCargoToml(content, displayPath);
  }
  if (name === "Cargo.lock") {
    return parseCargoLock(content, displayPath);
  }
  if (name === "go.mod") {
    return parseGoMod(content, displayPath);
  }
  return null;
}

export function discoverAndParseManifests(targetPath: string, maxDepth = 6): ParsedManifest[] {
  const stat = statSync(targetPath);
  if (stat.isFile()) {
    const parsed = parseManifestFile(targetPath);
    return parsed ? [parsed] : [];
  }

  const manifests: ParsedManifest[] = [];

  function walk(dir: string, depth: number): void {
    if (depth > maxDepth) return;
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          walk(fullPath, depth + 1);
        }
      } else if (entry.isFile()) {
        const parsed = parseManifestFile(fullPath, targetPath);
        if (parsed) {
          manifests.push(parsed);
        }
      }
    }
  }

  walk(targetPath, 0);
  manifests.sort((a, b) => a.sourceFile.localeCompare(b.sourceFile));
  return manifests;
}

export {
  parseCargoLock,
  parseCargoToml,
  parseGoMod,
  parsePackageJson,
  parsePackageLockJson,
  parsePyprojectToml,
  parseRequirementsTxt,
};
