import type {
  DependencyEntry,
  Finding,
  LifecycleScript,
  ScanOptions,
  Severity,
} from "../types.ts";

interface HookPattern {
  readonly id: string;
  readonly severity: Severity;
  readonly pattern: RegExp;
  readonly title: string;
  readonly description: string;
  readonly cwe: string;
  readonly mitre: string;
}

const HOOK_PATTERNS: readonly HookPattern[] = [
  {
    id: "DS-HOOK-001",
    severity: "critical",
    pattern: /\b(curl|wget)\b[^|;&\n]*\|\s*(sh|bash|zsh|dash|node|python3?)/i,
    title: "Remote shell pipe in install lifecycle hook",
    description: "Lifecycle script downloads remote code and pipes it directly into an interpreter.",
    cwe: "CWE-494",
    mitre: "T1195.002",
  },
  {
    id: "DS-HOOK-002",
    severity: "critical",
    pattern: /(\/\.ssh\/|\/\.aws\/credentials|\.npmrc|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|process\.env)/i,
    title: "Potential credential or environment harvesting in install hook",
    description: "Lifecycle script accesses sensitive credential paths or environment variables during installation.",
    cwe: "CWE-522",
    mitre: "T1552.001",
  },
  {
    id: "DS-HOOK-003",
    severity: "high",
    pattern: /\b(base64\s+-d|base64\s+--decode|Buffer\.from\([^)]*['"]base64['"]|atob\s*\(|powershell\s+.*-enc)/i,
    title: "Obfuscated or encoded payload execution in install hook",
    description: "Lifecycle script decodes base64 or obfuscated content at install time.",
    cwe: "CWE-506",
    mitre: "T1027",
  },
  {
    id: "DS-HOOK-004",
    severity: "high",
    pattern: /\b(eval\s*\(|new\s+Function\s*\(|child_process|execSync\s*\(|\/dev\/tcp\/|nc\s+-e|mkfifo)/i,
    title: "Dynamic code execution or reverse-shell primitive in install hook",
    description: "Lifecycle script invokes dynamic code evaluation or shell execution primitives.",
    cwe: "CWE-94",
    mitre: "T1059",
  },
  {
    id: "DS-HOOK-005",
    severity: "medium",
    pattern: /\b(curl|wget|fetch\s*\(|http\.request|https\.request)\b/i,
    title: "Outbound network call during package installation",
    description: "Lifecycle script performs an outbound network request during install.",
    cwe: "CWE-829",
    mitre: "T1105",
  },
];

function isMostlyPrintableAscii(text: string): boolean {
  if (text.length < 4) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
      printable++;
    }
  }
  return printable / text.length >= 0.85;
}

/**
 * Safely decodes inline hex escapes (\xHH) and base64 payloads inside install scripts
 * without executing anything, allowing static rules to inspect obfuscated commands.
 */
export function deobfuscateCommand(command: string): string {
  const parts: string[] = [command];

  // 1. Decode \xHH hex escape sequences
  if (/\\x[0-9a-fA-F]{2}/.test(command)) {
    const hexDecoded = command.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex: string) =>
      String.fromCharCode(parseInt(hex, 16))
    );
    if (hexDecoded !== command) {
      parts.push(hexDecoded);
    }
  }

  // 2. Decode base64-like tokens (length >= 16, valid base64 alphabet, including '=' padding)
  const b64Matches = [...command.matchAll(/(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])/g)];
  for (const m of b64Matches) {
    const token = m[1];
    if (!token || token.length % 4 !== 0) continue;
    try {
      const decoded = Buffer.from(token, "base64").toString("utf8");
      if (isMostlyPrintableAscii(decoded)) {
        parts.push(decoded);
      }
    } catch {
      // Ignore invalid base64 tokens
    }
  }

  return parts.join("\n");
}

export function scoreLifecycleScript(command: string): number {
  const inspected = deobfuscateCommand(command);
  let score = 0;
  for (const rule of HOOK_PATTERNS) {
    if (rule.pattern.test(inspected)) {
      if (rule.severity === "critical") score += 0.55;
      else if (rule.severity === "high") score += 0.35;
      else score += 0.18;
    }
  }
  return Math.min(1, Number(score.toFixed(3)));
}

export function auditLifecycleScripts(scripts: readonly LifecycleScript[]): Finding[] {
  const findings: Finding[] = [];
  for (const script of scripts) {
    const inspected = deobfuscateCommand(script.command);
    for (const rule of HOOK_PATTERNS) {
      if (rule.pattern.test(inspected)) {
        const matchedDecoded = !rule.pattern.test(script.command);
        findings.push({
          ruleId: rule.id,
          title: rule.title,
          severity: rule.severity,
          ecosystem: "npm",
          packageName: script.packageName,
          sourceFile: script.sourceFile,
          message: `Lifecycle hook '${script.hook}' matched ${rule.title.toLowerCase()}${matchedDecoded ? " (after deobfuscating encoded payload)" : ""}: ${script.command.slice(0, 140)}`,
          recommendation:
            "Inspect the lifecycle script thoroughly, disable install scripts with `npm ci --ignore-scripts` in CI, and remove untrusted commands.",
          cwe: rule.cwe,
          mitre: rule.mitre,
          metadata: {
            hook: script.hook,
            obfuscated: matchedDecoded,
          },
        });
      }
    }
  }
  return findings;
}

export function isUnpinnedVersion(versionSpec: string): boolean {
  const trimmed = versionSpec.trim().toLowerCase();
  if (!trimmed) return true;
  if (trimmed === "*" || trimmed === "latest" || trimmed === "next" || trimmed === "x") {
    return true;
  }
  if (/^>=\s*\d/.test(trimmed) && !trimmed.includes("<")) {
    return true;
  }
  if (
    (trimmed.startsWith("git+") || trimmed.startsWith("github:")) &&
    !trimmed.includes("#")
  ) {
    return true;
  }
  return false;
}

export function auditDependencyEntry(
  dep: DependencyEntry,
  options: ScanOptions,
  allScopedBaseNames: ReadonlySet<string>
): Finding[] {
  const findings: Finding[] = [];
  const isLockfile =
    dep.sourceFile.endsWith("package-lock.json") || dep.sourceFile.endsWith("Cargo.lock");

  // 1. Insecure HTTP dependency resolution
  if (dep.resolvedUrl && dep.resolvedUrl.toLowerCase().startsWith("http://")) {
    findings.push({
      ruleId: "DS-NET-001",
      title: "Insecure HTTP dependency source",
      severity: "high",
      ecosystem: dep.ecosystem,
      packageName: dep.name,
      versionSpec: dep.versionSpec,
      sourceFile: dep.sourceFile,
      line: dep.line,
      message: `Dependency '${dep.name}' resolves over unencrypted HTTP (${dep.resolvedUrl}), exposing builds to MITM tampering.`,
      recommendation: "Switch the dependency source to HTTPS and pin an integrity checksum in the lockfile.",
      cwe: "CWE-319",
      mitre: "T1557",
    });
  }

  // 2. Non-default custom registry
  if (dep.customRegistry) {
    findings.push({
      ruleId: "DS-REG-001",
      title: "Non-default package registry configured",
      severity: "medium",
      ecosystem: dep.ecosystem,
      packageName: dep.name,
      versionSpec: dep.versionSpec,
      sourceFile: dep.sourceFile,
      line: dep.line,
      message: `Dependency '${dep.name}' uses non-default registry/source '${dep.customRegistry}'.`,
      recommendation:
        "Verify that this custom registry is an authorized internal mirror and enforce scoped registry routing to prevent dependency confusion.",
      cwe: "CWE-427",
      mitre: "T1195.001",
    });
  }

  // 3. Missing integrity checksum in lockfile
  if (isLockfile && !dep.integrity) {
    findings.push({
      ruleId: "DS-INT-001",
      title: "Missing lockfile integrity hash",
      severity: "medium",
      ecosystem: dep.ecosystem,
      packageName: dep.name,
      versionSpec: dep.versionSpec,
      sourceFile: dep.sourceFile,
      line: dep.line,
      message: `Lockfile entry '${dep.name}@${dep.versionSpec}' lacks a cryptographic integrity digest (SHA-512/SHA-256).`,
      recommendation: "Regenerate the lockfile with a modern package manager so every package artifact is hash-verified.",
      cwe: "CWE-353",
      mitre: "T1195.002",
    });
  }

  // 4. Transitive package declaring install scripts in lockfile
  if (dep.hasInstallScript) {
    findings.push({
      ruleId: "DS-HOOK-006",
      title: "Dependency declares install-time lifecycle script",
      severity: dep.isDirect ? "low" : "medium",
      ecosystem: dep.ecosystem,
      packageName: dep.name,
      versionSpec: dep.versionSpec,
      sourceFile: dep.sourceFile,
      line: dep.line,
      message: `${dep.isDirect ? "Direct" : "Transitive"} package '${dep.name}@${dep.versionSpec}' runs an install script during installation.`,
      recommendation:
        "Review whether this package genuinely needs native compilation/hooks; otherwise run installs with `--ignore-scripts`.",
      cwe: "CWE-829",
      mitre: "T1195.002",
    });
  }

  // 5. Floating / unpinned version specifier in manifest
  if (!isLockfile && isUnpinnedVersion(dep.versionSpec)) {
    findings.push({
      ruleId: "DS-VER-001",
      title: "Unpinned or floating dependency version",
      severity: dep.versionSpec.startsWith("git+") ? "high" : "low",
      ecosystem: dep.ecosystem,
      packageName: dep.name,
      versionSpec: dep.versionSpec,
      sourceFile: dep.sourceFile,
      line: dep.line,
      message: `Dependency '${dep.name}' uses floating version specifier '${dep.versionSpec}', allowing silent upstream hijacks.`,
      recommendation: "Pin exact versions or commit SHAs and commit a verified lockfile.",
      cwe: "CWE-1104",
      mitre: "T1195.001",
    });
  }

  // 6. Dependency confusion risk checks
  const privateNames = new Set((options.privatePackageNames ?? []).map((n) => n.toLowerCase()));
  const internalScopes = (options.internalScopes ?? []).map((s) =>
    s.startsWith("@") ? s.toLowerCase() : `@${s.toLowerCase()}`
  );
  const lowerName = dep.name.toLowerCase();

  if (privateNames.has(lowerName) && !dep.customRegistry) {
    findings.push({
      ruleId: "DS-CONF-001",
      title: "Potential dependency confusion on private package name",
      severity: "critical",
      ecosystem: dep.ecosystem,
      packageName: dep.name,
      versionSpec: dep.versionSpec,
      sourceFile: dep.sourceFile,
      line: dep.line,
      message: `Private package '${dep.name}' is referenced without an explicit private registry binding, risking public registry shadowing.`,
      recommendation:
        "Scope the package under an organization namespace, reserve the name publicly, and bind the scope to your private registry.",
      cwe: "CWE-427",
      mitre: "T1195.001",
    });
  } else if (
    dep.ecosystem === "npm" &&
    !lowerName.startsWith("@") &&
    allScopedBaseNames.has(lowerName)
  ) {
    findings.push({
      ruleId: "DS-CONF-002",
      title: "Unscoped shadow of a scoped package in workspace",
      severity: "high",
      ecosystem: dep.ecosystem,
      packageName: dep.name,
      versionSpec: dep.versionSpec,
      sourceFile: dep.sourceFile,
      line: dep.line,
      message: `Unscoped package '${dep.name}' shares its base name with a scoped package in the same workspace, a classic dependency-confusion vector.`,
      recommendation: "Verify whether the unscoped package was added accidentally instead of your internal `@scope/` package.",
      cwe: "CWE-427",
      mitre: "T1195.001",
    });
  } else if (
    internalScopes.length > 0 &&
    !lowerName.startsWith("@") &&
    internalScopes.some((scope) => lowerName.startsWith(`${scope.slice(1)}-`))
  ) {
    findings.push({
      ruleId: "DS-CONF-003",
      title: "Unscoped package matches internal organization prefix",
      severity: "high",
      ecosystem: dep.ecosystem,
      packageName: dep.name,
      versionSpec: dep.versionSpec,
      sourceFile: dep.sourceFile,
      line: dep.line,
      message: `Unscoped package '${dep.name}' uses an internal organization prefix without a scoped namespace.`,
      recommendation: "Migrate to `@org/package` scoping and pin registry resolution in `.npmrc`.",
      cwe: "CWE-427",
      mitre: "T1195.001",
    });
  }

  return findings;
}
