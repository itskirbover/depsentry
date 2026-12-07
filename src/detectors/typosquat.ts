import { POPULAR_PACKAGES, POPULAR_PACKAGE_SETS } from "../registry.ts";
import type { Ecosystem } from "../types.ts";

export type TyposquatTechnique =
  | "damerau-levenshtein"
  | "keyboard-typo"
  | "homoglyph"
  | "delimiter-omission"
  | "combosquatting";

export interface TyposquatMatch {
  readonly suspiciousName: string;
  readonly targetPackage: string;
  readonly ecosystem: Ecosystem;
  readonly technique: TyposquatTechnique;
  readonly editDistance: number;
  readonly keyboardDistance: number;
  readonly similarity: number;
  readonly confidence: number;
  readonly reason: string;
}

const HOMOGLYPH_MAP: Readonly<Record<string, string>> = {
  // Leetspeak / visual confusables
  "0": "o",
  "1": "l",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  // Cyrillic lookalikes
  "\u0430": "a", // а
  "\u0435": "e", // е
  "\u043e": "o", // о
  "\u0440": "p", // р
  "\u0441": "c", // с
  "\u0443": "y", // у
  "\u0445": "x", // х
  "\u0456": "i", // і
  // Greek lookalikes
  "\u03b1": "a", // α
  "\u03bf": "o", // ο
  "\u03bc": "u", // μ
  "\u03c1": "p", // ρ
};

const QWERTY_COORDS: Readonly<Record<string, readonly [number, number]>> = {
  q: [0, 0], w: [1, 0], e: [2, 0], r: [3, 0], t: [4, 0],
  y: [5, 0], u: [6, 0], i: [7, 0], o: [8, 0], p: [9, 0],
  a: [0.25, 1], s: [1.25, 1], d: [2.25, 1], f: [3.25, 1], g: [4.25, 1],
  h: [5.25, 1], j: [6.25, 1], k: [7.25, 1], l: [8.25, 1],
  z: [0.75, 2], x: [1.75, 2], c: [2.75, 2], v: [3.75, 2], b: [4.75, 2],
  n: [5.75, 2], m: [6.75, 2],
};

const COMBO_AFFIXES = [
  "js",
  "ts",
  "py",
  "rs",
  "go",
  "node",
  "nodejs",
  "python",
  "python3",
  "rust",
  "pkg",
  "lib",
  "sdk",
  "cli",
  "api",
  "dev",
  "official",
  "pro",
  "plus",
  "next",
  "new",
  "v2",
  "v3",
  "2",
  "3",
  "utils",
  "helper",
  "client",
  "core",
] as const;

export function normalizePackageName(name: string, ecosystem: Ecosystem): string {
  const lower = name.trim().toLowerCase();
  if (ecosystem === "pypi" || ecosystem === "cargo") {
    return lower.replace(/_/g, "-");
  }
  return lower;
}

export function foldHomoglyphs(input: string): string {
  let out = "";
  for (const ch of input.toLowerCase()) {
    out += HOMOGLYPH_MAP[ch] ?? ch;
  }
  return out;
}

export function hasNonAsciiOrConfusable(name: string): boolean {
  for (const ch of name) {
    if (ch.charCodeAt(0) > 127) return true;
  }
  return false;
}

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Optimal String Alignment / Damerau-Levenshtein distance.
 * Supports insertion, deletion, substitution, and adjacent character transposition.
 */
export function damerauLevenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i]![0] = i;
  for (let j = 0; j <= n; j++) dp[0]![j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let best = Math.min(
        dp[i - 1]![j]! + 1,
        dp[i]![j - 1]! + 1,
        dp[i - 1]![j - 1]! + cost
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        best = Math.min(best, dp[i - 2]![j - 2]! + cost);
      }
      dp[i]![j] = best;
    }
  }
  return dp[m]![n]!;
}

/**
 * QWERTY keyboard-proximity weighted edit distance.
 * Substitutions between physically adjacent keys incur cost 0.45 instead of 1.0.
 */
export function keyboardWeightedDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i]![0] = i;
  for (let j = 0; j <= n; j++) dp[0]![j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const ca = a[i - 1]!;
      const cb = b[j - 1]!;
      let subCost = 0;
      if (ca !== cb) {
        const pa = QWERTY_COORDS[ca];
        const pb = QWERTY_COORDS[cb];
        if (pa && pb) {
          const dist = Math.hypot(pa[0] - pb[0], pa[1] - pb[1]);
          subCost = dist <= 1.35 ? 0.45 : 1.0;
        } else {
          subCost = 1.0;
        }
      }
      dp[i]![j] = Math.min(
        dp[i - 1]![j]! + 1,
        dp[i]![j - 1]! + 1,
        dp[i - 1]![j - 1]! + subCost
      );
    }
  }
  return Number(dp[m]![n]!.toFixed(3));
}

function stripDelimiters(s: string): string {
  return s.replace(/[-_.]/g, "");
}

function isCombosquatOf(candidate: string, popular: string): string | null {
  if (candidate === popular) return null;
  for (const affix of COMBO_AFFIXES) {
    if (
      candidate === `${popular}-${affix}` ||
      candidate === `${popular}_${affix}` ||
      candidate === `${popular}${affix}` ||
      candidate === `${affix}-${popular}` ||
      candidate === `${affix}_${popular}` ||
      candidate === `${affix}${popular}`
    ) {
      return affix;
    }
  }
  return null;
}

const TRUSTED_NPM_SCOPES = new Set([
  "@types",
  "@babel",
  "@angular",
  "@nestjs",
  "@aws-sdk",
  "@google-cloud",
  "@eslint",
  "@vitest",
  "@prisma",
  "@testing-library",
]);

export function detectTyposquat(
  packageName: string,
  ecosystem: Ecosystem,
  customReferencePackages: readonly string[] = []
): TyposquatMatch | null {
  const normalized = normalizePackageName(packageName, ecosystem);
  const popularSet = POPULAR_PACKAGE_SETS[ecosystem];
  const nonAscii = hasNonAsciiOrConfusable(packageName);

  // Exact match against known popular package is benign
  if (popularSet.has(normalized)) {
    return null;
  }

  // Avoid false positives on official trusted npm namespaces unless homoglyphs appear
  if (ecosystem === "npm" && normalized.startsWith("@") && !nonAscii) {
    const scope = normalized.split("/")[0] ?? "";
    if (TRUSTED_NPM_SCOPES.has(scope)) {
      return null;
    }
  }

  const references =
    customReferencePackages.length > 0
      ? [...POPULAR_PACKAGES[ecosystem], ...customReferencePackages]
      : POPULAR_PACKAGES[ecosystem];

  const folded = foldHomoglyphs(normalized);
  const stripped = stripDelimiters(normalized);

  let bestMatch: TyposquatMatch | null = null;

  for (const rawTarget of references) {
    const target = normalizePackageName(rawTarget, ecosystem);
    if (target === normalized) return null;

    // 1. Homoglyph / leetspeak exact collision (e.g., "1odash" -> "lodash", "аxios" -> "axios")
    if (folded === target && normalized !== target) {
      return {
        suspiciousName: packageName,
        targetPackage: rawTarget,
        ecosystem,
        technique: "homoglyph",
        editDistance: damerauLevenshtein(normalized, target),
        keyboardDistance: keyboardWeightedDistance(normalized, target),
        similarity: 0.99,
        confidence: nonAscii ? 0.98 : 0.93,
        reason: nonAscii
          ? `Package name contains non-ASCII homoglyph characters visually spoofing '${rawTarget}'.`
          : `Package name uses visual lookalike/leetspeak substitution spoofing '${rawTarget}'.`,
      };
    }

    // 2. Delimiter omission / swap (e.g., "crossenv" -> "cross-env", "bodyparser" -> "body-parser")
    if (stripped === stripDelimiters(target) && normalized !== target && target.length >= 5) {
      return {
        suspiciousName: packageName,
        targetPackage: rawTarget,
        ecosystem,
        technique: "delimiter-omission",
        editDistance: damerauLevenshtein(normalized, target),
        keyboardDistance: keyboardWeightedDistance(normalized, target),
        similarity: 0.96,
        confidence: 0.92,
        reason: `Package name omits or alters delimiters of popular package '${rawTarget}'.`,
      };
    }

    // 3. Combosquatting with common attacker affixes (e.g., "python-requests", "lodash-js")
    if (target.length >= 4) {
      const affix = isCombosquatOf(normalized, target);
      if (affix) {
        const candidateMatch: TyposquatMatch = {
          suspiciousName: packageName,
          targetPackage: rawTarget,
          ecosystem,
          technique: "combosquatting",
          editDistance: damerauLevenshtein(normalized, target),
          keyboardDistance: keyboardWeightedDistance(normalized, target),
          similarity: Number((target.length / normalized.length).toFixed(3)),
          confidence: 0.84,
          reason: `Package name appends/prepends common combosquatting affix '${affix}' to popular package '${rawTarget}'.`,
        };
        if (!bestMatch || candidateMatch.confidence > bestMatch.confidence) {
          bestMatch = candidateMatch;
        }
        continue;
      }
    }

    // 4. Damerau-Levenshtein & QWERTY keyboard-proximity typosquatting
    // Guard against high false-positive rates on very short (<4 char) package names
    if (normalized.length < 4 || target.length < 4) continue;
    // Quick length filter to keep scanning fast
    if (Math.abs(normalized.length - target.length) > 2) continue;

    const dl = damerauLevenshtein(normalized, target);
    const maxLen = Math.max(normalized.length, target.length);
    const maxAllowedDistance = maxLen >= 8 ? 2 : 1;

    if (dl >= 1 && dl <= maxAllowedDistance) {
      const kb = keyboardWeightedDistance(normalized, target);
      const similarity = Number((1 - dl / maxLen).toFixed(3));
      const isKeyboardTypo = kb < dl && kb <= 1.0;
      const technique: TyposquatTechnique = isKeyboardTypo
        ? "keyboard-typo"
        : "damerau-levenshtein";
      const confidence = Number(
        Math.min(0.97, Math.max(0.65, similarity + (dl === 1 ? 0.1 : 0.0) + (isKeyboardTypo ? 0.05 : 0))).toFixed(3)
      );

      const candidateMatch: TyposquatMatch = {
        suspiciousName: packageName,
        targetPackage: rawTarget,
        ecosystem,
        technique,
        editDistance: dl,
        keyboardDistance: kb,
        similarity,
        confidence,
        reason: isKeyboardTypo
          ? `Package name is a QWERTY adjacent-key typo of '${rawTarget}' (edit distance ${dl}, keyboard distance ${kb}).`
          : `Package name is within Damerau-Levenshtein distance ${dl} of popular package '${rawTarget}'.`,
      };

      if (
        !bestMatch ||
        candidateMatch.editDistance < bestMatch.editDistance ||
        (candidateMatch.editDistance === bestMatch.editDistance &&
          candidateMatch.confidence > bestMatch.confidence)
      ) {
        bestMatch = candidateMatch;
      }
    }
  }

  return bestMatch;
}
