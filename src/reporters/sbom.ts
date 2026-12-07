import { randomUUID } from "node:crypto";
import type { DependencyEntry, Ecosystem, ScanReport } from "../types.ts";

function purlType(ecosystem: Ecosystem): string {
  switch (ecosystem) {
    case "npm":
      return "npm";
    case "pypi":
      return "pypi";
    case "cargo":
      return "cargo";
    case "go":
      return "golang";
  }
}

function buildPurl(dep: DependencyEntry): string {
  const cleanName = dep.name.startsWith("@")
    ? dep.name.replace("@", "%40")
    : dep.name;
  const cleanVer = encodeURIComponent(dep.versionSpec);
  return `pkg:${purlType(dep.ecosystem)}/${cleanName}@${cleanVer}`;
}

function parseIntegrityHash(integrity?: string): Array<{ alg: string; content: string }> | undefined {
  if (!integrity) return undefined;
  const dashIdx = integrity.indexOf("-");
  if (dashIdx === -1) return undefined;
  const rawAlg = integrity.slice(0, dashIdx).toLowerCase();
  const content = integrity.slice(dashIdx + 1);
  if (!content) return undefined;
  const algMap: Readonly<Record<string, string>> = {
    sha512: "SHA-512",
    sha384: "SHA-384",
    sha256: "SHA-256",
    sha1: "SHA-1",
  };
  const alg = algMap[rawAlg];
  return alg ? [{ alg, content }] : undefined;
}

export function formatCycloneDxSbom(report: ScanReport): string {
  const uniqueDeps = new Map<string, DependencyEntry>();
  for (const manifest of report.manifests) {
    for (const dep of manifest.dependencies) {
      if (!uniqueDeps.has(dep.id)) {
        uniqueDeps.set(dep.id, dep);
      }
    }
  }

  const components = [...uniqueDeps.values()].map((dep) => {
    const purl = buildPurl(dep);
    const hashes = parseIntegrityHash(dep.integrity);
    return {
      type: "library",
      "bom-ref": dep.id,
      name: dep.name,
      version: dep.versionSpec,
      scope: dep.scope === "optional" ? "optional" : "required",
      purl,
      ...(hashes ? { hashes } : {}),
      properties: [
        { name: "depsentry:ecosystem", value: dep.ecosystem },
        { name: "depsentry:direct", value: String(dep.isDirect) },
        { name: "depsentry:sourceFile", value: dep.sourceFile },
      ],
    };
  });

  const dependencies = [...uniqueDeps.values()].map((dep) => ({
    ref: dep.id,
    dependsOn: [...dep.dependencies],
  }));

  const sbom = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: report.summary.scannedAt,
      tools: [
        {
          vendor: "depsentry",
          name: "depsentry",
          version: report.toolVersion,
        },
      ],
      component: {
        type: "application",
        name: report.manifests[0]?.projectName ?? "scanned-workspace",
        version: report.manifests[0]?.projectVersion ?? "0.0.0",
      },
    },
    components,
    dependencies,
  };

  return JSON.stringify(sbom, null, 2);
}
