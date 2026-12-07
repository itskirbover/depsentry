import type { ScanReport } from "../types.ts";
import { formatHtmlReport } from "./html.ts";
import { formatSarifReport } from "./sarif.ts";
import { formatCycloneDxSbom } from "./sbom.ts";
import { formatTerminalReport } from "./terminal.ts";

export type OutputFormat = "text" | "json" | "sarif" | "html" | "sbom";

export function formatReport(report: ScanReport, format: OutputFormat, useColor = false): string {
  switch (format) {
    case "text":
      return formatTerminalReport(report, useColor);
    case "json":
      return JSON.stringify(report, null, 2);
    case "sarif":
      return formatSarifReport(report);
    case "html":
      return formatHtmlReport(report);
    case "sbom":
      return formatCycloneDxSbom(report);
  }
}

export { formatCycloneDxSbom, formatHtmlReport, formatSarifReport, formatTerminalReport };
