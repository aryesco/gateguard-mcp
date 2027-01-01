import type { AutonomousAuditResult } from "@gateguard/agent";
import type { Finding, Severity } from "@gateguard/core";

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string };
          properties: {
            tags: string[];
            "security-severity": string;
          };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region?: { startLine: number; endLine?: number };
        };
      }>;
      partialFingerprints: {
        primaryLocationLineHash: string;
      };
    }>;
  }>;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function mapSeverityToSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function mapSeverityToSecurityScore(severity: Severity): string {
  switch (severity) {
    case "critical":
      return "9.5";
    case "high":
      return "8.0";
    case "medium":
      return "5.5";
    case "low":
      return "3.0";
    default:
      return "1.0";
  }
}

function sanitizeSingleLine(value: string): string {
  return value.replace(/\r?\n+/g, " ").trim();
}

function formatMdCodeCell(value: string): string {
  const cleaned = sanitizeSingleLine(value).replace(/\|/g, "\\|");
  const runs = cleaned.match(/`+/g);
  const maxRun = runs ? Math.max(...runs.map((m) => m.length)) : 0;
  const fence = "`".repeat(maxRun + 1);
  const pad = cleaned.startsWith("`") || cleaned.endsWith("`");
  return pad ? `${fence} ${cleaned} ${fence}` : `${fence}${cleaned}${fence}`;
}

export function buildSarifReport(
  result: AutonomousAuditResult,
  toolVersion = "0.1.0"
): SarifLog {
  const ruleMap = new Map<
    string,
    {
      representative: Finding;
      highestSeverity: Severity;
      tags: Set<string>;
    }
  >();

  for (const finding of result.findings) {
    const existing = ruleMap.get(finding.ruleId);
    if (!existing) {
      const tags = new Set<string>(["security", finding.category]);
      if (finding.cweId) tags.add(`external/cwe/${finding.cweId.toLowerCase()}`);
      if (finding.cveIds?.length) {
        for (const cve of finding.cveIds) tags.add(cve);
      }
      ruleMap.set(finding.ruleId, {
        representative: finding,
        highestSeverity: finding.severity,
        tags,
      });
    } else {
      if (SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[existing.highestSeverity]) {
        existing.highestSeverity = finding.severity;
        existing.representative = finding;
      }
      existing.tags.add(finding.category);
      if (finding.cweId) existing.tags.add(`external/cwe/${finding.cweId.toLowerCase()}`);
      if (finding.cveIds?.length) {
        for (const cve of finding.cveIds) existing.tags.add(cve);
      }
    }
  }

  const rules = Array.from(ruleMap.values()).map(({ representative: f, highestSeverity, tags }) => ({
    id: f.ruleId,
    name: f.ruleId,
    shortDescription: { text: f.title },
    fullDescription: { text: f.description },
    help: { text: `Remediation: ${f.remediation}` },
    properties: {
      tags: Array.from(tags),
      "security-severity": mapSeverityToSecurityScore(highestSeverity),
    },
  }));

  const results = result.findings.map((f) => {
    const artifactUri = f.location?.file
      ? f.location.file.replace(/\\/g, "/").replace(/^\.\//, "")
      : f.location?.url ?? result.targetLabel.replace(/\\/g, "/");

    const region =
      f.location?.file && f.location.lineStart
        ? {
            startLine: Math.max(1, f.location.lineStart),
            ...(f.location.lineEnd && f.location.lineEnd >= f.location.lineStart
              ? { endLine: f.location.lineEnd }
              : {}),
          }
        : undefined;

    return {
      ruleId: f.ruleId,
      level: mapSeverityToSarifLevel(f.severity),
      message: {
        text: `${f.title}. ${f.description} Fix: ${f.remediation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            ...(region ? { region } : {}),
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: f.id,
      },
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "GateGuard",
            version: toolVersion,
            informationUri: "https://github.com/aryesco/gateguard-mcp",
            rules,
          },
        },
        results,
      },
    ],
  };
}

export function formatMarkdownReport(result: AutonomousAuditResult): string {
  const lines: string[] = [
    `# GateGuard Security Report \u2014 ${sanitizeSingleLine(result.targetLabel)}`,
    "",
    `- **Score:** ${result.score}/100 (Grade **${result.grade}**)`,
    `- **Summary:** Critical: ${result.summary.critical} | High: ${result.summary.high} | Medium: ${result.summary.medium} | Low: ${result.summary.low} | Info: ${result.summary.info}`,
  ];

  if (result.filteredFalsePositiveIds.length > 0) {
    lines.push(
      `- **AI False-Positive Filtered:** ${result.filteredFalsePositiveIds.length} temuan`
    );
  }

  lines.push("");

  if (result.findings.length === 0) {
    lines.push("Tidak ada temuan keamanan aktif.");
  } else {
    lines.push("| Severity | Rule | Location | Title |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const f of result.findings) {
      const loc = f.location?.file
        ? `${f.location.file}${f.location.lineStart ? `:${f.location.lineStart}` : ""}`
        : f.location?.url ?? "-";
      const safeTitle = sanitizeSingleLine(f.title).replace(/\|/g, "\\|");
      lines.push(
        `| ${f.severity.toUpperCase()} | ${formatMdCodeCell(f.ruleId)} | ${formatMdCodeCell(loc)} | ${safeTitle} |`
      );
    }
  }

  if (result.warnings.length > 0) {
    lines.push("", "## Warnings");
    for (const w of result.warnings) {
      lines.push(`- ${sanitizeSingleLine(w)}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatTerminalReport(result: AutonomousAuditResult): string {
  const lines: string[] = [
    `GateGuard Audit: ${result.targetLabel}`,
    `Score: ${result.score}/100 (Grade ${result.grade}) | C:${result.summary.critical} H:${result.summary.high} M:${result.summary.medium} L:${result.summary.low} I:${result.summary.info}`,
  ];

  if (result.filteredFalsePositiveIds.length > 0) {
    lines.push(
      `AI Triage: menyaring ${result.filteredFalsePositiveIds.length} false positive.`
    );
  }

  if (result.findings.length === 0) {
    lines.push("Status: CLEAN \u2014 tidak ada temuan aktif.");
  } else {
    lines.push("");
    for (const f of result.findings) {
      const loc = f.location?.file
        ? `${f.location.file}${f.location.lineStart ? `:${f.location.lineStart}` : ""}`
        : f.location?.url ?? "-";
      lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} (${loc}) \u2014 ${f.title}`);
      lines.push(`  Fix: ${f.remediation}`);
    }
  }

  if (result.warnings.length > 0) {
    lines.push("", "Warnings:");
    for (const w of result.warnings) {
      lines.push(`  - ${w}`);
    }
  }

  return `${lines.join("\n")}\n`;
}
