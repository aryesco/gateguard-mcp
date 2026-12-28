import fs from "node:fs/promises";
import path from "node:path";
import { assertWithinWorkspace } from "./guards.js";
import {
  SecurityReportSchema,
  type Finding,
  type SecurityReport,
} from "./schema.js";
import { calculateSecurityScore, computeScoreDelta } from "./scoring.js";

export interface BuildReportInput {
  target: SecurityReport["target"];
  findings: Finding[];
  baselineScore?: number;
  disclaimers?: string[];
}

export interface SaveReportInput {
  projectPath: string;
  target: SecurityReport["target"];
  findings: Finding[];
  baselineReportPath?: string;
  outputFormat?: "json" | "markdown";
  outputPath?: string;
  disclaimers?: string[];
}

export interface SaveReportResult {
  report: SecurityReport;
  savedReportPath: string;
  outputFormat: "json" | "markdown";
}

const DEFAULT_DISCLAIMERS = [
  "Laporan ini dihasilkan oleh GateGuard MCP menggunakan pemeriksaan pasif dan analisis statis ringan.",
  "Hasil bersih tidak menjamin aplikasi 100% bebas dari celah logika bisnis atau ancaman baru (zero-day).",
];

function deduplicateFindings(findings: Finding[]): Finding[] {
  const seen = new Map<string, Finding>();
  for (const item of findings) {
    if (!seen.has(item.id)) {
      seen.set(item.id, item);
    }
  }
  return Array.from(seen.values());
}

export function buildSecurityReport(input: BuildReportInput): SecurityReport {
  const uniqueFindings = deduplicateFindings(input.findings);
  const scored = calculateSecurityScore(uniqueFindings);
  const scoreDelta = computeScoreDelta(input.baselineScore, scored.score);
  const disclaimers =
    input.disclaimers && input.disclaimers.length > 0
      ? input.disclaimers
      : DEFAULT_DISCLAIMERS;

  return SecurityReportSchema.parse({
    schemaVersion: "1.0",
    generatedAt: new Date().toISOString(),
    target: input.target,
    score: scored.score,
    grade: scored.grade,
    baselineScore: input.baselineScore,
    scoreDelta,
    summary: scored.summary,
    findings: uniqueFindings,
    disclaimers,
  });
}

export function formatReportMarkdown(report: SecurityReport): string {
  const deltaText =
    report.scoreDelta !== undefined
      ? ` (${report.scoreDelta >= 0 ? "+" : ""}${report.scoreDelta} dari baseline ${report.baselineScore})`
      : "";

  const targetLines: string[] = [];
  if (report.target.projectName) targetLines.push(`- **Proyek:** \`${report.target.projectName}\``);
  if (report.target.url) targetLines.push(`- **URL:** ${report.target.url}`);
  if (report.target.fileHashSha256) targetLines.push(`- **SHA-256:** \`${report.target.fileHashSha256}\``);

  const lines: string[] = [
    "# GateGuard MCP — Security Report",
    "",
    `- **Tanggal:** ${report.generatedAt}`,
    ...targetLines,
    `- **Skor Keamanan:** **${report.score} / 100 (Grade ${report.grade})**${deltaText}`,
    "",
    "## Ringkasan Temuan",
    "",
    "| Severity | Jumlah |",
    "| :--- | :---: |",
    `| Critical | ${report.summary.critical} |`,
    `| High | ${report.summary.high} |`,
    `| Medium | ${report.summary.medium} |`,
    `| Low | ${report.summary.low} |`,
    `| Info | ${report.summary.info} |`,
    "",
    "## Detail Temuan",
    "",
  ];

  if (report.findings.length === 0) {
    lines.push("Tidak ada temuan keamanan pada pemindaian ini.");
  } else {
    for (const [idx, f] of report.findings.entries()) {
      const loc = f.location?.file
        ? `${f.location.file}${f.location.lineStart ? `:${f.location.lineStart}` : ""}`
        : f.location?.url ?? "-";
      lines.push(`### ${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}`);
      lines.push(`- **Rule:** \`${f.ruleId}\` | **Kategori:** \`${f.category}\` | **Lokasi:** \`${loc}\``);
      if (f.evidence) lines.push(`- **Bukti:** \`${f.evidence}\``);
      lines.push(`- **Deskripsi:** ${f.description}`);
      lines.push(`- **Rekomendasi:** ${f.remediation}`);
      lines.push("");
    }
  }

  lines.push("## Catatan & Batasan");
  lines.push("");
  for (const note of report.disclaimers) {
    lines.push(`- ${note}`);
  }

  return lines.join("\n");
}

export async function saveSecurityReport(
  input: SaveReportInput
): Promise<SaveReportResult> {
  const resolvedRoot = path.resolve(input.projectPath);
  const outputFormat = input.outputFormat ?? "json";

  let baselineScore: number | undefined;
  if (input.baselineReportPath) {
    const absBaseline = assertWithinWorkspace(resolvedRoot, input.baselineReportPath);
    const rawBaseline = await fs.readFile(absBaseline, "utf8");
    const parsedBaseline = SecurityReportSchema.parse(JSON.parse(rawBaseline));
    baselineScore = parsedBaseline.score;
  }

  const report = buildSecurityReport({
    target: input.target,
    findings: input.findings,
    baselineScore,
    disclaimers: input.disclaimers,
  });

  const defaultFile = outputFormat === "markdown" ? "security-report.md" : "security-report.json";
  const targetRel = input.outputPath ?? defaultFile;
  const absOutput = assertWithinWorkspace(resolvedRoot, targetRel);

  await fs.mkdir(path.dirname(absOutput), { recursive: true });
  const fileContent =
    outputFormat === "markdown"
      ? formatReportMarkdown(report)
      : `${JSON.stringify(report, null, 2)}\n`;

  await fs.writeFile(absOutput, fileContent, "utf8");

  return {
    report,
    savedReportPath: path.relative(resolvedRoot, absOutput).replace(/\\/g, "/"),
    outputFormat,
  };
}