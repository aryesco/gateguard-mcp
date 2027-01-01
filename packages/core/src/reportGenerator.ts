import crypto from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { assertWithinWorkspace } from "./guards.js";
import {
  SecurityReportSchema,
  type Finding,
  type SecurityReport,
} from "./schema.js";
import {
  calculateSecurityScore,
  computeScoreDelta,
  deduplicateFindingsHighestSeverity,
} from "./scoring.js";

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

const MAX_BASELINE_BYTES = 10 * 1024 * 1024; // 10 MB
const PROTECTED_SEGMENTS = new Set([".git", ".gateguard-backups"]);

const DEFAULT_DISCLAIMERS = [
  "Laporan ini dihasilkan oleh GateGuard MCP menggunakan pemeriksaan pasif dan analisis statis ringan.",
  "Hasil bersih tidak menjamin aplikasi bebas dari celah logika bisnis atau ancaman baru (zero-day).",
];

function hasProtectedSegment(relativePath: string): boolean {
  if (!relativePath) return false;
  return relativePath
    .split(/[\\/]+/)
    .some((segment) => PROTECTED_SEGMENTS.has(segment.toLowerCase()));
}

function resolveRealPathOrParent(targetPath: string): string | null {
  const suffix: string[] = [];
  let current = targetPath;

  while (true) {
    try {
      const real = fsSync.realpathSync(current);
      return suffix.length > 0 ? path.join(real, ...suffix.reverse()) : real;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code !== "ENOENT") {
        return null;
      }
      const parent = path.dirname(current);
      if (parent === current) {
        return null;
      }
      suffix.push(path.basename(current));
      current = parent;
    }
  }
}

function assertNotProtectedOutputPath(resolvedRoot: string, absTarget: string): void {
  const lexicalRel = path.relative(resolvedRoot, absTarget);
  if (hasProtectedSegment(lexicalRel)) {
    throw new Error(
      `Akses ditolak: penulisan laporan ke direktori internal "${lexicalRel}" tidak diizinkan.`
    );
  }

  try {
    const realRoot = fsSync.realpathSync(resolvedRoot);
    const realTarget = resolveRealPathOrParent(absTarget);
    if (realTarget) {
      const realRel = path.relative(realRoot, realTarget);
      if (hasProtectedSegment(realRel)) {
        throw new Error(
          `Akses ditolak: path output mengarah ke direktori internal terproteksi "${realRel}".`
        );
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith("Akses ditolak:")) {
      throw err;
    }
  }
}

async function assertNoSymlinkSegments(resolvedRoot: string, absTarget: string): Promise<void> {
  const rel = path.relative(resolvedRoot, absTarget);
  const segments = rel.split(path.sep).filter(Boolean);
  let current = resolvedRoot;
  for (const seg of segments) {
    current = path.join(current, seg);
    try {
      const stat = await fs.lstat(current);
      if (stat.isSymbolicLink()) {
        throw new Error(`Akses ditolak: path "${rel}" melewati symbolic link yang tidak diizinkan.`);
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === "ENOENT") break;
      throw err;
    }
  }
}

function sanitizeSingleLine(value: string): string {
  return value.replace(/\r?\n/g, " ").trim();
}

function formatInlineCode(value: string): string {
  const singleLine = sanitizeSingleLine(value);
  const runs = singleLine.match(/`+/g);
  const maxRun = runs ? Math.max(...runs.map((m) => m.length)) : 0;
  const fence = "`".repeat(maxRun + 1);
  const needsPadding = singleLine.startsWith("`") || singleLine.endsWith("`");
  return needsPadding ? `${fence} ${singleLine} ${fence}` : `${fence}${singleLine}${fence}`;
}

export function buildSecurityReport(input: BuildReportInput): SecurityReport {
  const uniqueFindings = deduplicateFindingsHighestSeverity(input.findings);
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
  if (report.target.projectName) {
    targetLines.push(`- **Proyek:** ${formatInlineCode(report.target.projectName)}`);
  }
  if (report.target.url) {
    targetLines.push(`- **URL:** ${formatInlineCode(report.target.url)}`);
  }
  if (report.target.fileHashSha256) {
    targetLines.push(`- **SHA-256:** ${formatInlineCode(report.target.fileHashSha256)}`);
  }

  const lines: string[] = [
    "# GateGuard MCP \u2014 Security Report",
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
      lines.push(`### ${idx + 1}. [${f.severity.toUpperCase()}] ${sanitizeSingleLine(f.title)}`);
      lines.push(
        `- **Rule:** ${formatInlineCode(f.ruleId)} | **Kategori:** ${formatInlineCode(f.category)} | **Lokasi:** ${formatInlineCode(loc)}`
      );
      if (f.evidence) lines.push(`- **Bukti:** ${formatInlineCode(f.evidence)}`);
      lines.push(`- **Deskripsi:** ${sanitizeSingleLine(f.description)}`);
      lines.push(`- **Rekomendasi:** ${sanitizeSingleLine(f.remediation)}`);
      lines.push("");
    }
  }

  lines.push("## Catatan & Batasan");
  lines.push("");
  for (const note of report.disclaimers) {
    lines.push(`- ${sanitizeSingleLine(note)}`);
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
    await assertNoSymlinkSegments(resolvedRoot, absBaseline);
    const stat = await fs.lstat(absBaseline);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(`File baseline "${input.baselineReportPath}" bukan file reguler.`);
    }
    if (stat.size > MAX_BASELINE_BYTES) {
      throw new Error(`File baseline "${input.baselineReportPath}" melebihi batas ukuran 10 MB.`);
    }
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
  assertNotProtectedOutputPath(resolvedRoot, absOutput);
  await assertNoSymlinkSegments(resolvedRoot, absOutput);

  await fs.mkdir(path.dirname(absOutput), { recursive: true });
  await assertNoSymlinkSegments(resolvedRoot, absOutput);

  const fileContent =
    outputFormat === "markdown"
      ? formatReportMarkdown(report)
      : `${JSON.stringify(report, null, 2)}\n`;

  const tmpOutput = path.join(
    path.dirname(absOutput),
    `.gateguard-report-tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`
  );
  try {
    await fs.writeFile(tmpOutput, fileContent, { encoding: "utf8", flag: "wx", mode: 0o644 });
    await fs.rename(tmpOutput, absOutput);
  } catch (err) {
    await fs.unlink(tmpOutput).catch(() => {});
    throw err;
  }

  return {
    report,
    savedReportPath: path.relative(resolvedRoot, absOutput).replace(/\\/g, "/"),
    outputFormat,
  };
}
