"use client";

import { useRef, useState, type ChangeEvent } from "react";
import { z } from "zod";
import {
  CheckCircle2,
  ChevronDown,
  FileText,
  Info,
  ShieldAlert,
  TrendingDown,
  TrendingUp,
  Upload,
} from "lucide-react";
import { usePersistedState } from "./DashboardStateProvider";

const MAX_IMPORT_BYTES = 10 * 1024 * 1024; // 10 MB
const SHA256_REGEX = /^[a-f0-9]{64}$/i;

function isSafeHttpUrl(val: string): boolean {
  try {
    const parsed = new URL(val);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      !parsed.username &&
      !parsed.password
    );
  } catch {
    return false;
  }
}

const SeveritySchema = z.enum(["critical", "high", "medium", "low", "info"]);
const GradeSchema = z.enum(["A", "B", "C", "D", "F"]);
const CategorySchema = z.enum([
  "headers",
  "ssl",
  "cors",
  "reputation",
  "malware_hash",
  "secret",
  "dependency_cve",
  "sast",
  "exposure",
]);

const FindingSchema = z.object({
  id: z.string().min(1).max(500),
  ruleId: z.string().min(1).max(120),
  category: CategorySchema,
  severity: SeveritySchema,
  title: z.string().min(1).max(400),
  description: z.string().min(1).max(4000),
  remediation: z.string().min(1).max(4000),
  cweId: z.string().max(64).optional(),
  cveIds: z.array(z.string().min(1).max(64)).max(100).optional(),
  location: z
    .object({
      file: z.string().max(512).optional(),
      lineStart: z.number().int().positive().optional(),
      lineEnd: z.number().int().positive().optional(),
      url: z
        .string()
        .max(2048)
        .refine(isSafeHttpUrl, "Location URL must use http or https.")
        .optional(),
    })
    .refine(
      (loc) =>
        loc.lineStart === undefined ||
        loc.lineEnd === undefined ||
        loc.lineEnd >= loc.lineStart,
      "lineEnd must be greater than or equal to lineStart."
    )
    .optional(),
  evidence: z.string().max(2000).optional(),
  patchable: z.boolean().optional(),
});

const ImportedReportSchema = z
  .object({
    schemaVersion: z.literal("1.0"),
    generatedAt: z.string().datetime(),
    target: z.object({
      url: z
        .string()
        .max(2048)
        .refine(isSafeHttpUrl, "Target URL must use http or https.")
        .optional(),
      projectName: z.string().max(200).optional(),
      fileHashSha256: z
        .string()
        .regex(SHA256_REGEX, "fileHashSha256 must be 64 hexadecimal characters.")
        .optional(),
    }),
    score: z.number().int().min(0).max(100),
    grade: GradeSchema,
    baselineScore: z.number().int().min(0).max(100).optional(),
    scoreDelta: z.number().int().min(-100).max(100).optional(),
    summary: z.object({
      critical: z.number().int().nonnegative(),
      high: z.number().int().nonnegative(),
      medium: z.number().int().nonnegative(),
      low: z.number().int().nonnegative(),
      info: z.number().int().nonnegative(),
    }),
    findings: z.array(FindingSchema).max(5000),
    disclaimers: z.array(z.string().max(1000)).max(50),
  })
  .refine(
    (report) =>
      report.scoreDelta === undefined ||
      (report.baselineScore !== undefined &&
        report.scoreDelta === report.score - report.baselineScore),
    "scoreDelta is inconsistent with score minus baselineScore."
  );

type Severity = z.infer<typeof SeveritySchema>;
type Grade = z.infer<typeof GradeSchema>;
type FindingCategory = z.infer<typeof CategorySchema>;
type FilterKey = "all" | "secrets" | "cve" | "sast" | "headers";

interface DisplayFinding {
  id: string;
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  locationLabel?: string;
  tagBadge?: {
    text: string;
    tone: "error" | "success" | "neutral";
  };
  status: "patched" | "open";
}

interface ReportViewModel {
  sourceLabel: string;
  isDemo: boolean;
  generatedAt: string;
  targetLabel: string;
  score: number;
  grade: Grade;
  baselineScore?: number;
  baselineGrade?: Grade;
  scoreDelta?: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  baselineSummary?: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  findings: DisplayFinding[];
  disclaimers: string[];
}

function scoreToGrade(score: number): Grade {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

const DEMO_REPORT: ReportViewModel = {
  sourceLabel: "Demo Report (Before vs After Patch)",
  isDemo: true,
  generatedAt: "2026-12-27T06:15:00.000Z",
  targetLabel: "stockline-checkout-api",
  score: 94,
  grade: "A",
  baselineScore: 62,
  baselineGrade: "C",
  scoreDelta: 32,
  summary: { critical: 0, high: 0, medium: 0, low: 1, info: 0 },
  baselineSummary: { critical: 1, high: 2, medium: 1, low: 1 },
  findings: [
    {
      id: "demo-1",
      ruleId: "SECRET_STRIPE_LIVE_KEY",
      category: "secret",
      severity: "critical",
      title: "Hardcoded API Secret Detected",
      locationLabel: "src/config/env.ts:18",
      tagBadge: { text: "sk_live_****9a2f", tone: "error" },
      status: "patched",
      description:
        "Replaced literal Stripe secret key with process.env.STRIPE_SECRET_KEY and verified secret scanner passes with zero matches.",
      remediation:
        "Keep live keys strictly inside untracked .env or secret manager vaults and rotate exposed credentials.",
    },
    {
      id: "demo-2",
      ruleId: "SAST_CORS_WILDCARD",
      category: "sast",
      severity: "high",
      title: "Wildcard CORS Configuration",
      locationLabel: "src/server/cors.ts:12",
      tagBadge: { text: "CWE-942", tone: "neutral" },
      status: "patched",
      description:
        "Restricted Access-Control-Allow-Origin from * to explicit production and staging allowlist origins.",
      remediation:
        "Configure an explicit origin allowlist via ALLOWED_ORIGINS environment variable.",
    },
    {
      id: "demo-3",
      ruleId: "DEP_VULNERABLE_PACKAGE",
      category: "dependency_cve",
      severity: "high",
      title: "Vulnerable Dependency (CVE-2025-24813)",
      locationLabel: "package.json",
      tagBadge: { text: "1.4.0 \u2192 1.4.3", tone: "success" },
      status: "patched",
      description:
        "Bumped package constraint and regenerated lockfile to resolve prototype pollution advisory.",
      remediation: "Upgrade affected dependency to version 1.4.3 or later and re-run lockfile audit.",
    },
    {
      id: "demo-4",
      ruleId: "SAST_XSS_UNSAFE_HTML",
      category: "sast",
      severity: "medium",
      title: "Unescaped HTML Template Output",
      locationLabel: "src/utils/render.ts:44",
      tagBadge: { text: "CWE-79", tone: "neutral" },
      status: "patched",
      description:
        "Switched raw string interpolation to DOMPurify-sanitized rendering before mounting user-supplied labels.",
      remediation: "Avoid dangerouslySetInnerHTML/innerHTML or sanitize untrusted HTML with DOMPurify.",
    },
    {
      id: "demo-5",
      ruleId: "HDR_PERMISSIONS_MISSING",
      category: "headers",
      severity: "low",
      title: "Missing Permissions-Policy Header",
      locationLabel: "next.config.mjs:27",
      status: "open",
      description:
        "Browser features such as camera, microphone, and geolocation are not explicitly restricted in HTTP headers.",
      remediation:
        "Add Permissions-Policy: camera=(), microphone=(), geolocation=() to your response headers config.",
    },
  ],
  disclaimers: [
    "This report is generated by GateGuard MCP using passive checks and lightweight static analysis.",
    "A clean result does not guarantee protection against zero-day threats or business-logic flaws.",
  ],
};

function mapCategoryToFilter(category: FindingCategory): Exclude<FilterKey, "all"> {
  if (category === "secret") return "secrets";
  if (category === "dependency_cve") return "cve";
  if (category === "sast") return "sast";
  return "headers";
}

function getGradeStroke(grade: Grade): { ring: string; text: string } {
  if (grade === "A") {
    return {
      ring: "text-success",
      text: "text-on-success-container dark:text-success",
    };
  }
  if (grade === "B" || grade === "C") {
    return {
      ring: "text-warning",
      text: "text-on-warning-container dark:text-warning",
    };
  }
  return {
    ring: "text-error",
    text: "text-on-error-container dark:text-error",
  };
}

function getSeverityBadgeClass(severity: Severity): string {
  if (severity === "critical" || severity === "high") {
    return "bg-error-container text-on-error-container";
  }
  if (severity === "medium") {
    return "bg-warning-container text-on-warning-container";
  }
  return "bg-surface-container-high border border-outline-variant text-on-surface-variant";
}

function formatUtc(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return `${date.toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

function ScoreRing({ score, grade }: { score: number; grade: Grade }) {
  const circumference = 263.89;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference * (1 - clamped / 100);
  const colors = getGradeStroke(grade);

  return (
    <div className="relative w-20 h-20 shrink-0 flex items-center justify-center">
      <svg className="w-20 h-20 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
        <circle
          cx="50"
          cy="50"
          r="42"
          fill="none"
          stroke="currentColor"
          strokeWidth="8"
          className="text-surface-container"
        />
        <circle
          cx="50"
          cy="50"
          r="42"
          fill="none"
          stroke="currentColor"
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className={`${colors.ring} transition-all duration-300`}
        />
      </svg>
      <div className="absolute inset-0 flex items-center justify-center">
        <span className={`font-mono text-[24px] font-semibold tabular-nums leading-none ${colors.text}`}>
          {grade}
        </span>
      </div>
    </div>
  );
}

export function ReportVisualizerView() {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [report, setReport] = usePersistedState<ReportViewModel>("reports.report", DEMO_REPORT);
  const [activeFilter, setActiveFilter] = usePersistedState<FilterKey>("reports.activeFilter", "all");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleImportFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setErrorMsg(null);

    if (file.size > MAX_IMPORT_BYTES) {
      setErrorMsg("Selected report exceeds the 10 MB import size limit.");
      return;
    }

    try {
      const text = await file.text();
      const rawJson = JSON.parse(text) as unknown;
      const parsed = ImportedReportSchema.safeParse(rawJson);

      if (!parsed.success) {
        const issue = parsed.error.issues[0];
        setErrorMsg(
          `Invalid security-report.json schema (${issue?.path.join(".") || "root"}: ${issue?.message ?? "format mismatch"}). Generate the file using GateGuard Local MCP.`
        );
        return;
      }

      const data = parsed.data;
      const targetLabel =
        data.target.projectName ??
        data.target.url ??
        data.target.fileHashSha256?.slice(0, 16) ??
        file.name;

      const mappedFindings: DisplayFinding[] = data.findings.map((f) => {
        const locationLabel = f.location?.file
          ? `${f.location.file}${f.location.lineStart ? `:${f.location.lineStart}` : ""}`
          : f.location?.url;

        let tagBadge: DisplayFinding["tagBadge"];
        if (f.category === "secret" && f.evidence) {
          tagBadge = { text: f.evidence.slice(0, 32), tone: "error" };
        } else if (f.cveIds && f.cveIds.length > 0) {
          tagBadge = { text: f.cveIds[0], tone: "error" };
        } else if (f.cweId) {
          tagBadge = { text: f.cweId, tone: "neutral" };
        }

        return {
          id: f.id,
          ruleId: f.ruleId,
          category: f.category,
          severity: f.severity,
          title: f.title,
          description: f.description,
          remediation: f.remediation,
          locationLabel,
          tagBadge,
          status: "open",
        };
      });

      const computedDelta =
        data.scoreDelta !== undefined
          ? data.scoreDelta
          : data.baselineScore !== undefined
            ? data.score - data.baselineScore
            : undefined;

      setReport({
        sourceLabel: `Imported: ${file.name}`,
        isDemo: false,
        generatedAt: data.generatedAt,
        targetLabel,
        score: data.score,
        grade: data.grade,
        baselineScore: data.baselineScore,
        baselineGrade:
          data.baselineScore !== undefined ? scoreToGrade(data.baselineScore) : undefined,
        scoreDelta: computedDelta,
        summary: data.summary,
        findings: mappedFindings,
        disclaimers: data.disclaimers,
      });
      setActiveFilter("all");
    } catch {
      setErrorMsg("Could not parse the selected file as valid JSON.");
    }
  };

  const safeSummary = report?.summary ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const safeFindings = Array.isArray(report?.findings) ? report.findings : [];
  const safeDisclaimers = Array.isArray(report?.disclaimers) ? report.disclaimers : [];

  const counts: Record<FilterKey, number> = {
    all: safeFindings.length,
    secrets: safeFindings.filter((f) => mapCategoryToFilter(f.category) === "secrets").length,
    cve: safeFindings.filter((f) => mapCategoryToFilter(f.category) === "cve").length,
    sast: safeFindings.filter((f) => mapCategoryToFilter(f.category) === "sast").length,
    headers: safeFindings.filter((f) => mapCategoryToFilter(f.category) === "headers").length,
  };

  const filteredFindings =
    activeFilter === "all"
      ? safeFindings
      : safeFindings.filter((f) => mapCategoryToFilter(f.category) === activeFilter);

  const openCount = safeFindings.filter((f) => f.status === "open").length;
  const patchedCount = safeFindings.filter((f) => f.status === "patched").length;
  const hasBaselineComparison =
    report.baselineScore !== undefined && report.baselineGrade !== undefined;
  const deltaVal = report.scoreDelta ?? 0;
  const deltaVerb = deltaVal > 0 ? "Improved" : deltaVal < 0 ? "Decreased" : "Unchanged";

  const filterButtons: Array<{ key: FilterKey; label: string }> = [
    { key: "all", label: `All (${counts.all})` },
    { key: "secrets", label: `Secrets (${counts.secrets})` },
    { key: "cve", label: `Dependency CVE (${counts.cve})` },
    { key: "sast", label: `SAST Code (${counts.sast})` },
    { key: "headers", label: `Headers (${counts.headers})` },
  ];

  const severityRows: Array<{
    key: "critical" | "high" | "medium" | "low";
    label: string;
    labelClass: string;
  }> = [
    { key: "critical", label: "Critical", labelClass: "text-on-error-container" },
    { key: "high", label: "High", labelClass: "text-on-error-container" },
    { key: "medium", label: "Medium", labelClass: "text-on-warning-container" },
    { key: "low", label: "Low", labelClass: "text-on-surface-variant" },
  ];

  return (
    <div className="flex flex-col gap-6 md:gap-8">
      {/* 1. Top Action Header */}
      <section
        className="flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        aria-labelledby="report-title"
      >
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1
              id="report-title"
              className="text-[18px] md:text-[22px] font-semibold tracking-[-0.3px] text-on-surface"
            >
              Local MCP Security Report
            </h1>
            <span className="inline-flex items-center px-2.5 py-0.5 rounded-full bg-surface-container border border-outline-variant text-on-surface-variant font-mono text-[11px]">
              {report.sourceLabel}
            </span>
          </div>
          <p className="text-[13px] md:text-[14px] text-on-surface-variant">
            Visualize{" "}
            <code className="font-mono text-[12px] text-on-surface bg-surface-container px-1.5 py-0.5 rounded-[4px] border border-outline-variant">
              security-report.json
            </code>{" "}
            generated by your Local MCP Server.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => {
              setReport(DEMO_REPORT);
              setActiveFilter("all");
              setErrorMsg(null);
            }}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-[6px] bg-surface-container border border-outline-variant text-on-surface text-[12px] font-medium hover:bg-surface-container-high hover:border-outline shadow-sm dark:shadow-none whitespace-nowrap transition-colors duration-120 cursor-pointer"
          >
            <FileText size={14} className="text-on-surface-variant" aria-hidden="true" />
            <span>Load Demo Report</span>
          </button>

          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            onChange={handleImportFile}
            className="sr-only"
            aria-label="Import security-report.json file"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-[6px] bg-primary text-on-primary text-[13px] md:text-[14px] font-medium hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary whitespace-nowrap transition-opacity duration-120 cursor-pointer"
          >
            <Upload size={15} aria-hidden="true" />
            <span>Import JSON Report</span>
          </button>
        </div>
      </section>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-[10px] bg-error-container border border-outline-variant px-4 py-3 text-[13px] text-on-error-container"
        >
          <ShieldAlert size={18} className="shrink-0 mt-0.5" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* 2. Hero Comparison / Score Summary Card */}
      <section aria-label="Security score overview">
        <article className="bg-surface-container border border-outline-variant rounded-[10px] p-5 md:p-6 shadow-sm dark:shadow-none flex flex-col gap-6">
          {hasBaselineComparison ? (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-5 items-center">
              {/* Left: Baseline Scan */}
              <div className="bg-surface-container-high border border-outline-variant rounded-[10px] p-4 flex items-center gap-4">
                <ScoreRing score={report.baselineScore!} grade={report.baselineGrade!} />
                <div className="flex flex-col gap-0.5">
                  <span className="text-[12px] font-medium text-on-surface-variant">
                    Baseline Scan
                  </span>
                  <span
                    className={`font-mono text-[22px] md:text-[24px] font-semibold tabular-nums ${
                      getGradeStroke(report.baselineGrade!).text
                    }`}
                  >
                    {report.baselineScore} / 100
                  </span>
                  <span className="text-[13px] text-on-surface-variant">
                    {report.isDemo ? "5 open issues" : `Target: ${report.targetLabel}`}
                  </span>
                </div>
              </div>

              {/* Center: Directional Delta */}
              <div className="flex flex-col items-center justify-center text-center gap-2.5 py-1">
                <div className="flex items-center gap-2 w-full justify-center">
                  <div className="h-px flex-1 bg-outline-variant hidden md:block" />
                  <span
                    role="status"
                    className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border border-outline-variant font-mono text-[12px] tabular-nums whitespace-nowrap ${
                      deltaVal > 0
                        ? "bg-success-container text-on-success-container"
                        : deltaVal < 0
                          ? "bg-error-container text-on-error-container"
                          : "bg-surface-container-high text-on-surface-variant"
                    }`}
                  >
                    {deltaVal >= 0 ? (
                      <TrendingUp size={13} aria-hidden="true" />
                    ) : (
                      <TrendingDown size={13} aria-hidden="true" />
                    )}
                    <span>
                      {deltaVal > 0 ? "+" : ""}
                      {deltaVal} Points {deltaVerb}
                    </span>
                  </span>
                  <div className="h-px flex-1 bg-outline-variant hidden md:block" />
                </div>

                <div className="flex items-center gap-1.5 text-on-surface-variant">
                  <CheckCircle2
                    size={15}
                    className="text-on-success-container shrink-0"
                    aria-hidden="true"
                  />
                  <span className="text-[13px] text-on-surface">
                    {report.isDemo
                      ? `${patchedCount} vulnerabilities patched & verified`
                      : `Compared against baseline \u2022 ${formatUtc(report.generatedAt)}`}
                  </span>
                </div>
              </div>

              {/* Right: Post-Patch Scan */}
              <div className="bg-surface-container-high border border-outline-variant rounded-[10px] p-4 flex items-center gap-4">
                <ScoreRing score={report.score} grade={report.grade} />
                <div className="flex flex-col gap-0.5">
                  <span className="text-[12px] font-medium text-on-surface-variant">
                    Post-Patch Scan
                  </span>
                  <span
                    className={`font-mono text-[22px] md:text-[24px] font-semibold tabular-nums ${
                      getGradeStroke(report.grade).text
                    }`}
                  >
                    {report.score} / 100
                  </span>
                  <span className="text-[13px] text-on-surface-variant">
                    {openCount === 0
                      ? "0 open issues remaining"
                      : `${openCount} open issue${openCount > 1 ? "s" : ""} remaining`}
                  </span>
                </div>
              </div>
            </div>
          ) : (
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-surface-container-high border border-outline-variant rounded-[10px] p-4">
              <div className="flex items-center gap-4">
                <ScoreRing score={report.score} grade={report.grade} />
                <div className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-on-surface-variant">
                    Current Security Score
                  </span>
                  <span
                    className={`font-mono text-[24px] font-semibold tabular-nums ${
                      getGradeStroke(report.grade).text
                    }`}
                  >
                    {report.score} / 100
                  </span>
                  <span className="text-[13px] text-on-surface-variant">
                    Target:{" "}
                    <code className="font-mono text-[12px] text-on-surface">
                      {report.targetLabel}
                    </code>
                  </span>
                </div>
              </div>
              <div className="flex flex-col sm:items-end gap-1">
                <span className="text-[12px] font-medium text-on-surface-variant">
                  Generated At
                </span>
                <time className="font-mono text-[12px] text-on-surface tabular-nums">
                  {formatUtc(report.generatedAt)}
                </time>
                <span className="text-[12px] text-on-surface-variant">
                  Pass <code className="font-mono">baseline_report_path</code> in MCP to see delta
                </span>
              </div>
            </div>
          )}

          {/* Bottom Severity Breakdown */}
          <div className="pt-4 border-t border-outline-variant flex flex-col gap-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12px] font-medium text-on-surface-variant">
                {report.baselineSummary
                  ? "Severity Reduction Breakdown"
                  : "Findings by Severity"}
              </span>
              <span className="font-mono text-[12px] text-on-surface-variant tabular-nums">
                {report.baselineSummary
                  ? "Baseline \u2192 Post-Patch"
                  : `${safeFindings.length} total findings${safeSummary.info > 0 ? ` (${safeSummary.info} info)` : ""}`}
              </span>
            </div>

            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              {severityRows.map((row) => {
                const afterVal = safeSummary[row.key];
                const beforeVal = report.baselineSummary?.[row.key];
                const isReducedToZero =
                  beforeVal !== undefined && beforeVal > 0 && afterVal === 0;
                const progressWidth =
                  beforeVal !== undefined
                    ? isReducedToZero
                      ? "100%"
                      : afterVal === 0
                        ? "100%"
                        : "25%"
                    : afterVal === 0
                      ? "100%"
                      : "65%";
                const barColor =
                  afterVal === 0
                    ? "bg-success"
                    : row.key === "critical" || row.key === "high"
                      ? "bg-error"
                      : row.key === "medium"
                        ? "bg-warning"
                        : "bg-outline";

                return (
                  <div
                    key={row.key}
                    className="bg-surface-container-high border border-outline-variant rounded-[6px] p-3 flex flex-col gap-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className={`text-[12px] font-medium ${row.labelClass}`}>
                        {row.label}
                      </span>
                      <span className="font-mono text-[12px] text-on-surface tabular-nums">
                        {beforeVal !== undefined ? `${beforeVal} \u2192 ${afterVal}` : afterVal}
                      </span>
                    </div>
                    <div className="w-full h-1.5 rounded-full bg-surface-container overflow-hidden">
                      <div
                        className={`h-full rounded-full ${barColor}`}
                        style={{ width: progressWidth }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </article>
      </section>

      {/* 3. Filter & Findings Breakdown Section */}
      <section className="flex flex-col gap-4" aria-labelledby="findings-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2
            id="findings-heading"
            className="text-[18px] font-semibold tracking-[-0.2px] text-on-surface"
          >
            Findings Breakdown
          </h2>

          {/* Category Filter Pills */}
          <div
            className="flex flex-wrap items-center gap-2"
            role="group"
            aria-label="Filter findings by category"
          >
            {filterButtons.map((btn) => {
              const active = activeFilter === btn.key;
              return (
                <button
                  key={btn.key}
                  type="button"
                  onClick={() => setActiveFilter(btn.key)}
                  className={`px-3 py-1 rounded-full text-[12px] font-medium whitespace-nowrap transition-colors duration-120 cursor-pointer ${
                    active
                      ? "bg-primary text-on-primary"
                      : "bg-surface-container border border-outline-variant text-on-surface-variant hover:text-on-surface shadow-sm dark:shadow-none"
                  }`}
                >
                  {btn.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Expandable Finding Cards List */}
        {filteredFindings.length === 0 ? (
          <div className="bg-surface-container border border-outline-variant rounded-[10px] p-8 text-center flex flex-col items-center gap-2 shadow-sm dark:shadow-none">
            <CheckCircle2 size={24} className="text-on-success-container" aria-hidden="true" />
            <p className="text-[14px] font-medium text-on-surface">
              No findings in this category
            </p>
            <p className="text-[13px] text-on-surface-variant">
              {safeFindings.length === 0
                ? "Zero security issues were recorded in this report."
                : "Select another category pill above to inspect remaining items."}
            </p>
          </div>
        ) : (
          <div className="flex flex-col gap-3">
            {filteredFindings.map((finding, idx) => (
              <details
                key={`${finding.id}-${idx}`}
                className="group bg-surface-container border border-outline-variant rounded-[10px] shadow-sm dark:shadow-none overflow-hidden"
              >
                <summary className="list-none [&::-webkit-details-marker]:hidden cursor-pointer p-4 flex flex-wrap items-center justify-between gap-3 hover:bg-surface-container-high transition-colors duration-120">
                  <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                    <span
                      className={`px-2 py-0.5 rounded-[4px] font-mono text-[11px] font-medium uppercase whitespace-nowrap ${getSeverityBadgeClass(
                        finding.severity
                      )}`}
                    >
                      {finding.severity}
                    </span>
                    <span className="text-[15px] font-semibold text-on-surface">
                      {finding.title}
                    </span>
                    {finding.locationLabel && (
                      <code className="font-mono text-[12px] text-on-surface-variant bg-surface-container-high px-2 py-0.5 rounded-[4px] border border-outline-variant">
                        {finding.locationLabel}
                      </code>
                    )}
                    {finding.tagBadge && (
                      <span
                        className={`font-mono text-[12px] px-2 py-0.5 rounded-[4px] border border-outline-variant ${
                          finding.tagBadge.tone === "error"
                            ? "text-on-error-container bg-error-container"
                            : finding.tagBadge.tone === "success"
                              ? "text-on-success-container bg-success-container"
                              : "text-on-surface-variant bg-surface-container-high"
                        }`}
                      >
                        {finding.tagBadge.text}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    {finding.status === "patched" ? (
                      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-success-container text-on-success-container text-[12px] font-medium whitespace-nowrap">
                        <CheckCircle2 size={13} aria-hidden="true" />
                        <span>Patched &amp; Verified</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center px-2.5 py-0.5 rounded-full bg-surface-container-high border border-outline-variant text-on-surface-variant text-[12px] font-medium whitespace-nowrap">
                        Open
                      </span>
                    )}
                    <ChevronDown
                      size={16}
                      className="text-on-surface-variant transition-transform duration-150 group-open:rotate-180"
                      aria-hidden="true"
                    />
                  </div>
                </summary>

                <div className="px-4 pb-4 pt-3 border-t border-outline-variant bg-surface-container-high flex flex-col gap-2">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-on-surface-variant">
                    <span>Rule: {finding.ruleId}</span>
                    <span>{"\u2022"}</span>
                    <span>Category: {finding.category}</span>
                  </div>
                  <p className="text-[13px] text-on-surface-variant">{finding.description}</p>
                  <p className="text-[13px] text-on-surface">
                    <span className="font-medium">Remediation:</span> {finding.remediation}
                  </p>
                </div>
              </details>
            ))}
          </div>
        )}
      </section>

      {/* Honest Disclaimer */}
      {safeDisclaimers.length > 0 && (
        <section
          role="note"
          className="bg-surface-container border border-outline-variant rounded-[10px] px-4 py-3 flex items-start gap-2.5 shadow-sm dark:shadow-none"
        >
          <Info size={16} className="text-on-surface-variant shrink-0 mt-0.5" aria-hidden="true" />
          <div className="flex flex-col gap-1 text-[12px] text-on-surface-variant">
            {safeDisclaimers.map((note, idx) => (
              <p key={idx}>{note}</p>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}