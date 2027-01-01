"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  FolderX,
  Globe,
  Loader2,
  Lock,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { UrlAiInsightsSection, type ClientUrlSurfaceSummary } from "./AiInsightsPanel";
import { usePersistedState } from "./DashboardStateProvider";

type Severity = "critical" | "high" | "medium" | "low" | "info";
type Grade = "A" | "B" | "C" | "D" | "F";

interface HeaderAuditItem {
  header: string;
  present: boolean;
  value: string | null;
  severity: Severity;
  recommendation: string;
}

interface SourceCheckResult {
  source: "malwarebazaar" | "urlhaus" | "virustotal";
  status: "malicious" | "not_found" | "clean" | "rate_limited" | "skipped_no_key" | "error";
  detections?: number;
  totalEngines?: number;
  signature?: string;
  detail?: string;
}

interface Finding {
  id: string;
  ruleId: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  location?: { url?: string; file?: string; lineStart?: number };
  evidence?: string;
}

interface UrlAuditResponse {
  inputUrl: string;
  finalUrl: string;
  statusCode: number;
  score: number;
  grade: Grade;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  sslStatus: "https" | "http_only";
  corsStatus: "restricted_or_absent" | "wildcard" | "wildcard_with_credentials";
  headersAudit: HeaderAuditItem[];
  reputation: {
    url: string;
    reputation: "malicious" | "clean" | "unknown";
    detectionsCount: number;
    sourcesChecked: SourceCheckResult[];
    cached: boolean;
    disclaimer: string;
  } | null;
  findings: Finding[];
  surface?: ClientUrlSurfaceSummary;
  disclaimers: string[];
  cached: boolean;
  auditedAt: string;
}

const MAX_URL_LENGTH = 2048;

const HEADER_META: Record<
  string,
  { displayName: string; fixSnippet: string; presentNote: string; missingNote: string }
> = {
  "content-security-policy": {
    displayName: "Content-Security-Policy",
    fixSnippet:
      "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';",
    presentNote: "Restricts script and resource origins to help mitigate XSS attacks.",
    missingNote:
      "Leaves the app exposed to XSS by allowing unrestricted inline scripts and third-party origins.",
  },
  "strict-transport-security": {
    displayName: "Strict-Transport-Security",
    fixSnippet: "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    presentNote: "Enforces HTTPS connections for returning visitors.",
    missingNote: "Browsers are not instructed to automatically enforce HTTPS on future visits.",
  },
  "x-frame-options": {
    displayName: "X-Frame-Options",
    fixSnippet: "X-Frame-Options: DENY",
    presentNote: "Protects pages from being embedded inside untrusted iframes.",
    missingNote:
      "Allows external sites to embed your pages inside hidden iframes, enabling clickjacking attacks.",
  },
  "x-content-type-options": {
    displayName: "X-Content-Type-Options",
    fixSnippet: "X-Content-Type-Options: nosniff",
    presentNote: "Prevents browsers from MIME-sniffing responses away from the declared content-type.",
    missingNote: "Browsers may guess MIME types, increasing exposure to script execution attacks.",
  },
  "referrer-policy": {
    displayName: "Referrer-Policy",
    fixSnippet: "Referrer-Policy: strict-origin-when-cross-origin",
    presentNote: "Limits sensitive URL path and query parameter leakage to external sites.",
    missingNote:
      "Full URLs and query parameters may leak in Referer headers when linking to external sites.",
  },
  "permissions-policy": {
    displayName: "Permissions-Policy",
    fixSnippet: "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    presentNote: "Explicitly restricts access to sensitive browser APIs.",
    missingNote: "Browser APIs like camera, microphone, and geolocation are not explicitly restricted.",
  },
};

const EXAMPLE_URLS = ["https://example.com", "https://github.com"];

const SAMPLE_AUDIT: UrlAuditResponse = {
  inputUrl: "https://staging-checkout.acme-pay.dev",
  finalUrl: "https://staging-checkout.acme-pay.dev/",
  statusCode: 200,
  score: 75,
  grade: "C",
  summary: { critical: 0, high: 0, medium: 3, low: 2, info: 0 },
  sslStatus: "https",
  corsStatus: "wildcard",
  headersAudit: [
    {
      header: "content-security-policy",
      present: false,
      value: null,
      severity: "medium",
      recommendation: HEADER_META["content-security-policy"].missingNote,
    },
    {
      header: "strict-transport-security",
      present: true,
      value: "max-age=31536000; includeSubDomains",
      severity: "medium",
      recommendation: HEADER_META["strict-transport-security"].presentNote,
    },
    {
      header: "x-frame-options",
      present: false,
      value: null,
      severity: "medium",
      recommendation: HEADER_META["x-frame-options"].missingNote,
    },
    {
      header: "x-content-type-options",
      present: true,
      value: "nosniff",
      severity: "low",
      recommendation: HEADER_META["x-content-type-options"].presentNote,
    },
    {
      header: "referrer-policy",
      present: false,
      value: null,
      severity: "low",
      recommendation: HEADER_META["referrer-policy"].missingNote,
    },
    {
      header: "permissions-policy",
      present: false,
      value: null,
      severity: "low",
      recommendation: HEADER_META["permissions-policy"].missingNote,
    },
  ],
  reputation: {
    url: "https://staging-checkout.acme-pay.dev/",
    reputation: "clean",
    detectionsCount: 0,
    sourcesChecked: [
      { source: "urlhaus", status: "not_found", detections: 0, detail: "Not listed in URLhaus." },
      { source: "virustotal", status: "clean", detections: 0, detail: "Cached clean status." },
    ],
    cached: true,
    disclaimer:
      "Passive audit only. Clean results do not guarantee protection against zero-day threats or authenticated backend flaws.",
  },
  findings: [
    {
      id: "CORS_WILDCARD:https://staging-checkout.acme-pay.dev",
      ruleId: "CORS_WILDCARD",
      category: "cors",
      severity: "medium",
      title: "Wildcard CORS policy (*) allows any origin to read responses",
      description:
        "Access-Control-Allow-Origin: * exposes endpoint responses to untrusted cross-origin sites.",
      remediation:
        "Restrict Access-Control-Allow-Origin to explicit trusted origins if the endpoint is not fully public.",
      location: { url: "https://staging-checkout.acme-pay.dev/" },
      evidence: "Access-Control-Allow-Origin: *",
    },
  ],
  disclaimers: [
    "Passive audit only. Clean results do not guarantee protection against zero-day threats or authenticated backend flaws.",
  ],
  cached: false,
  auditedAt: "2026-12-27T06:04:18.000Z",
};

function validateClientUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "Please enter a valid http:// or https:// URL.";
  }
  if (trimmed.length > MAX_URL_LENGTH) {
    return `URL is too long (maximum ${MAX_URL_LENGTH} characters).`;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return "Invalid URL format. Include http:// or https://.";
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return "Only http:// and https:// URLs are supported.";
  }
  if (parsed.username || parsed.password) {
    return "URLs containing embedded credentials (username/password) are not allowed.";
  }
  return null;
}

function formatUtc(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return `${date.toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

function capitalize(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function getScoreVisual(grade: Grade) {
  if (grade === "A") {
    return {
      ringClass: "text-success",
      gradeTextClass: "text-on-success-container dark:text-success",
      badgeClass:
        "bg-success-container border-outline-variant text-on-success-container",
      badgeLabel: "Strong Posture",
      isWarning: false,
    };
  }
  if (grade === "B" || grade === "C") {
    return {
      ringClass: "text-warning",
      gradeTextClass: "text-on-warning-container dark:text-warning",
      badgeClass:
        "bg-warning-container border-outline-variant text-on-warning-container",
      badgeLabel: "Needs Attention",
      isWarning: true,
    };
  }
  return {
    ringClass: "text-error",
    gradeTextClass: "text-on-error-container dark:text-error",
    badgeClass:
      "bg-error-container border-outline-variant text-on-error-container",
    badgeLabel: "High Risk",
    isWarning: true,
  };
}

function getSeverityTextClass(severity: Severity, present: boolean): string {
  if (present) return "text-on-success-container";
  if (severity === "critical" || severity === "high") return "text-on-error-container";
  if (severity === "medium") return "text-on-warning-container";
  return "text-on-surface-variant";
}

function getSourceDotClass(status: SourceCheckResult["status"]): string {
  if (status === "malicious") return "bg-error";
  if (status === "clean" || status === "not_found") return "bg-success";
  if (status === "rate_limited") return "bg-warning";
  return "bg-outline";
}

function formatSourceLabel(src: SourceCheckResult): string {
  const name =
    src.source === "urlhaus"
      ? "URLhaus"
      : src.source === "virustotal"
        ? "VirusTotal"
        : "MalwareBazaar";

  if (src.status === "skipped_no_key") return `${name} (Optional Key)`;
  if (src.status === "rate_limited") return `${name} (Rate Limited)`;
  if (src.status === "error") return `${name} (Unavailable)`;
  if (src.status === "malicious") return `${name} (${src.detections ?? 1} Flag)`;
  return name;
}

export function UrlAuditorView() {
  const requestIdRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [urlInput, setUrlInput] = usePersistedState("urlAudit.urlInput", "https://example.com");
  const [result, setResult] = usePersistedState<UrlAuditResponse>("urlAudit.result", SAMPLE_AUDIT);
  const [isSample, setIsSample] = usePersistedState("urlAudit.isSample", true);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const runAudit = async (targetUrl: string) => {
    const validationErr = validateClientUrl(targetUrl);
    if (validationErr) {
      setErrorMsg(validationErr);
      return;
    }

    const reqId = ++requestIdRef.current;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const trimmed = targetUrl.trim();
    setLoading(true);
    setErrorMsg(null);

    try {
      const response = await fetch("/api/audit-url", {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          url: trimmed,
          checkReputation: true,
          checkSensitiveFiles: true,
        }),
      });

      const payload = (await response.json().catch(() => ({}))) as Partial<UrlAuditResponse> & {
        error?: string;
      };
      if (reqId !== requestIdRef.current) return;

      if (!response.ok) {
        setErrorMsg(payload.error ?? `Audit failed (HTTP ${response.status}).`);
        return;
      }

      if (typeof payload.score !== "number" || !Array.isArray(payload.headersAudit)) {
        setErrorMsg("Received an unexpected response format from /api/audit-url.");
        return;
      }

      setResult(payload as UrlAuditResponse);
      setIsSample(false);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (reqId !== requestIdRef.current) return;
      setErrorMsg("Network error while contacting /api/audit-url. Please try again.");
    } finally {
      if (reqId === requestIdRef.current) {
        setLoading(false);
      }
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runAudit(urlInput);
  };

  const handleCopy = async (key: string, text: string) => {
    setErrorMsg(null);
    try {
      if (!navigator.clipboard?.writeText) {
        setErrorMsg("Clipboard API is unavailable in this browser context.");
        return;
      }
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1500);
    } catch {
      setErrorMsg("Failed to copy fix snippet to clipboard.");
    }
  };

  const safeSummary = result?.summary ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const safeHeadersAudit = Array.isArray(result?.headersAudit) ? result.headersAudit : [];
  const safeFindings = Array.isArray(result?.findings) ? result.findings : [];
  const safeDisclaimers = Array.isArray(result?.disclaimers) ? result.disclaimers : [];
  const safeSourcesChecked = Array.isArray(result?.reputation?.sourcesChecked)
    ? result.reputation.sourcesChecked
    : [];

  const circumference = 263.89;
  const clampedScore = Math.max(0, Math.min(100, result.score));
  const strokeDashoffset = circumference * (1 - clampedScore / 100);
  const scoreVisual = getScoreVisual(result.grade);

  const missingHeadersCount = safeHeadersAudit.filter((h) => !h.present).length;
  const sensitiveExposed = safeFindings.some(
    (f) => f.ruleId === "EXPOSURE_DOT_ENV" || f.ruleId === "EXPOSURE_GIT_CONFIG"
  );
  const nonHeaderFindings = safeFindings.filter((f) => f.category !== "headers");

  const repStatus = result.reputation?.reputation ?? "unknown";

  return (
    <div className="flex flex-col gap-6 md:gap-8">
      {/* Hero Input Strip */}
      <section className="flex flex-col gap-3 md:gap-4" aria-labelledby="audit-hero-title">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-col gap-1">
            <h1
              id="audit-hero-title"
              className="text-[18px] md:text-[22px] font-semibold leading-6 md:leading-7 tracking-[-0.2px] md:tracking-[-0.3px] text-on-surface"
            >
              Passive Pre-Release Security Audit
            </h1>
            <p className="text-[13px] md:text-[14px] text-on-surface-variant max-w-prose">
              Check headers, SSL, CORS, and threat reputation without active exploitation.
            </p>
          </div>

          {isSample ? (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-surface-container border border-outline-variant text-on-surface-variant font-mono text-[11px]">
              {"Sample Preview \u2022 Run Audit for Live Data"}
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-success-container border border-outline-variant text-on-success-container font-mono text-[11px]">
              {`Live Result${result.cached ? " (Cached)" : ""} \u2022 HTTP ${result.statusCode}`}
            </span>
          )}
        </div>

        <div className="flex flex-col gap-2.5 md:gap-3">
          <form
            onSubmit={handleSubmit}
            className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 bg-surface-container border border-outline-variant rounded-[10px] p-2 shadow-sm dark:shadow-none focus-within:border-primary transition-colors duration-120"
          >
            <label htmlFor="target-url-input" className="sr-only">
              Target public URL
            </label>
            <div className="flex-1 flex items-center gap-2.5 px-2.5 py-1.5 sm:py-0">
              <Globe size={18} className="text-on-surface-variant shrink-0" aria-hidden="true" />
              <input
                id="target-url-input"
                type="url"
                maxLength={MAX_URL_LENGTH}
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://your-staging-app.com"
                required
                className="w-full bg-transparent border-0 p-0 font-mono text-[13px] text-on-surface placeholder:text-on-surface-variant focus:ring-0 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-[6px] bg-primary text-on-primary text-[14px] font-medium hover:opacity-90 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary whitespace-nowrap transition-opacity duration-120 cursor-pointer"
            >
              {loading ? (
                <>
                  <Loader2 size={15} className="animate-spin" aria-hidden="true" />
                  <span>Auditing...</span>
                </>
              ) : (
                <>
                  <Play size={15} aria-hidden="true" />
                  <span>Run Audit</span>
                </>
              )}
            </button>
          </form>

          {/* Example URL Chips */}
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[12px] font-medium text-on-surface-variant">Try live:</span>
            {EXAMPLE_URLS.map((example) => (
              <button
                key={example}
                type="button"
                onClick={() => {
                  setUrlInput(example);
                  void runAudit(example);
                }}
                className="inline-flex items-center px-3 py-1 rounded-full bg-surface-container border border-outline-variant text-on-surface-variant hover:text-on-surface hover:border-outline shadow-sm dark:shadow-none font-mono text-[12px] transition-colors duration-120 cursor-pointer"
              >
                {example}
              </button>
            ))}
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-[10px] bg-error-container border border-outline-variant px-4 py-3 text-[13px] text-on-error-container"
            >
              <ShieldAlert size={18} className="shrink-0 mt-0.5" aria-hidden="true" />
              <span>{errorMsg}</span>
            </div>
          )}
        </div>
      </section>

      {/* Top Bento Grid (3 Columns on Desktop, Stacked on Mobile) */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-stretch" aria-label="Audit summary">
        {/* Card 1: Security Score */}
        <article className="h-full bg-surface-container border border-outline-variant rounded-[10px] p-4 md:p-6 shadow-sm dark:shadow-none flex flex-col justify-between gap-4">
          <header className="flex items-center justify-between gap-2">
            <h2 className="text-[15px] font-semibold text-on-surface">Security Score</h2>
            <span
              role="status"
              className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full border text-[12px] font-medium whitespace-nowrap ${scoreVisual.badgeClass}`}
            >
              {scoreVisual.isWarning ? (
                <AlertTriangle size={12} aria-hidden="true" />
              ) : (
                <ShieldCheck size={12} aria-hidden="true" />
              )}
              <span>{scoreVisual.badgeLabel}</span>
            </span>
          </header>

          <div className="flex items-center gap-5">
            <div className="relative w-20 h-20 md:w-24 md:h-24 shrink-0 flex items-center justify-center">
              <svg className="w-full h-full -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
                <circle
                  cx="50"
                  cy="50"
                  r="42"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="8"
                  className="text-surface-container-high"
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
                  strokeDashoffset={strokeDashoffset}
                  className={`${scoreVisual.ringClass} transition-all duration-300`}
                />
              </svg>
              <div className="absolute inset-0 flex items-center justify-center">
                <span
                  className={`font-mono text-[24px] font-semibold tabular-nums leading-none ${scoreVisual.gradeTextClass}`}
                >
                  {result.grade}
                </span>
              </div>
            </div>

            <div className="flex flex-col gap-1 min-w-0">
              <span className="font-mono text-[24px] font-semibold text-on-surface tabular-nums leading-tight">
                {result.score} / 100
              </span>
              <span className="text-[13px] text-on-surface-variant">
                {missingHeadersCount === 0
                  ? "All 6 core security headers present"
                  : `${missingHeadersCount} header${missingHeadersCount > 1 ? "s" : ""} missing or misconfigured`}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-4 gap-2 pt-3 border-t border-outline-variant">
            <div
              className={`flex flex-col gap-0.5 p-2 rounded-[6px] text-center md:text-left ${
                safeSummary.critical > 0
                  ? "bg-error-container dark:bg-surface-container-high"
                  : "bg-surface-container-high"
              }`}
            >
              <span
                className={`font-mono text-[15px] font-semibold tabular-nums ${
                  safeSummary.critical > 0 ? "text-on-error-container" : "text-on-surface"
                }`}
              >
                {safeSummary.critical}
              </span>
              <span className="text-[11px] font-medium text-on-surface-variant">Critical</span>
            </div>

            <div
              className={`flex flex-col gap-0.5 p-2 rounded-[6px] text-center md:text-left ${
                safeSummary.high > 0
                  ? "bg-error-container dark:bg-surface-container-high"
                  : "bg-surface-container-high"
              }`}
            >
              <span
                className={`font-mono text-[15px] font-semibold tabular-nums ${
                  safeSummary.high > 0 ? "text-on-error-container" : "text-on-surface"
                }`}
              >
                {safeSummary.high}
              </span>
              <span
                className={`text-[11px] font-medium ${
                  safeSummary.high > 0
                    ? "text-on-error-container dark:text-on-surface-variant"
                    : "text-on-surface-variant"
                }`}
              >
                High
              </span>
            </div>

            <div
              className={`flex flex-col gap-0.5 p-2 rounded-[6px] text-center md:text-left ${
                safeSummary.medium > 0
                  ? "bg-warning-container dark:bg-surface-container-high"
                  : "bg-surface-container-high"
              }`}
            >
              <span
                className={`font-mono text-[15px] font-semibold tabular-nums ${
                  safeSummary.medium > 0 ? "text-on-warning-container" : "text-on-surface"
                }`}
              >
                {safeSummary.medium}
              </span>
              <span
                className={`text-[11px] font-medium ${
                  safeSummary.medium > 0
                    ? "text-on-warning-container dark:text-on-surface-variant"
                    : "text-on-surface-variant"
                }`}
              >
                Medium
              </span>
            </div>

            <div className="flex flex-col gap-0.5 p-2 rounded-[6px] bg-surface-container-high text-center md:text-left">
              <span className="font-mono text-[15px] font-semibold text-on-surface-variant tabular-nums">
                {safeSummary.low}
              </span>
              <span className="text-[11px] font-medium text-on-surface-variant">Low</span>
            </div>
          </div>
        </article>

        {/* Card 2: Surface Checks */}
        <article className="h-full bg-surface-container border border-outline-variant rounded-[10px] p-4 md:p-6 shadow-sm dark:shadow-none flex flex-col justify-between gap-4">
          <header className="flex items-center justify-between gap-2">
            <h2 className="text-[15px] font-semibold text-on-surface">Surface Checks</h2>
            <span className="font-mono text-[12px] text-on-surface-variant tabular-nums">
              3 probes
            </span>
          </header>

          <div className="flex flex-col divide-y divide-outline-variant">
            <div className="py-3 first:pt-0 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <Lock
                  size={15}
                  className={
                    result.sslStatus === "https"
                      ? "text-on-success-container shrink-0"
                      : "text-on-error-container shrink-0"
                  }
                  aria-hidden="true"
                />
                <span className="text-[13px] text-on-surface truncate">HTTPS &amp; SSL Redirect</span>
              </div>
              <span
                className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[12px] font-medium whitespace-nowrap ${
                  result.sslStatus === "https"
                    ? "bg-success-container text-on-success-container"
                    : "bg-error-container text-on-error-container"
                }`}
              >
                {result.sslStatus === "https" ? "Pass" : "HTTP Only"}
              </span>
            </div>

            <div className="py-3 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <Globe
                  size={15}
                  className={
                    result.corsStatus === "restricted_or_absent"
                      ? "text-on-success-container shrink-0"
                      : result.corsStatus === "wildcard"
                        ? "text-on-warning-container shrink-0"
                        : "text-on-error-container shrink-0"
                  }
                  aria-hidden="true"
                />
                <span className="text-[13px] text-on-surface truncate">CORS Policy</span>
              </div>
              <span
                className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[12px] font-medium whitespace-nowrap ${
                  result.corsStatus === "restricted_or_absent"
                    ? "bg-success-container text-on-success-container"
                    : result.corsStatus === "wildcard"
                      ? "bg-warning-container text-on-warning-container"
                      : "bg-error-container text-on-error-container"
                }`}
              >
                {result.corsStatus === "restricted_or_absent"
                  ? "Restricted"
                  : result.corsStatus === "wildcard"
                    ? "Warning: Wildcard *"
                    : "Wildcard * + Creds"}
              </span>
            </div>

            <div className="py-3 last:pb-0 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <FolderX
                  size={15}
                  className={
                    sensitiveExposed
                      ? "text-on-error-container shrink-0"
                      : "text-on-success-container shrink-0"
                  }
                  aria-hidden="true"
                />
                <span className="text-[13px] text-on-surface truncate">
                  Sensitive Files (.env/.git)
                </span>
              </div>
              <span
                className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[12px] font-medium whitespace-nowrap ${
                  sensitiveExposed
                    ? "bg-error-container text-on-error-container"
                    : "bg-success-container text-on-success-container"
                }`}
              >
                {sensitiveExposed ? "Exposed" : "Not Exposed"}
              </span>
            </div>
          </div>

          <div className="pt-3 border-t border-outline-variant flex items-center justify-between gap-2">
            <span className="font-mono text-[12px] text-on-surface-variant truncate">
              {result.finalUrl}
            </span>
            <span className="font-mono text-[12px] text-on-surface-variant shrink-0">
              HTTP {result.statusCode}
            </span>
          </div>
        </article>

        {/* Card 3: Threat Reputation */}
        <article className="h-full bg-surface-container border border-outline-variant rounded-[10px] p-4 md:p-6 shadow-sm dark:shadow-none flex flex-col justify-between gap-4">
          <header className="flex items-center justify-between gap-2">
            <h2 className="text-[15px] font-semibold text-on-surface">Threat Reputation</h2>
            <span
              role="status"
              className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full border border-outline-variant text-[12px] font-medium whitespace-nowrap ${
                repStatus === "malicious"
                  ? "bg-error-container text-on-error-container"
                  : repStatus === "clean"
                    ? "bg-success-container text-on-success-container"
                    : "bg-surface-container-high text-on-surface-variant"
              }`}
            >
              {repStatus === "malicious" ? (
                <ShieldAlert size={12} aria-hidden="true" />
              ) : (
                <ShieldCheck size={12} aria-hidden="true" />
              )}
              <span>
                {repStatus === "malicious"
                  ? "Flagged Malicious"
                  : repStatus === "clean"
                    ? "Clean in Public DB"
                    : "Unverified"}
              </span>
            </span>
          </header>

          <div className="flex flex-col gap-3">
            <p className="text-[13px] text-on-surface-variant">
              {repStatus === "malicious"
                ? `Malicious indicators detected (${result.reputation?.detectionsCount ?? 1} flag). Investigate domain immediately.`
                : repStatus === "clean"
                  ? "Zero malicious host flags, phishing signatures, or malware distribution records found for this domain."
                  : "Public threat intelligence providers did not return a definitive status for this request."}
            </p>

            <div className="flex flex-wrap items-center gap-2">
              {safeSourcesChecked.map((src) => (
                <span
                  key={src.source}
                  title={src.detail ?? src.status}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[6px] bg-surface-container-high border border-outline-variant text-on-surface font-mono text-[12px]"
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${getSourceDotClass(src.status)}`}
                    aria-hidden="true"
                  />
                  {formatSourceLabel(src)}
                </span>
              ))}
            </div>
          </div>

          <div className="pt-3 border-t border-outline-variant flex items-center justify-between gap-2">
            <span className="text-[12px] font-medium text-on-surface-variant">Last verified</span>
            <time className="font-mono text-[12px] text-on-surface-variant tabular-nums">
              {formatUtc(result.auditedAt)}
            </time>
          </div>
        </article>
      </section>

      {/* Main Section: Security Headers Audit */}
      <section className="flex flex-col gap-4" aria-labelledby="headers-table-heading">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-col gap-0.5">
            <h2
              id="headers-table-heading"
              className="text-[16px] md:text-[18px] font-semibold tracking-[-0.2px] text-on-surface"
            >
              Security Headers Audit
            </h2>
            <p className="hidden md:block text-[13px] text-on-surface-variant">
              HTTP response headers inspected from the target origin. Copy production-ready fixes directly.
            </p>
          </div>
          <span className="font-mono text-[12px] text-on-surface-variant tabular-nums">
            {safeHeadersAudit.length} headers checked
          </span>
        </div>

        {/* Desktop Table */}
        <div className="hidden md:block bg-surface-container border border-outline-variant rounded-[10px] shadow-sm dark:shadow-none overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-outline-variant bg-surface-container-high">
                <th scope="col" className="px-4 py-3 text-[12px] font-medium text-on-surface-variant whitespace-nowrap">
                  Header Name
                </th>
                <th scope="col" className="px-4 py-3 text-[12px] font-medium text-on-surface-variant whitespace-nowrap">
                  Status
                </th>
                <th scope="col" className="px-4 py-3 text-[12px] font-medium text-on-surface-variant whitespace-nowrap">
                  Severity
                </th>
                <th scope="col" className="px-4 py-3 text-[12px] font-medium text-on-surface-variant">
                  Impact &amp; Remediation
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline-variant">
              {safeHeadersAudit.map((item) => {
                const meta = HEADER_META[item.header.toLowerCase()];
                const displayName = meta?.displayName ?? item.header;
                const fixSnippet = meta?.fixSnippet ?? item.recommendation;
                const summaryText = item.present
                  ? meta?.presentNote ?? `Configured: ${item.value}`
                  : meta?.missingNote ?? item.recommendation;
                const isCopied = copiedKey === item.header;

                return (
                  <tr
                    key={item.header}
                    className="hover:bg-surface-container-high transition-colors duration-120"
                  >
                    <td className="px-4 py-4 font-mono text-[13px] font-medium text-on-surface whitespace-nowrap">
                      {displayName}
                    </td>
                    <td className="px-4 py-4 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[12px] font-medium ${
                          item.present
                            ? "bg-success-container text-on-success-container"
                            : "bg-error-container text-on-error-container"
                        }`}
                      >
                        {item.present ? "Present" : "Missing"}
                      </span>
                    </td>
                    <td className="px-4 py-4 whitespace-nowrap">
                      <span
                        className={`text-[12px] font-medium ${getSeverityTextClass(
                          item.severity,
                          item.present
                        )}`}
                      >
                        {item.present ? "Low" : capitalize(item.severity)}
                      </span>
                    </td>
                    <td className="px-4 py-4">
                      <div className="flex items-center justify-between gap-4">
                        <div className="flex flex-col gap-1 min-w-0">
                          <span className="text-[13px] text-on-surface-variant">{summaryText}</span>
                          {item.present && item.value && (
                            <code className="font-mono text-[11px] text-on-surface-variant/80 truncate max-w-lg">
                              {item.value}
                            </code>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleCopy(item.header, fixSnippet)}
                          className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1 rounded-[6px] bg-surface-container dark:bg-surface-container-high border border-outline-variant text-on-surface text-[12px] font-medium hover:bg-surface-container-high hover:border-outline shadow-sm dark:shadow-none whitespace-nowrap transition-colors duration-120 cursor-pointer"
                        >
                          {isCopied ? (
                            <Check size={13} className="text-on-success-container" aria-hidden="true" />
                          ) : (
                            <Copy size={13} className="text-on-surface-variant" aria-hidden="true" />
                          )}
                          <span>{isCopied ? "Copied" : "Copy Fix"}</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Mobile Stacked Cards */}
        <div className="md:hidden flex flex-col gap-2.5">
          {safeHeadersAudit.map((item) => {
            const meta = HEADER_META[item.header.toLowerCase()];
            const displayName = meta?.displayName ?? item.header;
            const fixSnippet = meta?.fixSnippet ?? item.recommendation;
            const summaryText = item.present
              ? meta?.presentNote ?? `Configured: ${item.value}`
              : meta?.missingNote ?? item.recommendation;
            const isCopied = copiedKey === item.header;

            return (
              <article
                key={item.header}
                className="bg-surface-container border border-outline-variant rounded-[10px] p-4 shadow-sm dark:shadow-none flex flex-col gap-2.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <code className="px-2 py-0.5 rounded-[4px] bg-surface-container-high border border-outline-variant font-mono text-[12px] text-on-surface truncate">
                    {displayName}
                  </code>
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-[12px] font-medium whitespace-nowrap ${
                      item.present
                        ? "bg-success-container text-on-success-container"
                        : "bg-error-container text-on-error-container"
                    }`}
                  >
                    {item.present ? "Present" : "Missing"}
                  </span>
                </div>

                <p className="text-[13px] text-on-surface-variant">{summaryText}</p>

                <div className="flex items-center justify-between pt-1">
                  <span
                    className={`text-[12px] font-medium ${getSeverityTextClass(
                      item.severity,
                      item.present
                    )}`}
                  >
                    Severity: {item.present ? "Low" : capitalize(item.severity)}
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopy(item.header, fixSnippet)}
                    className="inline-flex items-center gap-1.5 px-3 py-1 rounded-[6px] bg-surface-container border border-outline-variant text-on-surface hover:bg-surface-container-high shadow-sm dark:shadow-none text-[12px] font-medium cursor-pointer"
                  >
                    {isCopied ? (
                      <Check size={13} className="text-on-success-container" aria-hidden="true" />
                    ) : (
                      <Copy size={13} className="text-on-surface-variant" aria-hidden="true" />
                    )}
                    <span>{isCopied ? "Copied" : "Copy Fix"}</span>
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      </section>

      {/* Additional Surface Findings (CORS / SSL / .env / Reputation) */}
      {nonHeaderFindings.length > 0 && (
        <section className="flex flex-col gap-3" aria-label="Additional surface findings">
          <h2 className="text-[16px] md:text-[18px] font-semibold text-on-surface">
            Additional Surface Findings ({nonHeaderFindings.length})
          </h2>
          <div className="flex flex-col gap-2.5">
            {nonHeaderFindings.map((finding, idx) => (
              <article
                key={`${finding.id}-${idx}`}
                className="bg-surface-container border border-outline-variant rounded-[10px] p-4 shadow-sm dark:shadow-none flex flex-col gap-1.5"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`px-2 py-0.5 rounded-[4px] font-mono text-[11px] font-medium uppercase ${
                      finding.severity === "critical" || finding.severity === "high"
                        ? "bg-error-container text-on-error-container"
                        : "bg-warning-container text-on-warning-container"
                    }`}
                  >
                    {finding.severity}
                  </span>
                  <h3 className="text-[14px] font-semibold text-on-surface">{finding.title}</h3>
                  <code className="font-mono text-[11px] text-on-surface-variant">
                    {finding.ruleId}
                  </code>
                </div>
                <p className="text-[13px] text-on-surface-variant">{finding.description}</p>
                <p className="text-[13px] text-on-surface">
                  <span className="font-medium">Fix:</span> {finding.remediation}
                </p>
              </article>
            ))}
          </div>
        </section>
      )}

      {/* Passive Surface & AI Risk Analysis */}
      <UrlAiInsightsSection audit={result as unknown as Record<string, unknown> & { finalUrl?: string; surface?: ClientUrlSurfaceSummary }} />

      {/* Bottom Callout & Honest Disclaimer */}
      <section className="flex flex-col gap-4" aria-label="Local MCP remediation">
        <article className="bg-surface-container border border-outline-variant rounded-[10px] p-5 md:p-6 shadow-sm dark:shadow-none flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div
              className="hidden sm:flex w-10 h-10 rounded-[6px] bg-primary-container text-on-primary-container items-center justify-center shrink-0"
              aria-hidden="true"
            >
              <Sparkles size={18} />
            </div>
            <div className="flex flex-col gap-1">
              <h3 className="text-[15px] font-semibold text-on-surface">
                Have the source code? Fix these issues automatically with dry-run diffs using GateGuard Local MCP.
              </h3>
              <p className="text-[13px] text-on-surface-variant">
                Connect your local repository to preview exact Next.js, Express, or Nginx header patches before applying.
              </p>
            </div>
          </div>

          <Link
            href="/mcp-setup"
            className="w-full sm:w-auto shrink-0 inline-flex items-center justify-center gap-2 px-4 py-2 rounded-[6px] bg-primary text-on-primary text-[14px] font-medium hover:opacity-90 whitespace-nowrap transition-opacity duration-120"
          >
            <span>Open MCP Setup</span>
            <ArrowRight size={15} aria-hidden="true" />
          </Link>
        </article>

        <footer className="pb-2">
          <p className="text-[12px] md:text-[13px] text-on-surface-variant text-center">
            {safeDisclaimers[0] ??
              "Passive audit only. Clean results do not guarantee protection against zero-day threats or authenticated backend flaws."}
          </p>
        </footer>
      </section>
    </div>
  );
}