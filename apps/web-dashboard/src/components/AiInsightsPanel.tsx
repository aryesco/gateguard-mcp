"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  Code2,
  Cookie,
  Cpu,
  ExternalLink,
  Loader2,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { useAiSettings } from "./AiSettingsProvider";

export interface ClientUrlSurfaceSummary {
  contentType: string | null;
  pageTitle: string | null;
  serverHeader: string | null;
  poweredBy: string | null;
  detectedTechnologies: string[];
  cookies: Array<{
    name: string;
    httpOnly: boolean;
    secure: boolean;
    sameSite: "strict" | "lax" | "none" | "absent";
  }>;
  formsCount: number;
  insecureFormActions: string[];
  externalScripts: Array<{ src: string; hasIntegrity: boolean }>;
  inlineScriptsCount: number;
  exposedApiPaths: string[];
  htmlSampledBytes: number;
  truncated: boolean;
}

interface UrlAiAnalysisResponse {
  executiveSummary: string;
  overallRisk: "critical" | "high" | "medium" | "low";
  attackScenarios: Array<{
    title: string;
    severity: string;
    description: string;
    evidence?: string;
  }>;
  prioritizedActions: Array<{
    priority: number;
    action: string;
    impact: string;
  }>;
  recommendSourceCodeAudit: boolean;
  sourceCodeAuditReason?: string;
  provider: string;
  model: string;
}

interface ThreatAiAnalysisResponse {
  verdictSummary: string;
  riskLevel: "critical" | "high" | "medium" | "low" | "clean";
  keyIndicators: string[];
  recommendedActions: string[];
  safeToExecute: boolean;
  provider: string;
  model: string;
}

function riskBadgeClass(level: string): string {
  if (level === "critical" || level === "high") {
    return "bg-error-container text-on-error-container";
  }
  if (level === "medium") {
    return "bg-warning-container text-on-warning-container";
  }
  return "bg-success-container text-on-success-container";
}

export function UrlAiInsightsSection({
  audit,
}: {
  audit: Record<string, unknown> & {
    finalUrl?: string;
    surface?: ClientUrlSurfaceSummary;
  };
}) {
  const { settings, providerMeta, isConfigured, openModal, getRequestConfig } =
    useAiSettings();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<UrlAiAnalysisResponse | null>(null);
  const [analyzedUrl, setAnalyzedUrl] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const targetUrl = audit.finalUrl ?? null;

  useEffect(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    setLoading(false);
    setError(null);
    return () => {
      abortRef.current?.abort();
    };
  }, [targetUrl]);

  const surface = audit.surface;
  const activeAnalysis = analyzedUrl === targetUrl ? analysis : null;

  const handleAnalyze = async () => {
    const aiConfig = getRequestConfig();
    if (!aiConfig) {
      openModal();
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/ai/analyze", {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          mode: "url",
          aiConfig,
          language: settings.language,
          urlAudit: audit,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        analysis?: UrlAiAnalysisResponse;
        error?: string;
      };
      if (controller.signal.aborted) return;
      if (!res.ok || !data.analysis) {
        throw new Error(data.error ?? `Analisis AI gagal dijalankan (HTTP ${res.status}).`);
      }
      setAnalysis(data.analysis);
      setAnalyzedUrl(targetUrl);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (controller.signal.aborted) return;
      setError(err instanceof Error ? err.message : "Gagal menjalankan analisis AI.");
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setLoading(false);
      }
    }
  };

  const missingSriCount =
    surface?.externalScripts.filter((s) => !s.hasIntegrity).length ?? 0;
  const weakCookiesCount =
    surface?.cookies.filter((c) => !c.httpOnly || !c.secure).length ?? 0;

  return (
    <section className="flex flex-col gap-4" aria-label="Passive surface & AI security analysis">
      {/* Passive Surface Summary */}
      {surface && (
        <article className="bg-surface-container border border-outline-variant rounded-[10px] p-4 md:p-5 shadow-sm dark:shadow-none flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Cpu size={16} className="text-primary" aria-hidden="true" />
              <h2 className="text-[15px] font-semibold text-on-surface">
                Passive Surface Intelligence
              </h2>
            </div>
            <span className="font-mono text-[11px] text-on-surface-variant">
              HTML sampled: {(surface.htmlSampledBytes / 1024).toFixed(1)} KB
              {surface.truncated ? " (capped)" : ""}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-[12px]">
            <div className="rounded-[8px] bg-surface border border-outline-variant p-3">
              <div className="text-on-surface-variant mb-1">Tech Fingerprints</div>
              <div className="font-medium text-on-surface">
                {surface.detectedTechnologies.length > 0
                  ? surface.detectedTechnologies.slice(0, 4).join(", ")
                  : "None detected"}
              </div>
            </div>

            <div className="rounded-[8px] bg-surface border border-outline-variant p-3">
              <div className="flex items-center gap-1 text-on-surface-variant mb-1">
                <Cookie size={12} aria-hidden="true" />
                <span>Cookies Observed</span>
              </div>
              <div className="font-medium text-on-surface">
                {surface.cookies.length} cookie
                {weakCookiesCount > 0 ? ` (${weakCookiesCount} missing flags)` : ""}
              </div>
            </div>

            <div className="rounded-[8px] bg-surface border border-outline-variant p-3">
              <div className="flex items-center gap-1 text-on-surface-variant mb-1">
                <ExternalLink size={12} aria-hidden="true" />
                <span>External Scripts / Forms</span>
              </div>
              <div className="font-medium text-on-surface">
                {surface.externalScripts.length} ext ({missingSriCount} no SRI) &middot;{" "}
                {surface.formsCount} form
              </div>
            </div>

            <div className="rounded-[8px] bg-surface border border-outline-variant p-3">
              <div className="text-on-surface-variant mb-1">Public API Paths</div>
              <div className="font-mono text-[11px] text-on-surface truncate">
                {surface.exposedApiPaths.length > 0
                  ? surface.exposedApiPaths.slice(0, 2).join(", ")
                  : "None observed in HTML"}
              </div>
            </div>
          </div>
        </article>
      )}

      {/* AI Deep Analysis Card */}
      <article className="bg-surface-container border border-outline-variant rounded-[10px] p-5 shadow-sm dark:shadow-none flex flex-col gap-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <div className="w-9 h-9 rounded-[8px] bg-primary-container text-on-primary-container flex items-center justify-center shrink-0">
              <Bot size={18} aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-[15px] font-semibold text-on-surface">
                AI Security Risk Analysis (BYOK)
              </h2>
              <p className="text-[12px] text-on-surface-variant">
                {isConfigured
                  ? `Siap menggunakan ${providerMeta.shortLabel} (${settings.model}) untuk menyusun skenario risiko & rencana perbaikan.`
                  : "Hubungkan API key gratis Anda (Gemini / Groq / OpenRouter / Ollama) untuk analisis risiko mendalam."}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={loading}
              onClick={handleAnalyze}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-[6px] bg-primary text-on-primary text-[13px] font-medium hover:opacity-90 disabled:opacity-60 cursor-pointer"
            >
              {loading ? (
                <Loader2 size={14} className="animate-spin" aria-hidden="true" />
              ) : (
                <Sparkles size={14} aria-hidden="true" />
              )}
              <span>
                {loading
                  ? "Analyzing..."
                  : isConfigured
                    ? activeAnalysis
                      ? "Re-Analyze with AI"
                      : "Analyze with AI"
                    : "Configure AI Brain"}
              </span>
            </button>

            <Link
              href="/workspace"
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-[6px] border border-outline-variant bg-surface text-on-surface text-[13px] font-medium hover:bg-surface-container-high"
            >
              <Code2 size={14} className="text-primary" aria-hidden="true" />
              <span>Fix in Workspace</span>
            </Link>
          </div>
        </div>

        {error && (
          <div className="rounded-[8px] bg-error-container text-on-error-container px-3.5 py-2.5 text-[12px] flex items-center gap-2">
            <AlertTriangle size={14} className="shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {activeAnalysis && (
          <div className="flex flex-col gap-4 pt-2 border-t border-outline-variant">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span
                className={`px-2.5 py-0.5 rounded-[4px] font-mono text-[11px] font-semibold uppercase ${riskBadgeClass(
                  activeAnalysis.overallRisk
                )}`}
              >
                Overall Risk: {activeAnalysis.overallRisk}
              </span>
              <span className="font-mono text-[11px] text-on-surface-variant">
                {activeAnalysis.provider} &middot; {activeAnalysis.model}
              </span>
            </div>

            <p className="text-[13px] text-on-surface leading-relaxed">
              {activeAnalysis.executiveSummary}
            </p>

            {activeAnalysis.attackScenarios.length > 0 && (
              <div className="flex flex-col gap-2">
                <h3 className="text-[13px] font-semibold text-on-surface">
                  Potential Attack Scenarios
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                  {activeAnalysis.attackScenarios.map((sc, idx) => (
                    <div
                      key={`${sc.title}-${idx}`}
                      className="rounded-[8px] bg-surface border border-outline-variant p-3 flex flex-col gap-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[13px] font-semibold text-on-surface">
                          {sc.title}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded-[4px] font-mono text-[10px] uppercase ${riskBadgeClass(
                            sc.severity
                          )}`}
                        >
                          {sc.severity}
                        </span>
                      </div>
                      <p className="text-[12px] text-on-surface-variant">{sc.description}</p>
                      {sc.evidence && (
                        <code className="mt-1 block px-2 py-1 rounded-[5px] bg-surface-container font-mono text-[10px] text-on-surface overflow-x-auto">
                          {sc.evidence}
                        </code>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {activeAnalysis.prioritizedActions.length > 0 && (
              <div className="flex flex-col gap-2">
                <h3 className="text-[13px] font-semibold text-on-surface">
                  Prioritized Remediation Plan
                </h3>
                <ol className="flex flex-col gap-1.5">
                  {activeAnalysis.prioritizedActions.map((act, idx) => (
                    <li
                      key={`${act.priority}-${idx}`}
                      className="rounded-[8px] bg-surface border border-outline-variant px-3 py-2 text-[12px] flex items-start gap-2.5"
                    >
                      <span className="font-mono text-[11px] font-bold text-primary shrink-0">
                        #{act.priority}
                      </span>
                      <div className="flex-1">
                        <div className="font-medium text-on-surface">{act.action}</div>
                        <div className="text-on-surface-variant">{act.impact}</div>
                      </div>
                    </li>
                  ))}
                </ol>
              </div>
            )}

            {activeAnalysis.recommendSourceCodeAudit && (
              <div className="rounded-[8px] bg-primary-container/30 border border-outline-variant px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <p className="text-[12px] text-on-surface">
                  {activeAnalysis.sourceCodeAuditReason ||
                    "Audit kode sumber disarankan untuk menambal celah konfigurasi & logika di sisi server."}
                </p>
                <Link
                  href="/workspace"
                  className="inline-flex items-center gap-1 text-[12px] font-semibold text-primary whitespace-nowrap hover:underline"
                >
                  <span>Buka AI Workspace</span>
                  <ArrowRight size={13} aria-hidden="true" />
                </Link>
              </div>
            )}
          </div>
        )}
      </article>
    </section>
  );
}

export function ThreatAiInsightsSection({
  report,
}: {
  report: Record<string, unknown> & { sha256?: string };
}) {
  const { settings, providerMeta, isConfigured, openModal, getRequestConfig } =
    useAiSettings();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<ThreatAiAnalysisResponse | null>(null);
  const [analyzedHash, setAnalyzedHash] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const targetHash = report.sha256 ?? null;

  useEffect(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    setLoading(false);
    setError(null);
    return () => {
      abortRef.current?.abort();
    };
  }, [targetHash]);

  const activeAnalysis = analyzedHash === targetHash ? analysis : null;

  const handleAnalyze = async () => {
    const aiConfig = getRequestConfig();
    if (!aiConfig) {
      openModal();
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/ai/analyze", {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          mode: "threat",
          aiConfig,
          language: settings.language,
          threatReport: report,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        analysis?: ThreatAiAnalysisResponse;
        error?: string;
      };
      if (controller.signal.aborted) return;
      if (!res.ok || !data.analysis) {
        throw new Error(data.error ?? `Analisis AI gagal dijalankan (HTTP ${res.status}).`);
      }
      setAnalysis(data.analysis);
      setAnalyzedHash(targetHash);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (controller.signal.aborted) return;
      setError(err instanceof Error ? err.message : "Gagal menjalankan analisis AI.");
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setLoading(false);
      }
    }
  };

  return (
    <article className="bg-surface-container border border-outline-variant rounded-[10px] p-5 shadow-sm dark:shadow-none flex flex-col gap-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <div className="w-9 h-9 rounded-[8px] bg-primary-container text-on-primary-container flex items-center justify-center shrink-0">
            <Bot size={18} aria-hidden="true" />
          </div>
          <div>
            <h3 className="text-[15px] font-semibold text-on-surface">
              AI Threat Verdict Explainer (BYOK)
            </h3>
            <p className="text-[12px] text-on-surface-variant">
              {isConfigured
                ? `Minta ${providerMeta.shortLabel} (${settings.model}) merangkum risiko hash & langkah verifikasi aman.`
                : "Hubungkan API key BYOK Anda untuk mendapatkan penjelasan risiko & rekomendasi tindak lanjut."}
            </p>
          </div>
        </div>

        <button
          type="button"
          disabled={loading}
          onClick={handleAnalyze}
          className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-[6px] bg-primary text-on-primary text-[13px] font-medium hover:opacity-90 disabled:opacity-60 shrink-0 cursor-pointer"
        >
          {loading ? (
            <Loader2 size={14} className="animate-spin" aria-hidden="true" />
          ) : (
            <Sparkles size={14} aria-hidden="true" />
          )}
          <span>
            {loading
              ? "Analyzing..."
              : isConfigured
                ? activeAnalysis
                  ? "Re-Analyze Verdict"
                  : "Analyze Verdict with AI"
                : "Configure AI Brain"}
          </span>
        </button>
      </div>

      {error && (
        <div className="rounded-[8px] bg-error-container text-on-error-container px-3.5 py-2.5 text-[12px] flex items-center gap-2">
          <AlertTriangle size={14} className="shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {activeAnalysis && (
        <div className="flex flex-col gap-3 pt-2 border-t border-outline-variant">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span
                className={`px-2.5 py-0.5 rounded-[4px] font-mono text-[11px] font-semibold uppercase ${riskBadgeClass(
                  activeAnalysis.riskLevel
                )}`}
              >
                Risk: {activeAnalysis.riskLevel}
              </span>
              <span className="inline-flex items-center gap-1 text-[12px] font-medium text-on-surface">
                {activeAnalysis.safeToExecute ? (
                  <CheckCircle2 size={14} className="text-on-success-container" aria-hidden="true" />
                ) : (
                  <ShieldAlert size={14} className="text-on-error-container" aria-hidden="true" />
                )}
                {activeAnalysis.safeToExecute
                  ? "Relatively Safe (tetap verifikasi sumber)"
                  : "Do Not Execute ? Isolasi File"}
              </span>
            </div>
            <span className="font-mono text-[11px] text-on-surface-variant">
              {activeAnalysis.provider} &middot; {activeAnalysis.model}
            </span>
          </div>

          <p className="text-[13px] text-on-surface leading-relaxed">
            {activeAnalysis.verdictSummary}
          </p>

          {activeAnalysis.keyIndicators.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {activeAnalysis.keyIndicators.map((ind, idx) => (
                <span
                  key={idx}
                  className="px-2 py-0.5 rounded-[5px] bg-surface border border-outline-variant font-mono text-[11px] text-on-surface-variant"
                >
                  {ind}
                </span>
              ))}
            </div>
          )}

          {activeAnalysis.recommendedActions.length > 0 && (
            <ul className="list-disc pl-5 flex flex-col gap-1 text-[12px] text-on-surface-variant">
              {activeAnalysis.recommendedActions.map((act, idx) => (
                <li key={idx}>{act}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </article>
  );
}
