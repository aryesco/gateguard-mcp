"use client";

import { useEffect, useRef, useState, type ChangeEvent, type DragEvent } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  File,
  FolderOpen,
  Info,
  Loader2,
  Lock,
  Minus,
  ShieldAlert,
  Upload,
  XCircle,
} from "lucide-react";
import { ThreatAiInsightsSection } from "./AiInsightsPanel";
import { usePersistedState } from "./DashboardStateProvider";

interface SourceCheckResult {
  source: "malwarebazaar" | "urlhaus" | "virustotal";
  status: "malicious" | "not_found" | "clean" | "rate_limited" | "skipped_no_key" | "error";
  detections?: number;
  totalEngines?: number;
  signature?: string;
  detail?: string;
}

interface FileHashCheckResponse {
  sha256: string;
  checksumMatch: boolean | null;
  threatStatus: "known_malware" | "not_found_in_public_db" | "inconclusive";
  detectionsCount: number;
  sourcesChecked: SourceCheckResult[];
  cached: boolean;
  disclaimer: string;
}

const SHA256_REGEX = /^[a-f0-9]{64}$/i;
const MAX_CLIENT_FILE_BYTES = 512 * 1024 * 1024; // 512 MB client-side Web Crypto limit
const SAMPLE_SHA256 = "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730";

const SAMPLE_RESULT: FileHashCheckResponse = {
  sha256: SAMPLE_SHA256,
  checksumMatch: true,
  threatStatus: "not_found_in_public_db",
  detectionsCount: 0,
  sourcesChecked: [
    {
      source: "malwarebazaar",
      status: "not_found",
      detections: 0,
      detail: "Not listed in MalwareBazaar.",
    },
    {
      source: "virustotal",
      status: "clean",
      detections: 0,
      totalEngines: 72,
      detail: "0 / 72 engines flagged threats.",
    },
  ],
  cached: false,
  disclaimer:
    "Not found in public threat databases. This confirms the file is not a known listed malware hash, but does not guarantee protection against new zero-day threats.",
};

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function getSourceBadge(src?: SourceCheckResult): {
  label: string;
  pillClass: string;
  dotClass: string;
} {
  if (!src) {
    return {
      label: "Pending",
      pillClass: "bg-surface-container border border-outline-variant text-on-surface-variant",
      dotClass: "bg-outline",
    };
  }

  if (src.status === "malicious") {
    const label =
      src.source === "virustotal" && src.totalEngines
        ? `${src.detections ?? 1} / ${src.totalEngines} Detections`
        : `Malware (${src.signature ?? "Flagged"})`;
    return {
      label,
      pillClass: "bg-error-container border border-outline-variant text-on-error-container",
      dotClass: "bg-error",
    };
  }

  if (src.status === "clean") {
    const label =
      src.source === "virustotal" && src.totalEngines
        ? `${src.detections ?? 0} / ${src.totalEngines} Detections`
        : "Clean";
    return {
      label,
      pillClass: "bg-success-container border border-outline-variant text-on-success-container",
      dotClass: "bg-success",
    };
  }

  if (src.status === "not_found") {
    return {
      label: src.source === "virustotal" ? "Not Listed in VT" : "Not Found in Threat DB",
      pillClass: "bg-success-container border border-outline-variant text-on-success-container",
      dotClass: "bg-success",
    };
  }

  if (src.status === "rate_limited") {
    return {
      label: "Rate Limited (Fallback)",
      pillClass: "bg-warning-container border border-outline-variant text-on-warning-container",
      dotClass: "bg-warning",
    };
  }

  if (src.status === "skipped_no_key") {
    return {
      label: "Skipped (No API Key)",
      pillClass: "bg-surface-container border border-outline-variant text-on-surface-variant",
      dotClass: "bg-outline",
    };
  }

  return {
    label: "Provider Unavailable",
    pillClass: "bg-warning-container border border-outline-variant text-on-warning-container",
    dotClass: "bg-warning",
  };
}

export function FileHashCheckerView() {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const requestIdRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [selectedFileLabel, setSelectedFileLabel] = usePersistedState(
    "fileHash.selectedFileLabel",
    "Stockline_1.0.0_x64-setup.exe (42.8 MB)"
  );
  const [computedHash, setComputedHash] = usePersistedState("fileHash.computedHash", SAMPLE_SHA256);
  const [expectedHash, setExpectedHash] = usePersistedState("fileHash.expectedHash", SAMPLE_SHA256);
  const [result, setResult] = usePersistedState<FileHashCheckResponse>(
    "fileHash.result",
    SAMPLE_RESULT
  );
  const [isSample, setIsSample] = usePersistedState("fileHash.isSample", true);
  const [isDragging, setIsDragging] = useState(false);
  const [hashing, setHashing] = useState(false);
  const [checking, setChecking] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const queryThreatFeeds = async (
    sha256: string,
    expectedRaw: string,
    activeRequestId?: number,
    warningAfterLookup?: string | null
  ) => {
    const reqId = activeRequestId ?? ++requestIdRef.current;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setChecking(true);
    setErrorMsg(warningAfterLookup ?? null);
    const cleanedExpected = expectedRaw.trim();

    try {
      const response = await fetch("/api/check-hash", {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          sha256,
          ...(cleanedExpected ? { expectedSha256: cleanedExpected } : {}),
        }),
      });

      const payload = (await response.json().catch(() => ({}))) as Partial<FileHashCheckResponse> & {
        error?: string;
      };
      if (reqId !== requestIdRef.current) return;

      if (!response.ok) {
        setErrorMsg(payload.error ?? `Hash lookup failed (HTTP ${response.status}).`);
        return;
      }

      if (typeof payload.sha256 !== "string" || !Array.isArray(payload.sourcesChecked)) {
        setErrorMsg("Received an unexpected response format from /api/check-hash.");
        return;
      }

      setResult(payload as FileHashCheckResponse);
      setIsSample(false);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (reqId !== requestIdRef.current) return;
      setErrorMsg("Network error while contacting /api/check-hash. Please try again.");
    } finally {
      if (reqId === requestIdRef.current) {
        setChecking(false);
      }
    }
  };

  const processLocalFile = async (file: File) => {
    if (file.size > MAX_CLIENT_FILE_BYTES) {
      setErrorMsg(
        `Selected file (${formatFileSize(file.size)}) exceeds the 512 MB browser hashing limit. Use the Local MCP check_file_hash tool for very large files.`
      );
      return;
    }

    if (!window.crypto?.subtle) {
      setErrorMsg(
        "Web Crypto API is unavailable in this browser context. Open via localhost or HTTPS."
      );
      return;
    }

    const reqId = ++requestIdRef.current;
    abortRef.current?.abort();

    setSelectedFileLabel(`${file.name} (${formatFileSize(file.size)})`);
    setErrorMsg(null);
    setHashing(true);

    try {
      const buffer = await file.arrayBuffer();
      if (reqId !== requestIdRef.current) return;

      const digest = await window.crypto.subtle.digest("SHA-256", buffer);
      if (reqId !== requestIdRef.current) return;

      const hex = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");

      setComputedHash(hex);
      setHashing(false);

      const trimmedExpected = expectedHash.trim();
      let effectiveExpected = trimmedExpected;
      let warning: string | null = null;

      // Clear untouched sample expected hash when dropping a real file for the first time
      if (isSample && trimmedExpected.toLowerCase() === SAMPLE_SHA256) {
        effectiveExpected = "";
        setExpectedHash("");
      } else if (trimmedExpected && !SHA256_REGEX.test(trimmedExpected)) {
        effectiveExpected = "";
        warning =
          "Expected SHA-256 was skipped because it is not 64 hex characters. Threat feed lookup proceeded with the computed file hash.";
      }

      await queryThreatFeeds(hex, effectiveExpected, reqId, warning);
    } catch {
      if (reqId !== requestIdRef.current) return;
      setHashing(false);
      setErrorMsg("Failed to read or hash the selected local file.");
    }
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (file) {
      void processLocalFile(file);
    }
  };

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void processLocalFile(file);
    }
  };

  const handleVerifyMatch = () => {
    const cleanedExpected = expectedHash.trim();
    if (cleanedExpected && !SHA256_REGEX.test(cleanedExpected)) {
      setErrorMsg("Expected SHA-256 must be exactly 64 hexadecimal characters.");
      return;
    }
    if (!SHA256_REGEX.test(computedHash.trim())) {
      setErrorMsg("Computed hash is invalid. Please select a local file first.");
      return;
    }
    void queryThreatFeeds(computedHash.trim(), cleanedExpected);
  };

  const handleCopyHash = async () => {
    setErrorMsg(null);
    try {
      if (!navigator.clipboard?.writeText) {
        setErrorMsg("Clipboard API is unavailable in this browser context.");
        return;
      }
      await navigator.clipboard.writeText(computedHash);
      setCopied(true);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => setCopied(false), 1500);
    } catch {
      setErrorMsg("Failed to copy SHA-256 hash to clipboard.");
    }
  };

  const trimmedExpected = expectedHash.trim().toLowerCase();
  const hasInvalidExpectedFormat =
    trimmedExpected.length > 0 && !SHA256_REGEX.test(trimmedExpected);
  const checksumMatch: boolean | null =
    !trimmedExpected || hasInvalidExpectedFormat
      ? null
      : computedHash.trim().toLowerCase() === trimmedExpected;

  const sourcesChecked = Array.isArray(result?.sourcesChecked) ? result.sourcesChecked : [];
  const mbSource = sourcesChecked.find((s) => s.source === "malwarebazaar");
  const vtSource = sourcesChecked.find((s) => s.source === "virustotal");
  const mbBadge = getSourceBadge(mbSource);
  const vtBadge = getSourceBadge(vtSource);

  const isBusy = hashing || checking;

  return (
    <div className="flex flex-col gap-6">
      {/* 1. Privacy Trust Banner */}
      <section aria-label="Client-side privacy guarantee">
        <div className="bg-success-container border border-outline-variant rounded-[10px] px-4 py-3 flex items-center justify-between gap-3 shadow-sm dark:shadow-none flex-wrap">
          <div className="flex items-center gap-3 min-w-0">
            <Lock size={18} className="text-on-success-container shrink-0" aria-hidden="true" />
            <p className="text-[13px] text-on-success-container">
              {"100% Client-Side SHA-256 Hashing \u2014 Your installer file never leaves your browser."}
            </p>
          </div>
          {isSample ? (
            <span className="font-mono text-[11px] px-2 py-0.5 rounded-full bg-surface-container border border-outline-variant text-on-surface-variant">
              Sample Preview
            </span>
          ) : (
            <span className="font-mono text-[11px] px-2 py-0.5 rounded-full bg-surface-container border border-outline-variant text-on-success-container">
              Live Lookup{result.cached ? " (Cached)" : ""}
            </span>
          )}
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

      {/* 2. Two-Column Input Section (60% / 40%) */}
      <section
        className="grid grid-cols-1 lg:grid-cols-5 gap-4 items-stretch"
        aria-label="File selection and checksum comparison"
      >
        {/* Left (60%): Drag & Drop Upload Zone */}
        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className={`lg:col-span-3 bg-surface-container border-2 border-dashed rounded-[10px] p-6 shadow-sm dark:shadow-none flex flex-col justify-between gap-5 transition-colors duration-120 ${
            isDragging ? "border-primary bg-primary-container/20" : "border-outline hover:border-primary"
          }`}
        >
          <div className="flex flex-col items-center text-center gap-3 py-3">
            <div
              className="w-12 h-12 rounded-[10px] bg-surface-container-high border border-outline-variant flex items-center justify-center text-primary"
              aria-hidden="true"
            >
              {hashing ? (
                <Loader2 size={22} className="animate-spin" />
              ) : (
                <Upload size={22} />
              )}
            </div>
            <div className="flex flex-col gap-1">
              <h1 className="text-[15px] font-semibold text-on-surface">
                Drop installer or archive to verify (.exe, .msi, .apk, .zip)
              </h1>
              <p className="text-[13px] text-on-surface-variant max-w-md">
                Computed locally via Web Crypto API (up to 512 MB). Only the resulting hash is queried against threat feeds.
              </p>
            </div>
            <div>
              <input
                ref={fileInputRef}
                type="file"
                onChange={handleFileChange}
                className="sr-only"
                aria-label="Browse local file for SHA-256 hashing"
              />
              <button
                type="button"
                disabled={isBusy}
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-[6px] bg-surface-container dark:bg-surface-container-high border border-outline-variant text-on-surface text-[12px] font-medium hover:bg-surface-container-high hover:border-outline shadow-sm dark:shadow-none disabled:opacity-60 transition-colors duration-120 cursor-pointer"
              >
                <FolderOpen size={15} className="text-on-surface-variant" aria-hidden="true" />
                <span>{hashing ? "Hashing Local File..." : "Browse Local File"}</span>
              </button>
            </div>
          </div>

          {/* Populated Selected File Pill */}
          <div className="bg-surface-container-high border border-outline-variant rounded-[6px] px-3 py-2 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2 min-w-0">
              <File size={15} className="text-on-success-container shrink-0" aria-hidden="true" />
              <span className="font-mono text-[12px] text-on-surface truncate tabular-nums">
                {selectedFileLabel}
              </span>
            </div>
            <span className="inline-flex items-center px-2.5 py-0.5 rounded-full bg-success-container text-on-success-container text-[11px] font-medium shrink-0">
              {hashing ? "Hashing..." : checking ? "Querying..." : "Hashed"}
            </span>
          </div>
        </div>

        {/* Right (40%): Compare Official Checksum Card */}
        <article className="lg:col-span-2 h-full bg-surface-container border border-outline-variant rounded-[10px] p-6 shadow-sm dark:shadow-none flex flex-col justify-between gap-4">
          <div className="flex flex-col gap-3">
            <header className="flex items-center justify-between gap-2">
              <h2 className="text-[15px] font-semibold text-on-surface">
                Compare Official Checksum
              </h2>
            </header>

            <div className="flex flex-col gap-2">
              <label
                htmlFor="expected-hash-input"
                className="text-[12px] font-medium text-on-surface-variant"
              >
                Expected SHA-256 (Optional)
              </label>
              <textarea
                id="expected-hash-input"
                rows={3}
                spellCheck={false}
                value={expectedHash}
                onChange={(e) => setExpectedHash(e.target.value)}
                placeholder="Paste 64-character hex SHA-256..."
                className="w-full rounded-[6px] bg-surface-container-high border border-outline-variant px-3 py-2 font-mono text-[12px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none focus:ring-1 focus:ring-primary resize-none"
              />
              {hasInvalidExpectedFormat && (
                <p className="text-[11px] text-on-warning-container">
                  Expected SHA-256 must be exactly 64 hexadecimal characters.
                </p>
              )}
            </div>
          </div>

          <footer>
            <button
              type="button"
              disabled={isBusy}
              onClick={handleVerifyMatch}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[6px] bg-primary text-on-primary text-[14px] font-medium hover:opacity-90 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary transition-opacity duration-120 cursor-pointer"
            >
              {checking ? (
                <>
                  <Loader2 size={15} className="animate-spin" aria-hidden="true" />
                  <span>Verifying...</span>
                </>
              ) : (
                <>
                  <CheckCircle2 size={15} aria-hidden="true" />
                  <span>Verify Match</span>
                </>
              )}
            </button>
          </footer>
        </article>
      </section>

      {/* 3. Populated Hash & Threat Results Card */}
      <section aria-labelledby="hash-results-heading" className="flex flex-col gap-6">
        <article className="bg-surface-container border border-outline-variant rounded-[10px] p-5 md:p-6 shadow-sm dark:shadow-none flex flex-col gap-6">
          {/* Results Header + Checksum Status Badge */}
          <header className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-outline-variant">
            <div className="flex flex-col gap-1">
              <h2
                id="hash-results-heading"
                className="text-[18px] font-semibold tracking-[-0.2px] text-on-surface"
              >
                Hash &amp; Threat Intelligence Results
              </h2>
              <p className="text-[13px] text-on-surface-variant">
                Local digest verified against publisher checksum and public malware feeds.
              </p>
            </div>

            {checksumMatch === true && (
              <span
                role="status"
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-success-container border border-outline-variant text-on-success-container text-[12px] font-medium whitespace-nowrap"
              >
                <CheckCircle2 size={14} aria-hidden="true" />
                <span>Official Checksum Matched</span>
              </span>
            )}
            {checksumMatch === false && (
              <span
                role="status"
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-error-container border border-outline-variant text-on-error-container text-[12px] font-medium whitespace-nowrap"
              >
                <XCircle size={14} aria-hidden="true" />
                <span>Checksum Mismatch</span>
              </span>
            )}
            {checksumMatch === null && (
              <span
                role="status"
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-surface-container-high border border-outline-variant text-on-surface-variant text-[12px] font-medium whitespace-nowrap"
              >
                <Minus size={14} aria-hidden="true" />
                <span>{hasInvalidExpectedFormat ? "Invalid Expected Format" : "No Expected Hash"}</span>
              </span>
            )}
          </header>

          {/* Computed SHA-256 Row */}
          <div className="flex flex-col gap-2">
            <span className="text-[12px] font-medium text-on-surface-variant">
              Computed SHA-256
            </span>
            <div className="bg-surface-container-high border border-outline-variant rounded-[6px] px-4 py-3 flex items-center justify-between gap-3">
              <code className="font-mono text-[13px] font-medium text-on-surface break-all">
                {computedHash}
              </code>
              <button
                type="button"
                onClick={() => void handleCopyHash()}
                className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1 rounded-[6px] bg-surface-container border border-outline-variant text-on-surface text-[12px] font-medium hover:bg-surface-container-high hover:border-outline shadow-sm dark:shadow-none whitespace-nowrap transition-colors duration-120 cursor-pointer"
              >
                {copied ? (
                  <Check size={13} className="text-on-success-container" aria-hidden="true" />
                ) : (
                  <Copy size={13} className="text-on-surface-variant" aria-hidden="true" />
                )}
                <span>{copied ? "Copied" : "Copy"}</span>
              </button>
            </div>
          </div>

          {/* Threat Intelligence Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-stretch">
            {/* Card A: MalwareBazaar */}
            <div
              title={mbSource?.detail}
              className="h-full bg-surface-container-high border border-outline-variant rounded-[10px] p-4 flex flex-wrap items-center justify-between gap-3"
            >
              <div className="flex flex-col gap-0.5">
                <span className="text-[15px] font-semibold text-on-surface">
                  MalwareBazaar (abuse.ch)
                </span>
                <span className="text-[13px] text-on-surface-variant">
                  {mbSource?.detail ?? "Known malware sample lookup"}
                </span>
              </div>
              <span
                className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[12px] font-medium whitespace-nowrap ${mbBadge.pillClass}`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${mbBadge.dotClass}`} aria-hidden="true" />
                {mbBadge.label}
              </span>
            </div>

            {/* Card B: VirusTotal */}
            <div
              title={vtSource?.detail}
              className="h-full bg-surface-container-high border border-outline-variant rounded-[10px] p-4 flex flex-wrap items-center justify-between gap-3"
            >
              <div className="flex flex-col gap-0.5">
                <span className="text-[15px] font-semibold text-on-surface">
                  VirusTotal Public API
                </span>
                <span className="text-[13px] text-on-surface-variant">
                  {vtSource?.detail ?? "Multi-engine AV hash reputation"}
                </span>
              </div>
              <span
                className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full font-mono text-[12px] tabular-nums whitespace-nowrap ${vtBadge.pillClass}`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${vtBadge.dotClass}`} aria-hidden="true" />
                {vtBadge.label}
              </span>
            </div>
          </div>

          {/* Honest Anti-False-Confidence Notice */}
          <div
            role="note"
            className="bg-warning-container border border-outline-variant rounded-[10px] px-4 py-3 flex items-start gap-3"
          >
            <Info size={18} className="text-on-warning-container shrink-0 mt-0.5" aria-hidden="true" />
            <p className="text-[13px] text-on-warning-container">
              {result.disclaimer ||
                "Not found in public threat databases. This confirms the file is not a known listed malware hash, but does not guarantee protection against new zero-day threats."}
            </p>
          </div>
        </article>

        <ThreatAiInsightsSection report={result as unknown as Record<string, unknown> & { sha256?: string }} />
      </section>
    </div>
  );
}