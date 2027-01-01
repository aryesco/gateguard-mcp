"use client";

import dynamic from "next/dynamic";
import { useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import {
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  Code2,
  Download,
  FileCode2,
  FolderArchive,
  GitBranch,
  GitCompare,
  GitPullRequest,
  Loader2,
  MessageSquare,
  Play,
  RotateCcw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  Wand2,
  X,
} from "lucide-react";
import {
  createPatchedZipBlob,
  DEMO_WORKSPACE_FILES,
  extractZipToFiles,
  type GithubRepoContext,
  type WorkspaceFinding,
  type WorkspaceGrade,
  type WorkspacePatchResponse,
  type WorkspaceScanResponse,
} from "@/lib/workspaceClient";
import { useAiSettings } from "./AiSettingsProvider";

const MonacoCodePane = dynamic(
  () => import("./MonacoCodePane").then((mod) => mod.MonacoCodePane),
  {
    ssr: false,
    loading: () => (
      <div className="h-full w-full flex items-center justify-center gap-2 text-[13px] text-on-surface-variant bg-surface">
        <Loader2 size={16} className="animate-spin text-primary" />
        <span>Memuat Monaco Editor...</span>
      </div>
    ),
  }
);

interface PendingPatchReview {
  findingId: string;
  findingTitle: string;
  patch: WorkspacePatchResponse;
}

interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

const SEVERITY_PENALTY = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 2,
  info: 0,
} as const;

function recomputeClientScore(findings: WorkspaceFinding[]): {
  score: number;
  grade: WorkspaceGrade;
  summary: WorkspaceScanResponse["summary"];
} {
  const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: findings.length };
  let penalty = 0;
  for (const f of findings) {
    summary[f.severity] += 1;
    penalty += SEVERITY_PENALTY[f.severity];
  }
  const score = Math.max(0, 100 - penalty);
  const grade: WorkspaceGrade =
    score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
  return { score, grade, summary };
}

function isSafeHttpsUrl(raw: string): boolean {
  try {
    return new URL(raw).protocol === "https:";
  } catch {
    return false;
  }
}

function severityPillClass(sev: string): string {
  if (sev === "critical" || sev === "high") {
    return "bg-error-container text-on-error-container";
  }
  if (sev === "medium") {
    return "bg-warning-container text-on-warning-container";
  }
  return "bg-surface-container-high text-on-surface-variant";
}

function gradeBadgeClass(grade: string): string {
  if (grade === "A" || grade === "B") {
    return "bg-success-container text-on-success-container";
  }
  if (grade === "C") {
    return "bg-warning-container text-on-warning-container";
  }
  return "bg-error-container text-on-error-container";
}

export function WorkspaceWorkbenchView() {
  const { settings, providerMeta, isConfigured, openModal, getRequestConfig } =
    useAiSettings();

  // Workspace file state (100% browser memory)
  const [rootLabel, setRootLabel] = useState("demo-vulnerable-shop");
  const [files, setFiles] = useState<Record<string, string>>(() => ({
    ...DEMO_WORKSPACE_FILES,
  }));
  const [originalFiles, setOriginalFiles] = useState<Record<string, string>>(() => ({
    ...DEMO_WORKSPACE_FILES,
  }));
  const [activeFile, setActiveFile] = useState<string>("src/config/payments.ts");
  const [fileQuery, setFileQuery] = useState("");
  const [focusLine, setFocusLine] = useState<number | null>(null);
  const [focusNonce, setFocusNonce] = useState(0);
  const [editorMode, setEditorMode] = useState<"editor" | "diff">("editor");

  // Import state (GitHub / ZIP)
  const [githubContext, setGithubContext] = useState<GithubRepoContext | null>(null);
  const [importPanelOpen, setImportPanelOpen] = useState(false);
  const [ghUrlInput, setGhUrlInput] = useState("");
  const [ghBranchInput, setGhBranchInput] = useState("");
  const [ghTokenInput, setGhTokenInput] = useState("");
  const [importing, setImporting] = useState(false);
  const zipInputRef = useRef<HTMLInputElement | null>(null);

  // Audit options & results
  const [includeDeps, setIncludeDeps] = useState(true);
  const [includeAiTriage, setIncludeAiTriage] = useState(true);
  const [includeSemantic, setIncludeSemantic] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<WorkspaceScanResponse | null>(null);

  // Patching & Diff review
  const [patchingFindingId, setPatchingFindingId] = useState<string | null>(null);
  const [pendingPatch, setPendingPatch] = useState<PendingPatchReview | null>(null);

  // Right panel tabs & AI Chat
  const [rightTab, setRightTab] = useState<"findings" | "chat">("findings");
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);
  const [chatInput, setChatInput] = useState("");
  const [chatLoading, setChatLoading] = useState(false);

  // PR Modal
  const [prModalOpen, setPrModalOpen] = useState(false);
  const [prTitle, setPrTitle] = useState("fix(security): apply GateGuard AI security patches");
  const [prCreating, setPrCreating] = useState(false);
  const [prResult, setPrResult] = useState<{ url: string; number: number; branch: string } | null>(
    null
  );

  // Status banner
  const [statusNotice, setStatusNotice] = useState<{
    type: "info" | "success" | "error";
    text: string;
  } | null>(null);

  // Epoch & AbortController guards untuk mencegah stale response lintas workspace
  const workspaceEpochRef = useRef(0);
  const scanAbortRef = useRef<AbortController | null>(null);
  const patchAbortRef = useRef<AbortController | null>(null);
  const importAbortRef = useRef<AbortController | null>(null);
  const chatAbortRef = useRef<AbortController | null>(null);

  const abortAllWorkspaceRequests = () => {
    scanAbortRef.current?.abort();
    scanAbortRef.current = null;
    patchAbortRef.current?.abort();
    patchAbortRef.current = null;
    chatAbortRef.current?.abort();
    chatAbortRef.current = null;
    setScanning(false);
    setPatchingFindingId(null);
    setChatLoading(false);
  };

  useEffect(() => {
    return () => {
      scanAbortRef.current?.abort();
      patchAbortRef.current?.abort();
      importAbortRef.current?.abort();
      chatAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!prModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setPrModalOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [prModalOpen]);

  const fileList = useMemo(() => {
    const q = fileQuery.trim().toLowerCase();
    return Object.keys(files)
      .sort((a, b) => a.localeCompare(b))
      .filter((p) => !q || p.toLowerCase().includes(q));
  }, [files, fileQuery]);

  const modifiedPaths = useMemo(() => {
    const changed: string[] = [];
    for (const [p, content] of Object.entries(files)) {
      if (originalFiles[p] !== content) {
        changed.push(p);
      }
    }
    return changed.sort((a, b) => a.localeCompare(b));
  }, [files, originalFiles]);

  const findingsByFile = useMemo(() => {
    const map = new Map<string, WorkspaceFinding[]>();
    for (const f of scanResult?.findings ?? []) {
      const target = f.location?.file;
      if (!target) continue;
      const list = map.get(target) ?? [];
      list.push(f);
      map.set(target, list);
    }
    return map;
  }, [scanResult]);

  const activeContent = files[activeFile] ?? "";
  const isActiveModified = originalFiles[activeFile] !== activeContent;
  const activePendingDiff =
    pendingPatch && pendingPatch.patch.filePath === activeFile ? pendingPatch : null;

  const loadWorkspaceFiles = (
    nextFiles: Record<string, string>,
    nextLabel: string,
    ghMeta: GithubRepoContext | null
  ) => {
    workspaceEpochRef.current += 1;
    abortAllWorkspaceRequests();

    const sorted = Object.keys(nextFiles).sort((a, b) => a.localeCompare(b));
    setFiles(nextFiles);
    setOriginalFiles({ ...nextFiles });
    setRootLabel(nextLabel);
    setGithubContext(ghMeta);
    if (!ghMeta) {
      // Hapus GitHub PAT dari state bila beralih ke workspace non-GitHub
      setGhTokenInput("");
    }
    setActiveFile(sorted[0] ?? "");
    setScanResult(null);
    setPendingPatch(null);
    setChatMessages([]);
    setEditorMode("editor");
    setFocusLine(null);
    setPrResult(null);
    setPrModalOpen(false);
  };

  const handleLoadDemo = () => {
    importAbortRef.current?.abort();
    importAbortRef.current = null;
    setImporting(false);
    loadWorkspaceFiles({ ...DEMO_WORKSPACE_FILES }, "demo-vulnerable-shop", null);
    setImportPanelOpen(false);
    setStatusNotice({
      type: "info",
      text: "Demo Vulnerable App dimuat (4 file). Klik 'Run Security Audit' untuk memindai.",
    });
  };

  const handleZipChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;

    importAbortRef.current?.abort();
    importAbortRef.current = null;
    setImporting(true);
    setStatusNotice(null);
    try {
      const { files: extracted, skippedCount } = await extractZipToFiles(file);
      const label = file.name.replace(/\.zip$/i, "") || "zip-workspace";
      loadWorkspaceFiles(extracted, `zip:${label}`, null);
      setImportPanelOpen(false);
      setStatusNotice({
        type: "success",
        text: `Berhasil memuat ${Object.keys(extracted).length} file dari ${file.name} langsung di browser${skippedCount > 0 ? ` (${skippedCount} file biner/ignored dilewati)` : ""}.`,
      });
    } catch (err) {
      setStatusNotice({
        type: "error",
        text: err instanceof Error ? err.message : "Gagal mengekstrak file ZIP.",
      });
    } finally {
      setImporting(false);
    }
  };

  const handleImportGithub = async (e: FormEvent) => {
    e.preventDefault();
    if (!ghUrlInput.trim()) return;

    importAbortRef.current?.abort();
    const controller = new AbortController();
    importAbortRef.current = controller;

    setImporting(true);
    setStatusNotice(null);
    try {
      const res = await fetch("/api/workspace/github", {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          action: "import",
          repoUrl: ghUrlInput.trim(),
          branch: ghBranchInput.trim() || undefined,
          token: ghTokenInput.trim() || undefined,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        owner?: string;
        repo?: string;
        fullName?: string;
        branch?: string;
        isPrivate?: boolean;
        files?: Record<string, string>;
        importedCount?: number;
        skippedCount?: number;
        error?: string;
      };
      if (controller.signal.aborted) return;
      if (!res.ok || !data.files || Object.keys(data.files).length === 0) {
        throw new Error(data.error ?? `Gagal mengimpor repositori GitHub (HTTP ${res.status}).`);
      }

      loadWorkspaceFiles(data.files, `github:${data.fullName ?? ghUrlInput.trim()}`, {
        owner: data.owner ?? "",
        repo: data.repo ?? "",
        fullName: data.fullName ?? "",
        branch: data.branch ?? "main",
        isPrivate: Boolean(data.isPrivate),
      });
      setImportPanelOpen(false);
      setStatusNotice({
        type: "success",
        text: `Berhasil mengimpor ${data.importedCount ?? Object.keys(data.files).length} file dari ${data.fullName} (branch ${data.branch}).`,
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (controller.signal.aborted) return;
      setStatusNotice({
        type: "error",
        text: err instanceof Error ? err.message : "Import GitHub gagal.",
      });
    } finally {
      if (importAbortRef.current === controller) {
        importAbortRef.current = null;
        setImporting(false);
      }
    }
  };

  const handleRunScan = async () => {
    if (Object.keys(files).length === 0) return;

    const aiConfig = getRequestConfig();
    if (includeSemantic && !aiConfig) {
      openModal();
      setStatusNotice({
        type: "info",
        text: "Aktifkan AI Brain (BYOK) terlebih dahulu untuk menjalankan AI Semantic Audit.",
      });
      return;
    }

    scanAbortRef.current?.abort();
    const controller = new AbortController();
    scanAbortRef.current = controller;
    const epoch = workspaceEpochRef.current;

    setScanning(true);
    setStatusNotice(null);
    try {
      const res = await fetch("/api/workspace/scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          rootLabel,
          files,
          includeDependencies: includeDeps,
          includeAiTriage: Boolean(aiConfig) && includeAiTriage,
          includeSemanticAudit: Boolean(aiConfig) && includeSemantic,
          language: settings.language,
          aiConfig: aiConfig ?? null,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as WorkspaceScanResponse & {
        error?: string;
      };
      if (controller.signal.aborted || workspaceEpochRef.current !== epoch) return;
      if (!res.ok || !Array.isArray(data.findings)) {
        throw new Error(data.error ?? `Pemindaian gagal dijalankan (HTTP ${res.status}).`);
      }

      setScanResult(data);
      setRightTab("findings");
      setStatusNotice({
        type: data.findings.length === 0 ? "success" : "info",
        text:
          data.findings.length === 0
            ? `Audit selesai ? Skor ${data.score}/100 (Grade ${data.grade}). Tidak ada temuan tersisa.`
            : `Audit selesai ? Skor ${data.score}/100 (Grade ${data.grade}), ditemukan ${data.findings.length} temuan${data.filteredFalsePositiveIds.length > 0 ? ` (${data.filteredFalsePositiveIds.length} false positive disaring AI)` : ""}.`,
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (controller.signal.aborted || workspaceEpochRef.current !== epoch) return;
      setStatusNotice({
        type: "error",
        text: err instanceof Error ? err.message : "Pemindaian gagal.",
      });
    } finally {
      if (scanAbortRef.current === controller) {
        scanAbortRef.current = null;
        setScanning(false);
      }
    }
  };

  const handleRequestAiPatch = async (finding: WorkspaceFinding) => {
    const aiConfig = getRequestConfig();
    if (!aiConfig) {
      openModal();
      return;
    }
    if (!finding.location?.file) return;

    patchAbortRef.current?.abort();
    const controller = new AbortController();
    patchAbortRef.current = controller;
    const epoch = workspaceEpochRef.current;

    setPatchingFindingId(finding.id);
    setStatusNotice(null);
    try {
      const res = await fetch("/api/workspace/patch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          rootLabel,
          files,
          finding,
          aiConfig,
          verifyRescan: true,
          language: settings.language,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as WorkspacePatchResponse & {
        error?: string;
      };
      if (controller.signal.aborted || workspaceEpochRef.current !== epoch) return;
      if (!res.ok) {
        throw new Error(data.error ?? `AI gagal membuat patch (HTTP ${res.status}).`);
      }
      if (data.status === "rejected") {
        throw new Error(
          data.patchResult?.reason ?? "Proposal patch AI ditolak oleh verifikator."
        );
      }

      setActiveFile(data.filePath);
      setPendingPatch({
        findingId: finding.id,
        findingTitle: finding.title,
        patch: data,
      });
      setEditorMode("diff");
      setStatusNotice({
        type: "success",
        text: `Patch AI siap ditinjau di Diff Viewer (${data.attempts}x percobaan${data.verifiedClean ? ", terverifikasi bersih saat re-scan" : ""}).`,
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (controller.signal.aborted || workspaceEpochRef.current !== epoch) return;
      setStatusNotice({
        type: "error",
        text: err instanceof Error ? err.message : "Gagal membuat patch AI.",
      });
    } finally {
      if (patchAbortRef.current === controller) {
        patchAbortRef.current = null;
        setPatchingFindingId(null);
      }
    }
  };

  const handleAcceptPatch = () => {
    if (!pendingPatch) return;
    const { filePath, modifiedContent } = pendingPatch.patch;
    const patchedFindingId = pendingPatch.findingId;
    setFiles((prev) => ({ ...prev, [filePath]: modifiedContent }));
    setScanResult((prev) => {
      if (!prev) return prev;
      const remaining = prev.findings.filter((f) => f.id !== patchedFindingId);
      const recomputed = recomputeClientScore(remaining);
      return {
        ...prev,
        findings: remaining,
        score: recomputed.score,
        grade: recomputed.grade,
        summary: recomputed.summary,
      };
    });
    setPendingPatch(null);
    setEditorMode("editor");
    setStatusNotice({
      type: "success",
      text: `Patch diterapkan ke "${filePath}". Jalankan Run Security Audit ulang untuk verifikasi penuh atau ekspor ZIP / GitHub PR.`,
    });
  };

  const handleRejectPatch = () => {
    setPendingPatch(null);
    setEditorMode("editor");
  };

  const handleRevertActiveFile = () => {
    if (!Object.prototype.hasOwnProperty.call(originalFiles, activeFile)) return;
    setFiles((prev) => ({ ...prev, [activeFile]: originalFiles[activeFile] }));
    if (pendingPatch && pendingPatch.patch.filePath === activeFile) {
      setPendingPatch(null);
    }
    setEditorMode("editor");
    setStatusNotice({
      type: "info",
      text: `Perubahan pada "${activeFile}" dikembalikan ke versi awal.`,
    });
  };

  const handleDownloadZip = () => {
    if (Object.keys(files).length === 0) return;
    const blob = createPatchedZipBlob(files);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const safeName = rootLabel.replace(/[^a-zA-Z0-9._-]/g, "_");
    a.href = url;
    a.download = `${safeName}-patched.zip`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleCreateGithubPr = async (e: FormEvent) => {
    e.preventDefault();
    if (!githubContext || modifiedPaths.length === 0) return;

    setPrCreating(true);
    setPrResult(null);
    setStatusNotice(null);
    try {
      const res = await fetch("/api/workspace/github", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          action: "create_pr",
          owner: githubContext.owner,
          repo: githubContext.repo,
          baseBranch: githubContext.branch,
          token: ghTokenInput.trim(),
          prTitle: prTitle.trim(),
          changes: modifiedPaths.map((p) => ({ path: p, content: files[p] ?? "" })),
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        prUrl?: string;
        prNumber?: number;
        branchName?: string;
        error?: string;
      };
      if (!res.ok || !data.prUrl) {
        throw new Error(data.error ?? `Gagal membuat Pull Request di GitHub (HTTP ${res.status}).`);
      }

      setPrResult({
        url: data.prUrl,
        number: data.prNumber ?? 0,
        branch: data.branchName ?? "",
      });
      // Kosongkan PAT dari memori setelah PR berhasil dibuat
      setGhTokenInput("");
      setStatusNotice({
        type: "success",
        text: `Pull Request #${data.prNumber} berhasil dibuat di branch ${data.branchName}.`,
      });
    } catch (err) {
      setStatusNotice({
        type: "error",
        text: err instanceof Error ? err.message : "Gagal membuat GitHub PR.",
      });
    } finally {
      setPrCreating(false);
    }
  };

  const handleSendChat = async (promptOverride?: string) => {
    const prompt = (promptOverride ?? chatInput).trim();
    if (!prompt) return;

    const aiConfig = getRequestConfig();
    if (!aiConfig) {
      openModal();
      return;
    }

    chatAbortRef.current?.abort();
    const controller = new AbortController();
    chatAbortRef.current = controller;
    const epoch = workspaceEpochRef.current;

    setChatMessages((prev) => [...prev, { role: "user", content: prompt }]);
    if (!promptOverride) setChatInput("");
    setChatLoading(true);

    try {
      const summaryText = scanResult
        ? scanResult.findings
            .slice(0, 15)
            .map(
              (f) =>
                `- [${f.severity.toUpperCase()}] ${f.ruleId} (${f.location?.file ?? "global"}:${f.location?.lineStart ?? "-"}) ${f.title}`
            )
            .join("\n")
        : "Belum ada hasil audit.";

      const res = await fetch("/api/ai/analyze", {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          mode: "chat",
          aiConfig,
          language: settings.language,
          prompt,
          activeFilePath: activeFile,
          activeFileContent: activeContent,
          findingsSummary: summaryText,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { reply?: string; error?: string };
      if (controller.signal.aborted || workspaceEpochRef.current !== epoch) return;
      if (!res.ok || !data.reply) {
        throw new Error(data.error ?? `AI gagal menjawab (HTTP ${res.status}).`);
      }
      setChatMessages((prev) => [...prev, { role: "assistant", content: data.reply! }]);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (controller.signal.aborted || workspaceEpochRef.current !== epoch) return;
      setChatMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: `Error: ${err instanceof Error ? err.message : "Gagal menghubungi AI."}`,
        },
      ]);
    } finally {
      if (chatAbortRef.current === controller) {
        chatAbortRef.current = null;
        setChatLoading(false);
      }
    }
  };

  return (
    <div className="flex flex-col gap-3">
      {/* Hidden ZIP input */}
      <input
        ref={zipInputRef}
        type="file"
        accept=".zip,application/zip"
        onChange={handleZipChange}
        className="hidden"
      />

      {/* Top Workbench Toolbar */}
      <section className="rounded-[10px] bg-surface-container border border-outline-variant p-3 flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          {/* Workspace Source Info */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex items-center gap-2 px-2.5 py-1.5 rounded-[6px] bg-surface border border-outline-variant text-[12px]">
              <Code2 size={14} className="text-primary" aria-hidden="true" />
              <span className="font-mono font-semibold text-on-surface truncate max-w-[220px]">
                {rootLabel}
              </span>
              <span className="text-on-surface-variant">
                ({Object.keys(files).length} file)
              </span>
            </div>

            <button
              type="button"
              onClick={() => setImportPanelOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[6px] border border-outline-variant bg-surface text-on-surface text-[12px] font-medium hover:bg-surface-container-high cursor-pointer"
            >
              <GitBranch size={13} className="text-primary" aria-hidden="true" />
              <span>Import GitHub / ZIP</span>
            </button>

            <button
              type="button"
              onClick={() => zipInputRef.current?.click()}
              disabled={importing}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[6px] border border-outline-variant bg-surface text-on-surface text-[12px] font-medium hover:bg-surface-container-high cursor-pointer"
            >
              <Upload size={13} aria-hidden="true" />
              <span>Upload ZIP</span>
            </button>

            <button
              type="button"
              onClick={handleLoadDemo}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[6px] border border-outline-variant bg-surface text-on-surface-variant hover:text-on-surface text-[12px] font-medium hover:bg-surface-container-high cursor-pointer"
            >
              <FolderArchive size={13} aria-hidden="true" />
              <span>Demo App</span>
            </button>
          </div>

          {/* Audit & Export Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-1.5 text-[11px] text-on-surface-variant cursor-pointer select-none">
              <input
                type="checkbox"
                checked={includeDeps}
                onChange={(e) => setIncludeDeps(e.target.checked)}
                className="accent-primary"
              />
              <span>CVE Deps</span>
            </label>

            <label
              className="inline-flex items-center gap-1.5 text-[11px] text-on-surface-variant cursor-pointer select-none"
              title="Saring false positive dengan AI (membutuhkan BYOK)"
            >
              <input
                type="checkbox"
                checked={includeAiTriage}
                onChange={(e) => setIncludeAiTriage(e.target.checked)}
                className="accent-primary"
              />
              <span>AI Triage</span>
            </label>

            <label
              className="inline-flex items-center gap-1.5 text-[11px] text-on-surface-variant cursor-pointer select-none"
              title="Audit logika bisnis white-box (IDOR, missing auth, race condition)"
            >
              <input
                type="checkbox"
                checked={includeSemantic}
                onChange={(e) => setIncludeSemantic(e.target.checked)}
                className="accent-primary"
              />
              <span>AI Semantic</span>
            </label>

            <button
              type="button"
              disabled={scanning || Object.keys(files).length === 0}
              onClick={handleRunScan}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-[6px] bg-primary text-on-primary text-[12px] font-semibold hover:opacity-90 disabled:opacity-60 cursor-pointer"
            >
              {scanning ? (
                <Loader2 size={14} className="animate-spin" aria-hidden="true" />
              ) : (
                <Play size={13} aria-hidden="true" />
              )}
              <span>{scanning ? "Auditing..." : "Run Security Audit"}</span>
            </button>

            <button
              type="button"
              disabled={Object.keys(files).length === 0}
              onClick={handleDownloadZip}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[6px] border border-outline-variant bg-surface text-on-surface text-[12px] font-medium hover:bg-surface-container-high disabled:opacity-50 cursor-pointer"
            >
              <Download size={13} aria-hidden="true" />
              <span>
                ZIP{modifiedPaths.length > 0 ? ` (${modifiedPaths.length}M)` : ""}
              </span>
            </button>

            {githubContext && (
              <button
                type="button"
                disabled={modifiedPaths.length === 0}
                onClick={() => {
                  setPrResult(null);
                  setPrModalOpen(true);
                }}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[6px] border border-outline-variant bg-surface text-on-surface text-[12px] font-medium hover:bg-surface-container-high disabled:opacity-50 cursor-pointer"
              >
                <GitPullRequest size={13} className="text-primary" aria-hidden="true" />
                <span>Create PR ({modifiedPaths.length})</span>
              </button>
            )}
          </div>
        </div>

        {/* Collapsible GitHub Import Form */}
        {importPanelOpen && (
          <form
            onSubmit={handleImportGithub}
            className="pt-3 border-t border-outline-variant grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end"
          >
            <div className="md:col-span-5 flex flex-col gap-1">
              <label className="text-[11px] font-medium text-on-surface-variant">
                GitHub Repository URL atau owner/repo
              </label>
              <input
                type="text"
                required
                value={ghUrlInput}
                onChange={(e) => setGhUrlInput(e.target.value)}
                placeholder="https://github.com/aryesco/gateguard-mcp"
                className="px-3 py-1.5 rounded-[6px] bg-surface border border-outline-variant text-[12px] font-mono text-on-surface focus:outline-none focus:border-primary"
              />
            </div>

            <div className="md:col-span-2 flex flex-col gap-1">
              <label className="text-[11px] font-medium text-on-surface-variant">
                Branch (opsional)
              </label>
              <input
                type="text"
                value={ghBranchInput}
                onChange={(e) => setGhBranchInput(e.target.value)}
                placeholder="main"
                className="px-3 py-1.5 rounded-[6px] bg-surface border border-outline-variant text-[12px] font-mono text-on-surface focus:outline-none focus:border-primary"
              />
            </div>

            <div className="md:col-span-3 flex flex-col gap-1">
              <label className="text-[11px] font-medium text-on-surface-variant">
                GitHub PAT (opsional / repo privat)
              </label>
              <input
                type="password"
                autoComplete="off"
                value={ghTokenInput}
                onChange={(e) => setGhTokenInput(e.target.value)}
                placeholder="github_pat_..."
                className="px-3 py-1.5 rounded-[6px] bg-surface border border-outline-variant text-[12px] font-mono text-on-surface focus:outline-none focus:border-primary"
              />
            </div>

            <div className="md:col-span-2 flex items-center gap-2">
              <button
                type="submit"
                disabled={importing}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-primary text-on-primary text-[12px] font-medium hover:opacity-90 disabled:opacity-60 cursor-pointer"
              >
                {importing ? <Loader2 size={13} className="animate-spin" /> : <GitBranch size={13} />}
                <span>{importing ? "Loading..." : "Import"}</span>
              </button>
              <button
                type="button"
                onClick={() => setImportPanelOpen(false)}
                aria-label="Tutup panel import"
                className="p-1.5 rounded-[6px] border border-outline-variant text-on-surface-variant hover:text-on-surface cursor-pointer"
              >
                <X size={14} />
              </button>
            </div>
          </form>
        )}

        {/* Status Notice */}
        {statusNotice && (
          <div
            className={`rounded-[8px] px-3 py-2 text-[12px] flex items-center justify-between gap-2 border border-outline-variant ${
              statusNotice.type === "error"
                ? "bg-error-container text-on-error-container"
                : statusNotice.type === "success"
                  ? "bg-success-container text-on-success-container"
                  : "bg-surface text-on-surface"
            }`}
          >
            <div className="flex items-center gap-2">
              {statusNotice.type === "error" ? (
                <AlertTriangle size={14} className="shrink-0" />
              ) : statusNotice.type === "success" ? (
                <CheckCircle2 size={14} className="shrink-0" />
              ) : (
                <Sparkles size={14} className="shrink-0 text-primary" />
              )}
              <span>{statusNotice.text}</span>
            </div>
            <button
              type="button"
              onClick={() => setStatusNotice(null)}
              className="opacity-70 hover:opacity-100 cursor-pointer"
              aria-label="Dismiss notice"
            >
              <X size={13} />
            </button>
          </div>
        )}
      </section>

      {/* Main 3-Column IDE Workbench */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-3 min-h-[640px] lg:h-[calc(100vh-200px)]">
        {/* Column 1: File Explorer */}
        <aside className="lg:col-span-2 rounded-[10px] bg-surface-container border border-outline-variant flex flex-col overflow-hidden min-h-[220px]">
          <div className="p-2.5 border-b border-outline-variant flex flex-col gap-2">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-variant">
                Explorer
              </span>
              <span className="font-mono text-[11px] text-on-surface-variant">
                {fileList.length}
              </span>
            </div>
            <div className="relative">
              <Search
                size={12}
                className="absolute left-2.5 top-1/2 -translate-y-1/2 text-on-surface-variant"
                aria-hidden="true"
              />
              <input
                type="text"
                value={fileQuery}
                onChange={(e) => setFileQuery(e.target.value)}
                placeholder="Filter file..."
                className="w-full pl-7 pr-2 py-1 rounded-[5px] bg-surface border border-outline-variant text-[11px] text-on-surface focus:outline-none focus:border-primary"
              />
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-1.5 flex flex-col gap-0.5">
            {fileList.map((filePath) => {
              const selected = filePath === activeFile;
              const modified = originalFiles[filePath] !== files[filePath];
              const fileFindings = findingsByFile.get(filePath)?.length ?? 0;

              return (
                <button
                  key={filePath}
                  type="button"
                  onClick={() => {
                    setActiveFile(filePath);
                    setFocusLine(null);
                    if (pendingPatch && pendingPatch.patch.filePath !== filePath) {
                      setEditorMode("editor");
                    }
                  }}
                  title={filePath}
                  className={`w-full px-2 py-1.5 rounded-[6px] text-left flex items-center justify-between gap-1.5 text-[12px] transition-colors cursor-pointer ${
                    selected
                      ? "bg-primary-container/50 text-on-surface font-medium"
                      : "text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high"
                  }`}
                >
                  <span className="flex items-center gap-1.5 min-w-0">
                    <FileCode2 size={13} className="shrink-0 opacity-80" aria-hidden="true" />
                    <span className="font-mono text-[11px] truncate">{filePath}</span>
                  </span>
                  <span className="flex items-center gap-1 shrink-0">
                    {modified && (
                      <span
                        title="Modified"
                        className="font-mono text-[10px] font-bold text-amber-500"
                      >
                        M
                      </span>
                    )}
                    {fileFindings > 0 && (
                      <span className="px-1.5 py-0.2 rounded-full bg-error-container text-on-error-container font-mono text-[10px] font-semibold">
                        {fileFindings}
                      </span>
                    )}
                  </span>
                </button>
              );
            })}
          </div>
        </aside>

        {/* Column 2: Monaco Editor & Side-by-Side Diff Viewer */}
        <div className="lg:col-span-6 rounded-[10px] bg-surface-container border border-outline-variant flex flex-col overflow-hidden min-h-[420px]">
          {/* Editor Tab Bar */}
          <div className="px-3 py-2 border-b border-outline-variant flex flex-wrap items-center justify-between gap-2 bg-surface">
            <div className="flex items-center gap-2 min-w-0">
              <span className="font-mono text-[12px] font-medium text-on-surface truncate">
                {activeFile || "No file selected"}
              </span>
              {isActiveModified && (
                <span className="px-1.5 py-0.5 rounded-[4px] bg-warning-container text-on-warning-container font-mono text-[10px] font-semibold">
                  MODIFIED
                </span>
              )}
              {activePendingDiff && (
                <span className="px-1.5 py-0.5 rounded-[4px] bg-primary-container text-on-primary-container font-mono text-[10px] font-semibold">
                  AI PATCH PREVIEW
                </span>
              )}
            </div>

            <div className="flex items-center gap-1.5">
              {(isActiveModified || activePendingDiff) && (
                <button
                  type="button"
                  onClick={() => setEditorMode((m) => (m === "editor" ? "diff" : "editor"))}
                  className={`inline-flex items-center gap-1 px-2 py-1 rounded-[5px] border text-[11px] font-medium cursor-pointer ${
                    editorMode === "diff"
                      ? "border-primary bg-primary-container/40 text-on-surface"
                      : "border-outline-variant bg-surface-container text-on-surface-variant hover:text-on-surface"
                  }`}
                >
                  <GitCompare size={12} aria-hidden="true" />
                  <span>{editorMode === "diff" ? "Code Editor" : "Diff View"}</span>
                </button>
              )}

              {isActiveModified && !activePendingDiff && (
                <button
                  type="button"
                  onClick={handleRevertActiveFile}
                  title="Kembalikan file ke versi awal"
                  className="inline-flex items-center gap-1 px-2 py-1 rounded-[5px] border border-outline-variant bg-surface-container text-on-surface-variant hover:text-on-surface text-[11px] cursor-pointer"
                >
                  <RotateCcw size={12} aria-hidden="true" />
                  <span>Revert</span>
                </button>
              )}
            </div>
          </div>

          {/* Pending AI Patch Approval Banner */}
          {activePendingDiff && (
            <div className="px-3.5 py-2.5 border-b border-outline-variant bg-primary-container/25 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="flex flex-col gap-0.5 min-w-0">
                <div className="flex items-center gap-2 text-[12px] font-semibold text-on-surface">
                  <Wand2 size={13} className="text-primary shrink-0" />
                  <span className="truncate">Review AI Patch: {activePendingDiff.findingTitle}</span>
                  {activePendingDiff.patch.verifiedClean && (
                    <span className="px-1.5 py-0.5 rounded-[4px] bg-success-container text-on-success-container font-mono text-[10px]">
                      Verified Clean
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-on-surface-variant">
                  {activePendingDiff.patch.explanation}
                </p>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={handleAcceptPatch}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[5px] bg-primary text-on-primary text-[11px] font-semibold hover:opacity-90 cursor-pointer"
                >
                  <Check size={12} />
                  <span>Apply Patch</span>
                </button>
                <button
                  type="button"
                  onClick={handleRejectPatch}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[5px] border border-outline-variant bg-surface text-on-surface text-[11px] font-medium hover:bg-surface-container-high cursor-pointer"
                >
                  <X size={12} />
                  <span>Reject</span>
                </button>
              </div>
            </div>
          )}

          {/* Monaco Viewport */}
          <div className="flex-1 min-h-0">
            {activeFile ? (
              <MonacoCodePane
                mode={editorMode}
                filePath={activeFile}
                value={activeContent}
                diffOriginal={
                  activePendingDiff
                    ? activePendingDiff.patch.originalContent
                    : originalFiles[activeFile] ?? activeContent
                }
                diffModified={
                  activePendingDiff ? activePendingDiff.patch.modifiedContent : activeContent
                }
                findings={scanResult?.findings ?? []}
                focusLine={focusLine}
                focusNonce={focusNonce}
                onChange={(nextVal) => {
                  setFiles((prev) => ({
                    ...prev,
                    [activeFile]: nextVal,
                  }));
                  if (pendingPatch && pendingPatch.patch.filePath === activeFile) {
                    setPendingPatch(null);
                  }
                }}
              />
            ) : (
              <div className="h-full flex items-center justify-center text-[13px] text-on-surface-variant">
                Pilih file di Explorer untuk mulai mengedit.
              </div>
            )}
          </div>
        </div>

        {/* Column 3: Security Findings & AI Assistant */}
        <aside className="lg:col-span-4 rounded-[10px] bg-surface-container border border-outline-variant flex flex-col overflow-hidden min-h-[360px]">
          {/* Right Panel Tabs */}
          <div className="grid grid-cols-2 border-b border-outline-variant bg-surface">
            <button
              type="button"
              onClick={() => setRightTab("findings")}
              className={`py-2.5 px-3 text-[12px] font-medium inline-flex items-center justify-center gap-1.5 border-b-2 cursor-pointer ${
                rightTab === "findings"
                  ? "border-primary text-on-surface"
                  : "border-transparent text-on-surface-variant hover:text-on-surface"
              }`}
            >
              <ShieldAlert size={14} aria-hidden="true" />
              <span>Findings ({scanResult?.findings.length ?? 0})</span>
            </button>
            <button
              type="button"
              onClick={() => setRightTab("chat")}
              className={`py-2.5 px-3 text-[12px] font-medium inline-flex items-center justify-center gap-1.5 border-b-2 cursor-pointer ${
                rightTab === "chat"
                  ? "border-primary text-on-surface"
                  : "border-transparent text-on-surface-variant hover:text-on-surface"
              }`}
            >
              <MessageSquare size={14} aria-hidden="true" />
              <span>AI Assistant</span>
            </button>
          </div>

          {rightTab === "findings" ? (
            <div className="flex-1 overflow-y-auto p-3 flex flex-col gap-3">
              {!scanResult ? (
                <div className="h-full flex flex-col items-center justify-center text-center gap-3 py-8 px-4">
                  <div className="w-10 h-10 rounded-[8px] bg-primary-container text-on-primary-container flex items-center justify-center">
                    <ShieldCheck size={20} />
                  </div>
                  <div className="flex flex-col gap-1">
                    <p className="text-[13px] font-semibold text-on-surface">
                      Siap Memindai Workspace
                    </p>
                    <p className="text-[12px] text-on-surface-variant">
                      Klik <strong>Run Security Audit</strong> untuk memeriksa secret, pola SAST,
                      CVE dependensi, dan audit semantik AI.
                    </p>
                  </div>
                </div>
              ) : (
                <>
                  {/* Score Summary Strip */}
                  <div className="rounded-[8px] bg-surface border border-outline-variant p-3 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span
                        className={`w-9 h-9 rounded-[8px] font-mono text-[16px] font-bold flex items-center justify-center ${gradeBadgeClass(
                          scanResult.grade
                        )}`}
                      >
                        {scanResult.grade}
                      </span>
                      <div>
                        <div className="text-[13px] font-semibold text-on-surface">
                          Score: {scanResult.score} / 100
                        </div>
                        <div className="font-mono text-[11px] text-on-surface-variant">
                          C:{scanResult.summary.critical} &middot; H:{scanResult.summary.high}{" "}
                          &middot; M:{scanResult.summary.medium} &middot; L:{scanResult.summary.low}
                        </div>
                      </div>
                    </div>
                    {scanResult.filteredFalsePositiveIds.length > 0 && (
                      <span className="px-2 py-0.5 rounded-[4px] bg-primary-container/40 text-on-surface font-mono text-[10px]">
                        -{scanResult.filteredFalsePositiveIds.length} FP
                      </span>
                    )}
                  </div>

                  {scanResult.triage?.executiveSummary && (
                    <div className="rounded-[8px] bg-surface border border-outline-variant p-2.5 text-[11px] text-on-surface-variant">
                      <span className="font-semibold text-on-surface">AI Triage: </span>
                      {scanResult.triage.executiveSummary}
                    </div>
                  )}

                  {scanResult.semanticAudit?.summary && (
                    <div className="rounded-[8px] bg-surface border border-outline-variant p-2.5 text-[11px] text-on-surface-variant">
                      <span className="font-semibold text-on-surface">AI Semantic Audit: </span>
                      {scanResult.semanticAudit.summary}
                    </div>
                  )}

                  {scanResult.findings.length === 0 ? (
                    <div className="rounded-[8px] bg-success-container text-on-success-container p-4 text-[12px] flex items-center gap-2">
                      <CheckCircle2 size={16} className="shrink-0" />
                      <span>Tidak ada temuan keamanan aktif di workspace ini.</span>
                    </div>
                  ) : (
                    <div className="flex flex-col gap-2">
                      {scanResult.findings.map((finding) => {
                        const isPatching = patchingFindingId === finding.id;
                        const fileTarget = finding.location?.file;
                        const hasFile = Boolean(
                          fileTarget && Object.prototype.hasOwnProperty.call(files, fileTarget)
                        );

                        return (
                          <article
                            key={finding.id}
                            className="rounded-[8px] bg-surface border border-outline-variant p-3 flex flex-col gap-2 hover:border-outline transition-colors"
                          >
                            <div className="flex items-start justify-between gap-2">
                              <button
                                type="button"
                                onClick={() => {
                                  if (fileTarget && hasFile) {
                                    setActiveFile(fileTarget);
                                    setEditorMode("editor");
                                    setFocusLine(finding.location?.lineStart ?? 1);
                                    setFocusNonce((n) => n + 1);
                                  }
                                }}
                                className="text-left flex-1 min-w-0 cursor-pointer"
                              >
                                <div className="flex flex-wrap items-center gap-1.5 mb-1">
                                  <span
                                    className={`px-1.5 py-0.5 rounded-[4px] font-mono text-[10px] font-semibold uppercase ${severityPillClass(
                                      finding.severity
                                    )}`}
                                  >
                                    {finding.severity}
                                  </span>
                                  <span className="font-mono text-[10px] text-on-surface-variant">
                                    {finding.ruleId}
                                  </span>
                                </div>
                                <h3 className="text-[12px] font-semibold text-on-surface leading-snug">
                                  {finding.title}
                                </h3>
                                {finding.location?.file && (
                                  <div className="font-mono text-[11px] text-primary mt-0.5 truncate">
                                    {finding.location.file}
                                    {finding.location.lineStart
                                      ? `:${finding.location.lineStart}`
                                      : ""}
                                  </div>
                                )}
                              </button>
                            </div>

                            <p className="text-[11px] text-on-surface-variant leading-relaxed">
                              {finding.description}
                            </p>

                            {finding.evidence && (
                              <code className="block px-2 py-1 rounded-[5px] bg-surface-container font-mono text-[10px] text-on-surface overflow-x-auto">
                                {finding.evidence}
                              </code>
                            )}

                            <div className="flex items-center justify-between gap-2 pt-1">
                              <span className="text-[10px] text-on-surface-variant truncate">
                                {finding.cweId ?? finding.category}
                              </span>

                              {finding.patchable && hasFile && (
                                <button
                                  type="button"
                                  disabled={isPatching || patchingFindingId !== null}
                                  onClick={() => handleRequestAiPatch(finding)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[5px] bg-primary text-on-primary text-[11px] font-medium hover:opacity-90 disabled:opacity-60 shrink-0 cursor-pointer"
                                >
                                  {isPatching ? (
                                    <Loader2 size={12} className="animate-spin" />
                                  ) : (
                                    <Wand2 size={12} />
                                  )}
                                  <span>
                                    {isPatching
                                      ? "Patching..."
                                      : isConfigured
                                        ? "Fix with AI"
                                        : "Setup AI to Fix"}
                                  </span>
                                </button>
                              )}
                            </div>
                          </article>
                        );
                      })}
                    </div>
                  )}
                </>
              )}
            </div>
          ) : (
            /* Tab 2: Context-Aware AI Security Assistant */
            <div className="flex-1 flex flex-col min-h-0">
              <div className="p-2.5 border-b border-outline-variant flex flex-wrap gap-1.5 bg-surface">
                {[
                  "Jelaskan risiko utama di file ini",
                  "Cek potensi IDOR atau missing auth",
                  "Buat checklist hardening produksi",
                ].map((quickPrompt) => (
                  <button
                    key={quickPrompt}
                    type="button"
                    disabled={chatLoading}
                    onClick={() => handleSendChat(quickPrompt)}
                    className="px-2 py-1 rounded-[5px] border border-outline-variant bg-surface-container text-[11px] text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high cursor-pointer"
                  >
                    {quickPrompt}
                  </button>
                ))}
              </div>

              <div className="flex-1 overflow-y-auto p-3 flex flex-col gap-2.5">
                {chatMessages.length === 0 ? (
                  <div className="h-full flex flex-col items-center justify-center text-center gap-2 px-4 text-[12px] text-on-surface-variant">
                    <Bot size={22} className="text-primary" />
                    <p>
                      Tanyakan apa pun tentang <code className="font-mono">{activeFile}</code> atau
                      temuan audit. Secret otomatis disamarkan sebelum dikirim ke{" "}
                      <strong>{providerMeta.shortLabel}</strong>.
                    </p>
                  </div>
                ) : (
                  chatMessages.map((msg, idx) => (
                    <div
                      key={idx}
                      className={`rounded-[8px] px-3 py-2 text-[12px] whitespace-pre-wrap leading-relaxed ${
                        msg.role === "user"
                          ? "bg-primary-container/40 text-on-surface ml-6"
                          : "bg-surface border border-outline-variant text-on-surface mr-4"
                      }`}
                    >
                      {msg.content}
                    </div>
                  ))
                )}
                {chatLoading && (
                  <div className="inline-flex items-center gap-2 text-[12px] text-on-surface-variant px-2">
                    <Loader2 size={13} className="animate-spin text-primary" />
                    <span>Berpikir...</span>
                  </div>
                )}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleSendChat();
                }}
                className="p-2.5 border-t border-outline-variant bg-surface flex items-center gap-2"
              >
                <input
                  type="text"
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  placeholder={
                    isConfigured
                      ? `Tanya soal ${activeFile}...`
                      : "Konfigurasi AI Settings dulu..."
                  }
                  className="flex-1 px-3 py-1.5 rounded-[6px] bg-surface-container border border-outline-variant text-[12px] text-on-surface focus:outline-none focus:border-primary"
                />
                <button
                  type="submit"
                  disabled={chatLoading || !chatInput.trim()}
                  className="p-2 rounded-[6px] bg-primary text-on-primary hover:opacity-90 disabled:opacity-50 cursor-pointer"
                  aria-label="Kirim pertanyaan"
                >
                  <Send size={14} />
                </button>
              </form>
            </div>
          )}
        </aside>
      </section>

      {/* Create GitHub Pull Request Modal */}
      {prModalOpen && githubContext && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[2px] p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-pr-modal-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setPrModalOpen(false);
          }}
        >
          <form
            onSubmit={handleCreateGithubPr}
            className="w-full max-w-md rounded-[12px] bg-surface-container border border-outline-variant shadow-xl overflow-hidden"
          >
            <div className="px-5 py-3.5 border-b border-outline-variant flex items-center justify-between">
              <div className="flex items-center gap-2">
                <GitPullRequest size={16} className="text-primary" />
                <h2 id="create-pr-modal-title" className="text-[14px] font-semibold text-on-surface">
                  Create GitHub Pull Request
                </h2>
              </div>
              <button
                type="button"
                aria-label="Tutup modal Pull Request"
                onClick={() => setPrModalOpen(false)}
                className="p-1 text-on-surface-variant hover:text-on-surface cursor-pointer"
              >
                <X size={15} />
              </button>
            </div>

            <div className="p-5 flex flex-col gap-3">
              <div className="text-[12px] text-on-surface-variant">
                Target:{" "}
                <code className="font-mono text-on-surface">
                  {githubContext.fullName} ({githubContext.branch})
                </code>{" "}
                &mdash; {modifiedPaths.length} file diubah.
              </div>

              <div className="flex flex-col gap-1">
                <label className="text-[12px] font-medium text-on-surface">Judul PR</label>
                <input
                  type="text"
                  required
                  value={prTitle}
                  onChange={(e) => setPrTitle(e.target.value)}
                  className="px-3 py-1.5 rounded-[6px] bg-surface border border-outline-variant text-[12px] text-on-surface focus:outline-none focus:border-primary"
                />
              </div>

              <div className="flex flex-col gap-1">
                <label className="text-[12px] font-medium text-on-surface">
                  GitHub Personal Access Token (scope: repo / Contents + Pull Requests)
                </label>
                <input
                  type="password"
                  required
                  autoComplete="off"
                  value={ghTokenInput}
                  onChange={(e) => setGhTokenInput(e.target.value)}
                  placeholder="github_pat_..."
                  className="px-3 py-1.5 rounded-[6px] bg-surface border border-outline-variant text-[12px] font-mono text-on-surface focus:outline-none focus:border-primary"
                />
              </div>

              <div className="rounded-[6px] bg-surface border border-outline-variant p-2.5 max-h-28 overflow-y-auto">
                <div className="text-[11px] font-medium text-on-surface-variant mb-1">
                  File yang akan di-commit ke branch baru:
                </div>
                {modifiedPaths.map((p) => (
                  <div key={p} className="font-mono text-[11px] text-on-surface">
                    &bull; {p}
                  </div>
                ))}
              </div>

              {prResult && (
                <div className="rounded-[8px] bg-success-container text-on-success-container p-3 text-[12px] flex flex-col gap-1">
                  <span className="font-semibold">
                    PR #{prResult.number} berhasil dibuat!
                  </span>
                  {isSafeHttpsUrl(prResult.url) ? (
                    <a
                      href={prResult.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="underline font-mono text-[11px] break-all"
                    >
                      {prResult.url}
                    </a>
                  ) : (
                    <span className="font-mono text-[11px] break-all">{prResult.url}</span>
                  )}
                </div>
              )}
            </div>

            <div className="px-5 py-3 border-t border-outline-variant bg-surface flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPrModalOpen(false)}
                className="px-3 py-1.5 rounded-[6px] border border-outline-variant text-[12px] text-on-surface cursor-pointer"
              >
                Tutup
              </button>
              <button
                type="submit"
                disabled={prCreating || !ghTokenInput.trim()}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-[6px] bg-primary text-on-primary text-[12px] font-medium hover:opacity-90 disabled:opacity-60 cursor-pointer"
              >
                {prCreating ? (
                  <Loader2 size={13} className="animate-spin" />
                ) : (
                  <GitPullRequest size={13} />
                )}
                <span>{prCreating ? "Creating PR..." : "Create Pull Request"}</span>
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
