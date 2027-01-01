import { strFromU8, strToU8, unzipSync, zipSync } from "fflate";

export type WorkspaceSeverity = "critical" | "high" | "medium" | "low" | "info";
export type WorkspaceGrade = "A" | "B" | "C" | "D" | "F";

export interface WorkspaceFinding {
  id: string;
  ruleId: string;
  category:
    | "headers"
    | "ssl"
    | "cors"
    | "exposure"
    | "reputation"
    | "secret"
    | "sast"
    | "dependency_cve"
    | "malware_hash";
  severity: WorkspaceSeverity;
  title: string;
  description: string;
  remediation: string;
  cweId?: string;
  cveIds?: string[];
  location?: {
    file?: string;
    lineStart?: number;
    lineEnd?: number;
    url?: string;
  };
  evidence?: string;
  patchable: boolean;
}

export interface WorkspaceScanResponse {
  targetLabel: string;
  score: number;
  grade: WorkspaceGrade;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total?: number;
  };
  findings: WorkspaceFinding[];
  rawFindingsCount: number;
  filteredFalsePositiveIds: string[];
  triage?: {
    executiveSummary: string;
    decisions: Array<{
      findingId: string;
      verdict: "confirmed" | "likely_false_positive" | "needs_review";
      adjustedSeverity: WorkspaceSeverity;
      confidence: number;
      rationale: string;
      fixStrategy?: string;
    }>;
  };
  semanticAudit?: {
    summary: string;
    reviewedFiles: string[];
  };
  warnings: string[];
  scannedAt: string;
  filesCount: number;
}

export interface WorkspacePatchResponse {
  status: "preview_only" | "applied" | "rejected";
  filePath: string;
  explanation: string;
  confidence: number;
  originalSnippet: string;
  patchedSnippet: string;
  originalContent: string;
  modifiedContent: string;
  attempts: number;
  verifiedClean?: boolean;
  patchResult: {
    status: "preview_only" | "applied" | "rejected";
    unifiedDiff: string;
    reason?: string;
    nextStep: string;
  };
  provider: string;
  model: string;
}

export interface GithubRepoContext {
  owner: string;
  repo: string;
  fullName: string;
  branch: string;
  isPrivate: boolean;
}

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".turbo",
  "coverage",
  "target",
  "__pycache__",
  ".venv",
  "venv",
  "__macosx",
]);

const FORBIDDEN_PATH_SEGMENTS = new Set(["__proto__", "prototype", "constructor"]);

const TEXT_EXTENSIONS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
  ".json", ".yml", ".yaml", ".toml", ".env",
  ".py", ".rs", ".go", ".java", ".kt", ".php", ".rb", ".cs",
  ".html", ".css", ".scss", ".sql", ".sh", ".md", ".txt", ".xml",
]);

const TEXT_BASENAMES = new Set([
  "dockerfile", "makefile", "requirements.txt", "package.json",
  "package-lock.json", "cargo.toml", "cargo.lock", ".gitignore",
]);

const MAX_ZIP_ARCHIVE_BYTES = 25 * 1024 * 1024; // 25 MB
const MAX_ZIP_FILES = 200;
const MAX_ZIP_SINGLE_BYTES = 200 * 1024;
const MAX_ZIP_TOTAL_BYTES = 2 * 1024 * 1024;
const MAX_ZIP_FILTER_INFLATED_BUDGET = 4 * 1024 * 1024; // Guard anti ZIP bomb saat pre-filter

export const DEMO_WORKSPACE_FILES: Record<string, string> = {
  "package.json": JSON.stringify(
    {
      name: "demo-vulnerable-shop",
      version: "0.1.0",
      private: true,
      dependencies: {
        express: "^4.18.2",
        lodash: "4.17.15",
      },
    },
    null,
    2
  ) + "\n",
  "src/config/payments.ts": [
    "// Demo konfigurasi pembayaran (mengandung hardcoded secret untuk uji GateGuard)",
    `export const STRIPE_SECRET_KEY = "${["sk", "live", "51AbCdEfGhIjKlMnOpQrStUv1234"].join("_")}";`,
    "",
    "export function getPaymentHeaders() {",
    "  return {",
    "    Authorization: `Bearer ${STRIPE_SECRET_KEY}`,",
    '    "Content-Type": "application/json",',
    "  };",
    "}",
    "",
  ].join("\n"),
  "src/routes/orders.ts": [
    "// Demo endpoint order (mengandung pola SQL Injection & potensi IDOR)",
    "export interface OrderRequest {",
    "  params: { id: string };",
    "  query: { status?: string };",
    "  user?: { id: string };",
    "}",
    "",
    "export async function findOrder(req: OrderRequest, db: { query: (sql: string, params?: unknown[]) => Promise<unknown> }) {",
    "  const orderId = req.params.id;",
    [
      "  const sql = `SELECT * FROM orders",
      "WHERE id = '" + "$" + "{orderId}'`;",
    ].join(" "),
    "  return db.query(sql);",
    "}",
    "",
  ].join("\n"),
  "src/ui/renderProfile.ts": [
    "// Demo rendering UI (mengandung pola DOM XSS & cookie tidak aman)",
    "export function renderBio(container: HTMLElement, userBio: string) {",
    "  container.innerHTML = userBio;",
    "}",
    "",
    "export const sessionCookieOptions = {",
    "  httpOnly: false,",
    "  secure: false,",
    '  sameSite: "lax" as const,',
    "};",
    "",
  ].join("\n"),
};

function sanitizeRelativePath(raw: string): string | null {
  if (!raw || /[\x00-\x1f\x7f]/.test(raw)) return null;
  const cleaned = raw.trim().replace(/\\/g, "/").replace(/^\/+/, "");
  if (!cleaned || cleaned.endsWith("/") || /^[a-zA-Z]:/.test(cleaned)) return null;
  const parts = cleaned.split("/").filter((seg) => seg && seg !== ".");
  if (
    parts.length === 0 ||
    parts.some((seg) => seg === ".." || FORBIDDEN_PATH_SEGMENTS.has(seg.toLowerCase()))
  ) {
    return null;
  }
  if (parts.slice(0, -1).some((dir) => IGNORED_DIRS.has(dir.toLowerCase()))) {
    return null;
  }
  return parts.join("/");
}

function isEligibleTextFile(relPath: string): boolean {
  const base = relPath.split("/").pop()?.toLowerCase() ?? "";
  if (base.startsWith("._")) return false;
  if (TEXT_BASENAMES.has(base)) return true;
  if (base === ".env" || (base.startsWith(".env.") && !base.endsWith(".example") && !base.endsWith(".sample"))) {
    return true;
  }
  const dot = base.lastIndexOf(".");
  if (dot === -1) return false;
  return TEXT_EXTENSIONS.has(base.slice(dot));
}

export async function extractZipToFiles(
  file: File
): Promise<{ files: Record<string, string>; skippedCount: number }> {
  if (file.size > MAX_ZIP_ARCHIVE_BYTES) {
    throw new Error("Ukuran file ZIP maksimal 25 MB.");
  }

  const buffer = new Uint8Array(await file.arrayBuffer());
  let preSkippedCount = 0;
  let plannedFiles = 0;
  let plannedBytes = 0;

  const unzipped = unzipSync(buffer, {
    filter: (entry) => {
      if (entry.name.endsWith("/")) return false;

      const candidate = sanitizeRelativePath(entry.name);
      if (!candidate || !isEligibleTextFile(candidate)) {
        preSkippedCount += 1;
        return false;
      }

      if (
        plannedFiles >= MAX_ZIP_FILES ||
        entry.originalSize > MAX_ZIP_SINGLE_BYTES ||
        plannedBytes + entry.originalSize > MAX_ZIP_FILTER_INFLATED_BUDGET
      ) {
        preSkippedCount += 1;
        return false;
      }

      plannedFiles += 1;
      plannedBytes += Math.max(0, entry.originalSize);
      return true;
    },
  });

  const rawEntries = Object.entries(unzipped).filter(([name]) => !name.endsWith("/"));

  // Hapus folder root tunggal bawaan GitHub/ZIP (mis. "my-repo-main/src/index.ts")
  // __MACOSX sudah tersaring oleh filter di atas sehingga tidak mengganggu deteksi root prefix
  const normalizedEntries = rawEntries.flatMap(([name, bytes]) => {
    const normalizedRaw = sanitizeRelativePath(name);
    return normalizedRaw !== null ? [{ normalizedRaw, bytes }] : [];
  });

  const firstSegments = new Set(
    normalizedEntries
      .map((item) => item.normalizedRaw.split("/")[0])
      .filter(Boolean)
  );
  const stripRootPrefix =
    firstSegments.size === 1 &&
    normalizedEntries.length > 0 &&
    normalizedEntries.every((item) => item.normalizedRaw.includes("/"));

  const filesMap = new Map<string, string>();
  let totalBytes = 0;
  let skippedCount = preSkippedCount + (rawEntries.length - normalizedEntries.length);

  for (const { normalizedRaw, bytes } of normalizedEntries) {
    const stripped = stripRootPrefix
      ? normalizedRaw.slice(normalizedRaw.indexOf("/") + 1)
      : normalizedRaw;

    const relPath = sanitizeRelativePath(stripped);
    if (!relPath || !isEligibleTextFile(relPath)) {
      skippedCount += 1;
      continue;
    }

    if (
      filesMap.size >= MAX_ZIP_FILES ||
      bytes.byteLength > MAX_ZIP_SINGLE_BYTES ||
      totalBytes + bytes.byteLength > MAX_ZIP_TOTAL_BYTES
    ) {
      skippedCount += 1;
      continue;
    }

    // Lewati file biner yang mengandung null byte pada seluruh isi file (maks 200 KB)
    if (bytes.includes(0)) {
      skippedCount += 1;
      continue;
    }

    filesMap.set(relPath, strFromU8(bytes));
    totalBytes += bytes.byteLength;
  }

  if (filesMap.size === 0) {
    throw new Error("Tidak ada file kode sumber teks yang didukung di dalam arsip ZIP ini.");
  }

  return { files: Object.fromEntries(filesMap.entries()), skippedCount };
}

export function createPatchedZipBlob(files: Record<string, string>): Blob {
  const payload: Record<string, Uint8Array> = {};
  for (const [filePath, content] of Object.entries(files)) {
    const safePath = sanitizeRelativePath(filePath);
    if (!safePath) continue;
    payload[safePath] = strToU8(content);
  }
  const zipped = zipSync(payload, { level: 6 });
  return new Blob([zipped.slice()], { type: "application/zip" });
}

export function detectMonacoLanguage(filePath: string): string {
  const lower = filePath.toLowerCase();
  const base = lower.split("/").pop() ?? lower;
  if (base === "dockerfile") return "dockerfile";
  const dot = base.lastIndexOf(".");
  const ext = dot === -1 ? "" : base.slice(dot);

  switch (ext) {
    case ".ts":
    case ".tsx":
      return "typescript";
    case ".js":
    case ".jsx":
    case ".mjs":
    case ".cjs":
      return "javascript";
    case ".json":
      return "json";
    case ".py":
      return "python";
    case ".rs":
      return "rust";
    case ".go":
      return "go";
    case ".java":
      return "java";
    case ".kt":
      return "kotlin";
    case ".php":
      return "php";
    case ".rb":
      return "ruby";
    case ".cs":
      return "csharp";
    case ".html":
      return "html";
    case ".css":
      return "css";
    case ".scss":
      return "scss";
    case ".sql":
      return "sql";
    case ".yml":
    case ".yaml":
      return "yaml";
    case ".xml":
      return "xml";
    case ".md":
      return "markdown";
    case ".sh":
      return "shell";
    case ".toml":
    case ".env":
      return "ini";
    default:
      return "plaintext";
  }
}
