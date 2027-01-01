import fs from "node:fs/promises";
import path from "node:path";
import { assertWithinWorkspace, maskSecret } from "./guards.js";
import { LocalFsWorkspace, resolveWorkspace } from "./localWorkspace.js";
import type { Finding, Severity } from "./schema.js";
import {
  DEFAULT_IGNORED_DIRS,
  isIgnoredDirName,
  normalizeWorkspacePath,
  utf8ByteLength,
  type WorkspaceProvider,
} from "./workspace.js";

export interface SecretScanOptions {
  includeIgnored?: boolean;
  targetFiles?: string[];
  maxFileSizeBytes?: number;
  maxFiles?: number;
}

export interface SecretScanResult {
  projectPath: string;
  scannedFilesCount: number;
  findings: Finding[];
}

export interface CodeScanOptions {
  targetFiles?: string[];
  maxFileSizeBytes?: number;
  maxFiles?: number;
}

export interface CodeScanResult {
  projectPath: string;
  scannedFilesCount: number;
  findings: Finding[];
}

const SCANNABLE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".rs",
  ".go",
  ".java",
  ".kt",
  ".php",
  ".rb",
  ".cs",
  ".env",
  ".json",
  ".yaml",
  ".yml",
  ".toml",
  ".ini",
  ".cfg",
  ".conf",
  ".sql",
  ".html",
  ".sh",
  ".ps1",
]);

const DEFAULT_MAX_FILE_SIZE = 1024 * 1024; // 1 MB
const DEFAULT_MAX_FILES = 5000;
const MAX_LINE_LENGTH_FOR_REGEX = 2000;

interface SecretRule {
  ruleId: string;
  secretType: string;
  severity: Severity;
  regex: RegExp;
  extractGroup?: number;
  envOnly?: boolean;
  remediation: string;
}

const SECRET_RULES: SecretRule[] = [
  {
    ruleId: "SECRET_AWS_ACCESS_KEY",
    secretType: "AWS Access Key ID",
    severity: "critical",
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
    extractGroup: 1,
    remediation: "Pindahkan AWS Access Key ke environment variable atau IAM Role, lalu segera revoke key yang terekspos.",
  },
  {
    ruleId: "SECRET_GITHUB_TOKEN",
    secretType: "GitHub Personal Access Token",
    severity: "critical",
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    extractGroup: 1,
    remediation: "Hapus token GitHub dari kode, simpan di secret manager/env, dan segera revoke token lama di pengaturan GitHub.",
  },
  {
    ruleId: "SECRET_STRIPE_LIVE_KEY",
    secretType: "Stripe Live Secret Key",
    severity: "critical",
    regex: /\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b/g,
    extractGroup: 1,
    remediation: "Pindahkan Stripe secret key ke .env (tidak di-commit) dan lakukan rotasi key di Dashboard Stripe.",
  },
  {
    ruleId: "SECRET_GOOGLE_API_KEY",
    secretType: "Google API Key",
    severity: "high",
    regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/g,
    extractGroup: 1,
    remediation: "Pindahkan Google API Key ke environment variable dan batasi API restrictions di Google Cloud Console.",
  },
  {
    ruleId: "SECRET_AI_PROVIDER_KEY",
    secretType: "AI / LLM Provider API Key",
    severity: "critical",
    regex: /\b(sk-(?:proj-|ant-|or-v1-)[A-Za-z0-9\-_]{20,160}|gsk_[A-Za-z0-9]{20,160})\b/g,
    extractGroup: 1,
    remediation: "Hapus API key LLM dari kode sumber, simpan di environment variable, dan rotasi key di konsol penyedia AI.",
  },
  {
    ruleId: "SECRET_SLACK_TOKEN",
    secretType: "Slack API Token",
    severity: "high",
    regex: /\b(xox[baprs]-[0-9A-Za-z-]{10,120})\b/g,
    extractGroup: 1,
    remediation: "Hapus token Slack dari kode sumber, pindahkan ke secret manager, dan segera revoke di Slack App Console.",
  },
  {
    ruleId: "SECRET_PRIVATE_KEY",
    secretType: "Private Key Material",
    severity: "critical",
    regex: /(-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----)/g,
    extractGroup: 1,
    remediation: "Jangan pernah menyimpan private key di repositori kode. Simpan di secret vault dan buat ulang pasangan key baru.",
  },
  {
    ruleId: "SECRET_DATABASE_URL_CREDENTIALS",
    secretType: "Database Connection String with Password",
    severity: "critical",
    regex: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^:\s"'`]{1,128}:[^@\s"'`]{1,128}@[^\s"'`]{1,256})/gi,
    extractGroup: 1,
    remediation: "Pindahkan connection string database ke variabel lingkungan (DATABASE_URL) dan rotasi password database.",
  },
  {
    ruleId: "SECRET_GENERIC_HARDCODED",
    secretType: "Hardcoded Credential / API Secret",
    severity: "high",
    regex: /\b[A-Za-z0-9_]{0,40}(?:api[_-]?key|api[_-]?secret|jwt[_-]?secret|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|db[_-]?password|password)\b\s*[:=]\s*["'`]([^"'`\s]{10,256})["'`]/gi,
    extractGroup: 1,
    remediation: "Ganti nilai hardcoded dengan pembacaan environment variable (misalnya process.env.SECRET_NAME) dan tambahkan .env ke .gitignore.",
  },
  {
    ruleId: "SECRET_GENERIC_HARDCODED",
    secretType: "Hardcoded Credential in .env File",
    severity: "high",
    regex: /^\s*(?:export\s+)?[A-Z0-9_]*(?:API_KEY|API_SECRET|JWT_SECRET|CLIENT_SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_KEY|AUTH_TOKEN|DB_PASSWORD|PASSWORD)\s*=\s*([^\s#"'`]{10,256})/gi,
    extractGroup: 1,
    envOnly: true,
    remediation: "Pastikan file .env tidak di-commit ke Git (tambahkan ke .gitignore) dan rotasi kredensial jika sudah terekspos.",
  },
];

interface SastRule {
  ruleId: string;
  title: string;
  severity: Severity;
  cweId: string;
  regex: RegExp;
  description: string;
  remediation: string;
  codeExtensionsOnly?: boolean;
}

const SAST_RULES: SastRule[] = [
  {
    ruleId: "SAST_SQL_INJECTION",
    title: "Potensi SQL Injection melalui interpolasi/penggabungan string",
    severity: "critical",
    cweId: "CWE-89",
    regex: /(?:`[^`]{0,300}\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]{0,300}\$\{[^}]{1,120}\}[^`]{0,300}`|["'][^"']{0,300}\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']{0,300}["']\s*\+\s*[A-Za-z_$][\w$.]*)/i,
    description: "Query SQL dibangun langsung menggunakan interpolasi template literal atau operator + yang rentan dimanipulasi input pengguna.",
    remediation: "Gunakan parameterized query / prepared statements (placeholder ?, $1, atau ORM query builder).",
    codeExtensionsOnly: true,
  },
  {
    ruleId: "SAST_DYNAMIC_CODE_EXECUTION",
    title: "Penggunaan eval() atau new Function() berisiko eksekusi kode arbitrer",
    severity: "high",
    cweId: "CWE-95",
    regex: /\b(?:eval\s*\(|new\s+Function\s*\()/,
    description: "Menjalankan string sebagai kode secara dinamis membuka celah Remote Code Execution atau XSS jika terpengaruh input eksternal.",
    remediation: "Hapus eval()/new Function() dan ganti dengan parser aman (seperti JSON.parse) atau pemetaan fungsi eksplisit.",
    codeExtensionsOnly: true,
  },
  {
    ruleId: "SAST_XSS_UNSAFE_HTML",
    title: "Potensi XSS melalui injeksi HTML langsung",
    severity: "high",
    cweId: "CWE-79",
    regex: /(?:\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bdocument\.write\s*\()/,
    description: "Menyisipkan HTML mentah langsung ke DOM dapat mengeksekusi skrip berbahaya jika kontennya tidak disanitasi ketat.",
    remediation: "Gunakan textContent / rendering deklaratif biasa, atau sanitasi HTML dengan library tepercaya (seperti DOMPurify) sebelum render.",
    codeExtensionsOnly: true,
  },
  {
    ruleId: "SAST_CORS_WILDCARD",
    title: "Konfigurasi CORS wildcard (*) terlalu permisif di kode server",
    severity: "medium",
    cweId: "CWE-942",
    regex: /(?:Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']|\borigin\s*:\s*(?:["']\*["']|true\b))/i,
    description: "Mengizinkan semua origin (*) di backend berisiko mengekspos endpoint API ke domain pihak ketiga yang tidak tepercaya.",
    remediation: "Tentukan daftar allowlist origin resmi aplikasi melalui environment variable (misalnya ALLOWED_ORIGINS).",
    codeExtensionsOnly: true,
  },
  {
    ruleId: "SAST_INSECURE_COOKIE",
    title: "Pengaturan cookie keamanan dimatikan (httpOnly: false atau secure: false)",
    severity: "medium",
    cweId: "CWE-614",
    regex: /\b(?:httpOnly|secure)\s*:\s*false\b/,
    description: "Cookie tanpa httpOnly rentan dicuri lewat XSS, dan tanpa secure dapat terkirim melalui koneksi HTTP tidak terenkripsi.",
    remediation: "Atur httpOnly: true, secure: true (pada produksi), dan sameSite: 'lax' atau 'strict' untuk cookie sesi/autentikasi.",
    codeExtensionsOnly: true,
  },
  {
    ruleId: "SAST_HARDCODED_HTTP_URL",
    title: "URL HTTP tidak terenkripsi terdeteksi di kode sumber",
    severity: "low",
    cweId: "CWE-319",
    regex: /["']http:\/\/(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|example\.com\b|www\.w3\.org\b)[^"'\s]+["']/i,
    description: "Endpoint eksternal yang dipanggil melalui http:// tidak terenkripsi dan rawan penyadapan (MITM).",
    remediation: "Ubah protokol endpoint menjadi https:// agar komunikasi terenkripsi.",
    codeExtensionsOnly: true,
  },
];

const CODE_ONLY_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".rs",
  ".go",
  ".java",
  ".kt",
  ".php",
  ".rb",
  ".cs",
  ".html",
]);

const HASH_COMMENT_EXTENSIONS = new Set([".py", ".rb", ".sh", ".ps1"]);

function isDotEnvFile(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  return base === ".env" || base.startsWith(".env.");
}

function isTestOrMockPath(relativePath: string): boolean {
  const normalized = relativePath.replace(/\\/g, "/").toLowerCase();
  return (
    normalized.includes("/test/") ||
    normalized.includes("/tests/") ||
    normalized.includes("/__tests__/") ||
    normalized.includes("/__mocks__/") ||
    normalized.startsWith("test/") ||
    normalized.startsWith("tests/") ||
    /\.(test|spec)\.[a-z0-9]+$/.test(normalized)
  );
}

function isLikelyPlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  return (
    lower.includes("example") ||
    lower.includes("placeholder") ||
    lower.includes("changeme") ||
    lower.includes("your_") ||
    lower.includes("your-") ||
    lower.includes("dummy") ||
    lower.includes("xxxx") ||
    lower.startsWith("${") ||
    lower.startsWith("<")
  );
}

function shouldScanFile(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/").toLowerCase();
  if (normalized.includes("/public/vs/") || normalized.startsWith("public/vs/")) {
    return false;
  }
  const base = path.basename(filePath).toLowerCase();
  if (base === ".env" || base.startsWith(".env.")) {
    return !base.endsWith(".example") && !base.endsWith(".sample");
  }
  const ext = path.extname(base);
  return SCANNABLE_EXTENSIONS.has(ext);
}

async function collectFiles(
  projectRoot: string,
  includeIgnored: boolean,
  targetFiles: string[] | undefined,
  maxFiles: number
): Promise<string[]> {
  const resolvedRoot = path.resolve(projectRoot);

  if (targetFiles && targetFiles.length > 0) {
    const validated: string[] = [];
    const seen = new Set<string>();
    for (const target of targetFiles) {
      if (validated.length >= maxFiles) break;
      const absPath = assertWithinWorkspace(resolvedRoot, target);
      if (seen.has(absPath)) continue;
      try {
        const stat = await fs.lstat(absPath);
        if (!stat.isSymbolicLink() && stat.isFile()) {
          seen.add(absPath);
          validated.push(absPath);
        }
      } catch {
        // File tidak ada atau sudah dihapus; lewati dengan aman
      }
    }
    return validated;
  }

  const collected: string[] = [];

  async function walk(currentDir: string): Promise<void> {
    if (collected.length >= maxFiles) return;

    let entries;
    try {
      entries = await fs.readdir(currentDir, { withFileTypes: true });
    } catch {
      // Lewati direktori yang tidak bisa diakses (EACCES/EPERM) agar scan tetap selesai
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (collected.length >= maxFiles) return;
      if (entry.isSymbolicLink()) continue;

      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (!includeIgnored && isIgnoredDirName(entry.name, DEFAULT_IGNORED_DIRS)) {
          continue;
        }
        if (entry.name.toLowerCase() === ".git") continue;
        await walk(fullPath);
      } else if (entry.isFile()) {
        if (shouldScanFile(fullPath)) {
          collected.push(fullPath);
        }
      }
    }
  }

  await walk(resolvedRoot);
  return collected;
}

async function readTextFileSafe(filePath: string, maxBytes: number): Promise<string | null> {
  try {
    const stat = await fs.lstat(filePath);
    if (stat.isSymbolicLink() || !stat.isFile() || stat.size > maxBytes) return null;

    const buf = await fs.readFile(filePath);
    if (buf.includes(0)) return null;

    return buf.toString("utf8");
  } catch {
    return null;
  }
}

function maskAllSecretsInLine(line: string, isEnvFile: boolean, extraRaw?: string): string {
  const secrets = new Set<string>();
  if (extraRaw) {
    secrets.add(extraRaw);
  }

  if (line.length <= MAX_LINE_LENGTH_FOR_REGEX) {
    for (const rule of SECRET_RULES) {
      if (rule.envOnly && !isEnvFile) continue;
      rule.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.regex.exec(line)) !== null) {
        const raw = rule.extractGroup ? match[rule.extractGroup] : match[0];
        if (raw && !isLikelyPlaceholder(raw)) {
          secrets.add(raw);
        }
      }
    }
  }

  let sanitized = line.trim();
  const sorted = Array.from(secrets).sort((a, b) => b.length - a.length);
  for (const raw of sorted) {
    sanitized = sanitized.split(raw).join(maskSecret(raw));
  }

  return sanitized.length > 160 ? `${sanitized.slice(0, 157)}...` : sanitized;
}

interface ScannableWorkspaceFile {
  relFile: string;
  readContent: () => Promise<string | null>;
}

async function readWorkspaceTextSafe(
  workspace: WorkspaceProvider,
  relPath: string,
  maxBytes: number
): Promise<string | null> {
  try {
    const content = await workspace.readFile(relPath);
    if (content.includes("\0") || utf8ByteLength(content) > maxBytes) {
      return null;
    }
    return content;
  } catch {
    return null;
  }
}

async function collectWorkspaceFiles(
  workspace: WorkspaceProvider,
  includeIgnored: boolean,
  targetFiles: string[] | undefined,
  maxFiles: number,
  maxBytes: number
): Promise<ScannableWorkspaceFile[]> {
  if (workspace instanceof LocalFsWorkspace) {
    const absFiles = await collectFiles(
      workspace.rootPath,
      includeIgnored,
      targetFiles,
      maxFiles
    );
    return absFiles.map((absFile) => ({
      relFile: path.relative(workspace.rootPath, absFile).replace(/\\/g, "/"),
      readContent: () => readTextFileSafe(absFile, maxBytes),
    }));
  }

  if (targetFiles && targetFiles.length > 0) {
    const results: ScannableWorkspaceFile[] = [];
    const seen = new Set<string>();
    for (const target of targetFiles) {
      if (results.length >= maxFiles) break;
      const relFile = normalizeWorkspacePath(target);
      if (seen.has(relFile)) continue;
      if (await workspace.exists(relFile)) {
        seen.add(relFile);
        results.push({
          relFile,
          readContent: () => readWorkspaceTextSafe(workspace, relFile, maxBytes),
        });
      }
    }
    return results;
  }

  const ignoreDirs = includeIgnored ? new Set([".git"]) : DEFAULT_IGNORED_DIRS;
  const entries = await workspace.listFiles({
    ignoreDirs,
    maxFileSizeBytes: maxBytes,
  });

  const results: ScannableWorkspaceFile[] = [];
  for (const entry of entries) {
    if (results.length >= maxFiles) break;
    if (!shouldScanFile(entry.path)) continue;
    results.push({
      relFile: entry.path,
      readContent: () => readWorkspaceTextSafe(workspace, entry.path, maxBytes),
    });
  }
  return results;
}

const CODE_SYNTAX_ONLY_SAST_RULES = new Set([
  "SAST_XSS_UNSAFE_HTML",
  "SAST_DYNAMIC_CODE_EXECUTION",
  "SAST_INSECURE_COOKIE",
]);

function stripCommentsAndStrings(
  line: string,
  options: {
    stripStrings: boolean;
    allowHashComments: boolean;
    inBlockComment: boolean;
  }
): { text: string; inBlockComment: boolean } {
  let out = "";
  let quote: "'" | '"' | "`" | null = null;
  let templateExprDepth = 0;
  let inBlock = options.inBlockComment;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    const next = line[i + 1];

    if (inBlock) {
      if (ch === "*" && next === "/") {
        inBlock = false;
        i += 1;
      }
      continue;
    }

    if (quote) {
      if (ch === "\\" && i + 1 < line.length) {
        if (!options.stripStrings) out += ch + next;
        i += 1;
        continue;
      }
      if (quote === "`" && ch === "$" && next === "{") {
        templateExprDepth += 1;
        out += "${";
        i += 1;
        quote = null;
        continue;
      }
      if (ch === quote) {
        out += quote;
        quote = null;
        continue;
      }
      if (!options.stripStrings) {
        out += ch;
      }
      continue;
    }

    if (templateExprDepth > 0) {
      if (ch === "{") {
        templateExprDepth += 1;
        out += ch;
        continue;
      }
      if (ch === "}") {
        templateExprDepth -= 1;
        out += ch;
        if (templateExprDepth === 0) {
          quote = "`";
        }
        continue;
      }
    }

    if (ch === "/" && next === "/") {
      break;
    }

    if (options.allowHashComments && ch === "#") {
      break;
    }

    if (ch === "/" && next === "*") {
      inBlock = true;
      i += 1;
      continue;
    }

    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      out += ch;
      continue;
    }

    out += ch;
  }

  return { text: out, inBlockComment: inBlock };
}

export async function scanRepoSecrets(
  projectPathOrWorkspace: string | WorkspaceProvider,
  options: SecretScanOptions = {}
): Promise<SecretScanResult> {
  const workspace = resolveWorkspace(projectPathOrWorkspace);
  const projectLabel =
    workspace instanceof LocalFsWorkspace ? workspace.rootPath : workspace.rootLabel;
  const maxBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const files = await collectWorkspaceFiles(
    workspace,
    options.includeIgnored ?? false,
    options.targetFiles,
    maxFiles,
    maxBytes
  );

  const findings: Finding[] = [];
  let scannedFilesCount = 0;

  for (const file of files) {
    const content = await file.readContent();
    if (content === null) continue;
    scannedFilesCount += 1;

    const relFile = file.relFile;
    const inTestFile = isTestOrMockPath(relFile);
    const isEnv = isDotEnvFile(relFile);
    const lines = content.split(/\r?\n/);

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      if (!line || line.length > MAX_LINE_LENGTH_FOR_REGEX) continue;

      const lineNum = idx + 1;
      const matchedSecretsOnLine = new Set<string>();
      const ruleOccurrenceCount = new Map<string, number>();

      for (const rule of SECRET_RULES) {
        if (rule.envOnly && !isEnv) continue;

        rule.regex.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = rule.regex.exec(line)) !== null) {
          const rawSecret = rule.extractGroup ? match[rule.extractGroup] : match[0];
          if (!rawSecret || isLikelyPlaceholder(rawSecret)) {
            continue;
          }
          if (matchedSecretsOnLine.has(rawSecret)) {
            continue;
          }
          matchedSecretsOnLine.add(rawSecret);

          const occ = (ruleOccurrenceCount.get(rule.ruleId) ?? 0) + 1;
          ruleOccurrenceCount.set(rule.ruleId, occ);
          const findingId =
            occ === 1
              ? `${rule.ruleId}:${relFile}:${lineNum}`
              : `${rule.ruleId}:${relFile}:${lineNum}:${occ}`;

          const effectiveSeverity: Severity = inTestFile ? "low" : rule.severity;
          const maskedEvidence = maskAllSecretsInLine(line, isEnv, rawSecret);

          findings.push({
            id: findingId,
            ruleId: rule.ruleId,
            category: "secret",
            severity: effectiveSeverity,
            title: `${rule.secretType} terdeteksi di kode sumber`,
            description: inTestFile
              ? `Terdeteksi pola ${rule.secretType} di file tes/mock (${relFile}:${lineNum}). Severity diturunkan menjadi low, namun tetap disarankan memakai nilai dummy eksplisit.`
              : `Terdeteksi ${rule.secretType} secara langsung di ${relFile} baris ${lineNum}. Kredensial yang masuk ke repositori berisiko disalahgunakan.`,
            remediation: rule.remediation,
            cweId: "CWE-798",
            location: {
              file: relFile,
              lineStart: lineNum,
              lineEnd: lineNum,
            },
            evidence: maskedEvidence,
            patchable: true,
          });
        }
      }
    }
  }

  return {
    projectPath: projectLabel,
    scannedFilesCount,
    findings,
  };
}

export async function scanCodeVulnerabilities(
  projectPathOrWorkspace: string | WorkspaceProvider,
  options: CodeScanOptions = {}
): Promise<CodeScanResult> {
  const workspace = resolveWorkspace(projectPathOrWorkspace);
  const projectLabel =
    workspace instanceof LocalFsWorkspace ? workspace.rootPath : workspace.rootLabel;
  const maxBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const files = await collectWorkspaceFiles(
    workspace,
    false,
    options.targetFiles,
    maxFiles,
    maxBytes
  );

  const findings: Finding[] = [];
  let scannedFilesCount = 0;

  for (const file of files) {
    const ext = path.extname(file.relFile).toLowerCase();
    if (!CODE_ONLY_EXTENSIONS.has(ext)) continue;

    const content = await file.readContent();
    if (content === null) continue;
    scannedFilesCount += 1;

    const relFile = file.relFile;
    const inTestFile = isTestOrMockPath(relFile);
    const allowHashComments = HASH_COMMENT_EXTENSIONS.has(ext);
    const lines = content.split(/\r?\n/);
    let inBlockComment = false;

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      if (!line || line.length > MAX_LINE_LENGTH_FOR_REGEX) continue;

      const trimmed = line.trim();
      if (!trimmed) continue;

      if (ext !== ".html") {
        const noCommentRes = stripCommentsAndStrings(line, {
          stripStrings: false,
          allowHashComments,
          inBlockComment,
        });
        const codeOnlyRes = stripCommentsAndStrings(line, {
          stripStrings: true,
          allowHashComments,
          inBlockComment,
        });
        inBlockComment = noCommentRes.inBlockComment;

        const cleanedLine = noCommentRes.text.trim();
        if (!cleanedLine || /^regex\s*:\s*\//.test(cleanedLine)) {
          continue;
        }

        const lineNum = idx + 1;
        for (const rule of SAST_RULES) {
          const lineToTest = CODE_SYNTAX_ONLY_SAST_RULES.has(rule.ruleId)
            ? codeOnlyRes.text
            : noCommentRes.text;

          if (rule.regex.test(lineToTest)) {
            const effectiveSeverity: Severity = inTestFile ? "low" : rule.severity;
            const snippet = maskAllSecretsInLine(line, false);

            findings.push({
              id: `${rule.ruleId}:${relFile}:${lineNum}`,
              ruleId: rule.ruleId,
              category: "sast",
              severity: effectiveSeverity,
              title: rule.title,
              description: rule.description,
              remediation: rule.remediation,
              cweId: rule.cweId,
              location: {
                file: relFile,
                lineStart: lineNum,
                lineEnd: lineNum,
              },
              evidence: snippet,
              patchable: true,
            });
          }
        }
        continue;
      }

      if (trimmed.startsWith("<!--")) continue;

      const lineNum = idx + 1;
      for (const rule of SAST_RULES) {
        if (rule.regex.test(line)) {
          const effectiveSeverity: Severity = inTestFile ? "low" : rule.severity;
          const snippet = maskAllSecretsInLine(line, false);

          findings.push({
            id: `${rule.ruleId}:${relFile}:${lineNum}`,
            ruleId: rule.ruleId,
            category: "sast",
            severity: effectiveSeverity,
            title: rule.title,
            description: rule.description,
            remediation: rule.remediation,
            cweId: rule.cweId,
            location: {
              file: relFile,
              lineStart: lineNum,
              lineEnd: lineNum,
            },
            evidence: snippet,
            patchable: true,
          });
        }
      }
    }
  }

  return {
    projectPath: projectLabel,
    scannedFilesCount,
    findings,
  };
}
