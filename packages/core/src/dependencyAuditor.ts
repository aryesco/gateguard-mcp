import fs from "node:fs/promises";
import { assertWithinWorkspace } from "./guards.js";
import { LocalFsWorkspace, resolveWorkspace } from "./localWorkspace.js";
import type { Finding, Severity } from "./schema.js";
import type { FetchLike } from "./urlAuditor.js";
import {
  normalizeWorkspacePath,
  utf8ByteLength,
  type WorkspaceProvider,
} from "./workspace.js";

export type SupportedEcosystem = "npm" | "pypi" | "crates";
export type EcosystemOption = SupportedEcosystem | "auto";

export interface ParsedPackage {
  name: string;
  version: string;
  ecosystem: "npm" | "PyPI" | "crates.io";
  manifestFile: string;
}

export interface VulnerablePackage {
  packageName: string;
  currentVersion: string;
  ecosystem: "npm" | "PyPI" | "crates.io";
  manifestFile: string;
  osvId: string;
  cveIds: string[];
  severity: Severity;
  summary: string;
  fixedVersion?: string;
  advisoryUrl: string;
}

export interface DependencyAuditOptions {
  ecosystem?: EcosystemOption;
  timeoutMs?: number;
  fetchFn?: FetchLike;
}

export interface DependencyAuditResult {
  projectPath: string;
  manifestFiles: string[];
  totalPackages: number;
  vulnerablePackages: VulnerablePackage[];
  findings: Finding[];
  warnings: string[];
}

interface OsvVulnMinimal {
  id: string;
  modified?: string;
  summary?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
  severity?: Array<{ type?: string; score?: string }>;
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ecosystem_specific?: { severity?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string }>;
    }>;
  }>;
}

interface OsvBatchResponse {
  results?: Array<{
    vulns?: OsvVulnMinimal[];
  }>;
}

interface LockV1Dependency {
  version?: string;
  dependencies?: Record<string, LockV1Dependency>;
}

const DEFAULT_TIMEOUT_MS = 8000;
const BATCH_CHUNK_SIZE = 100;
const MAX_DETAIL_CONCURRENCY = 6;
const MAX_MANIFEST_BYTES = 20 * 1024 * 1024; // 20 MB
const MAX_OSV_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MB

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

async function readManifestSafe(
  workspace: WorkspaceProvider,
  relativeName: string,
  warnings: string[]
): Promise<string | null> {
  if (workspace instanceof LocalFsWorkspace) {
    let absPath: string;
    try {
      absPath = assertWithinWorkspace(workspace.rootPath, relativeName);
    } catch (err) {
      warnings.push(
        `File manifes "${relativeName}" dilewati karena alasan keamanan: ${err instanceof Error ? err.message : "di luar workspace"}`
      );
      return null;
    }

    try {
      const stat = await fs.lstat(absPath);
      if (stat.isSymbolicLink() || !stat.isFile()) return null;
      if (stat.size > MAX_MANIFEST_BYTES) {
        warnings.push(`File manifes "${relativeName}" dilewati karena melebihi batas ukuran 20 MB.`);
        return null;
      }
      return await fs.readFile(absPath, "utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code !== "ENOENT") {
        warnings.push(`Gagal membaca file manifes "${relativeName}".`);
      }
      return null;
    }
  }

  let normalized: string;
  try {
    normalized = normalizeWorkspacePath(relativeName);
  } catch (err) {
    warnings.push(
      `File manifes "${relativeName}" dilewati karena alasan keamanan: ${err instanceof Error ? err.message : "di luar workspace"}`
    );
    return null;
  }

  if (!(await workspace.exists(normalized))) {
    return null;
  }

  try {
    const content = await workspace.readFile(normalized);
    if (utf8ByteLength(content) > MAX_MANIFEST_BYTES) {
      warnings.push(`File manifes "${relativeName}" dilewati karena melebihi batas ukuran 20 MB.`);
      return null;
    }
    return content;
  } catch {
    warnings.push(`Gagal membaca file manifes "${relativeName}".`);
    return null;
  }
}

function cleanVersionRange(raw: string): string | null {
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed === "*" ||
    trimmed === "latest" ||
    trimmed.startsWith("workspace:") ||
    trimmed.startsWith("file:") ||
    trimmed.startsWith("link:") ||
    trimmed.startsWith("git+") ||
    trimmed.startsWith("http://") ||
    trimmed.startsWith("https://")
  ) {
    return null;
  }
  const match = trimmed.match(/\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?/);
  return match ? match[0] : null;
}

function parseNpmAliasSpec(fallbackName: string, rawVersion: string): { name: string; version: string } | null {
  if (rawVersion.startsWith("npm:")) {
    const spec = rawVersion.slice(4);
    const atIdx = spec.lastIndexOf("@");
    if (atIdx > 0) {
      const realName = spec.slice(0, atIdx);
      const realVer = cleanVersionRange(spec.slice(atIdx + 1));
      if (realName && realVer) {
        return { name: realName, version: realVer };
      }
    }
    return null;
  }
  const cleaned = cleanVersionRange(rawVersion);
  if (!cleaned) return null;
  return { name: fallbackName, version: cleaned };
}

function collectLockV1Deps(
  deps: Record<string, LockV1Dependency>,
  pkgMap: Map<string, ParsedPackage>,
  depth = 0
): void {
  if (depth > 20) return;
  for (const [depName, meta] of Object.entries(deps)) {
    if (!isPlainRecord(meta)) continue;
    if (typeof meta.version === "string") {
      const parsed = parseNpmAliasSpec(depName, meta.version);
      if (parsed) {
        const key = `npm:${parsed.name}@${parsed.version}`;
        pkgMap.set(key, {
          name: parsed.name,
          version: parsed.version,
          ecosystem: "npm",
          manifestFile: "package-lock.json",
        });
      }
    }
    if (isPlainRecord(meta.dependencies)) {
      collectLockV1Deps(meta.dependencies as Record<string, LockV1Dependency>, pkgMap, depth + 1);
    }
  }
}

async function parseNpmManifests(
  projectRoot: WorkspaceProvider,
  warnings: string[]
): Promise<{ manifests: string[]; packages: ParsedPackage[] }> {
  const manifests: string[] = [];
  const pkgMap = new Map<string, ParsedPackage>();

  const lockContent = await readManifestSafe(projectRoot, "package-lock.json", warnings);
  if (lockContent !== null) {
    manifests.push("package-lock.json");
    try {
      const raw = JSON.parse(lockContent) as {
        packages?: Record<string, { name?: string; version?: string; link?: boolean }>;
        dependencies?: Record<string, LockV1Dependency>;
      };

      if (isPlainRecord(raw.packages)) {
        for (const [pkgKey, meta] of Object.entries(raw.packages)) {
          if (!pkgKey || !isPlainRecord(meta) || typeof meta.version !== "string" || !meta.version || meta.link) {
            continue;
          }
          const idx = pkgKey.lastIndexOf("node_modules/");
          if (idx === -1) continue;
          const fallbackName = pkgKey.slice(idx + "node_modules/".length);
          const name = typeof meta.name === "string" && meta.name.trim() ? meta.name.trim() : fallbackName;
          if (!name) continue;
          const key = `npm:${name}@${meta.version}`;
          pkgMap.set(key, {
            name,
            version: meta.version,
            ecosystem: "npm",
            manifestFile: "package-lock.json",
          });
        }
      } else if (isPlainRecord(raw.dependencies)) {
        collectLockV1Deps(raw.dependencies as Record<string, LockV1Dependency>, pkgMap, 0);
      }
    } catch {
      warnings.push("Gagal mem-parse package-lock.json (JSON tidak valid); mencoba fallback ke package.json.");
    }
  }

  if (pkgMap.size === 0) {
    const pkgJsonContent = await readManifestSafe(projectRoot, "package.json", warnings);
    if (pkgJsonContent !== null) {
      manifests.push("package.json");
      try {
        const raw = JSON.parse(pkgJsonContent) as {
          dependencies?: unknown;
          devDependencies?: unknown;
          optionalDependencies?: unknown;
        };
        const sections = [raw.dependencies, raw.devDependencies, raw.optionalDependencies];
        for (const section of sections) {
          if (!isPlainRecord(section)) continue;
          for (const [name, rawVer] of Object.entries(section)) {
            if (typeof rawVer !== "string") continue;
            const parsed = parseNpmAliasSpec(name, rawVer);
            if (!parsed) continue;
            const key = `npm:${parsed.name}@${parsed.version}`;
            pkgMap.set(key, {
              name: parsed.name,
              version: parsed.version,
              ecosystem: "npm",
              manifestFile: "package.json",
            });
          }
        }
      } catch {
        warnings.push("Gagal mem-parse package.json (JSON tidak valid).");
      }
    }
  }

  return { manifests, packages: Array.from(pkgMap.values()) };
}

async function parsePyPiManifests(
  projectRoot: WorkspaceProvider,
  warnings: string[]
): Promise<{ manifests: string[]; packages: ParsedPackage[] }> {
  const manifests: string[] = [];
  const pkgMap = new Map<string, ParsedPackage>();

  const content = await readManifestSafe(projectRoot, "requirements.txt", warnings);
  if (content !== null) {
    manifests.push("requirements.txt");
    const lines = content.split(/\r?\n/);

    for (const rawLine of lines) {
      const withoutComment = rawLine.split("#")[0];
      const line = withoutComment.split(";")[0].trim();
      if (!line || line.startsWith("-")) continue;

      const match = line.match(
        /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|>=|~=)\s*([0-9][0-9A-Za-z._-]*)/
      );
      if (!match) continue;

      const name = match[1];
      const version = match[2];
      const key = `PyPI:${name.toLowerCase()}@${version}`;
      pkgMap.set(key, {
        name,
        version,
        ecosystem: "PyPI",
        manifestFile: "requirements.txt",
      });
    }
  }

  return { manifests, packages: Array.from(pkgMap.values()) };
}

async function parseCratesManifests(
  projectRoot: WorkspaceProvider,
  warnings: string[]
): Promise<{ manifests: string[]; packages: ParsedPackage[] }> {
  const manifests: string[] = [];
  const pkgMap = new Map<string, ParsedPackage>();

  const lockContent = await readManifestSafe(projectRoot, "Cargo.lock", warnings);
  if (lockContent !== null) {
    manifests.push("Cargo.lock");
    const blocks = lockContent.split("[[package]]").slice(1);

    for (const block of blocks) {
      const nameMatch = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
      const versionMatch = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
      if (!nameMatch || !versionMatch) continue;

      const name = nameMatch[1];
      const version = versionMatch[1];
      const key = `crates.io:${name}@${version}`;
      pkgMap.set(key, {
        name,
        version,
        ecosystem: "crates.io",
        manifestFile: "Cargo.lock",
      });
    }
  } else {
    const tomlContent = await readManifestSafe(projectRoot, "Cargo.toml", warnings);
    if (tomlContent !== null) {
      manifests.push("Cargo.toml");
      const lines = tomlContent.split(/\r?\n/);
      let inDepsSection = false;

      for (const rawLine of lines) {
        const line = rawLine.split("#")[0].trim();
        if (!line) continue;

        if (line.startsWith("[")) {
          inDepsSection =
            /^\[(?:(?:workspace|dev-|build-)\.)?(?:dev-|build-)?dependencies\]$/i.test(line) ||
            /^\[target\.[^\]]+\.(?:dev-|build-)?dependencies\]$/i.test(line);
          continue;
        }

        if (!inDepsSection) continue;

        const simpleMatch = line.match(/^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"/);
        const tableMatch = line.match(/^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/);
        const matched = simpleMatch ?? tableMatch;
        if (!matched) continue;

        const version = cleanVersionRange(matched[2]);
        if (!version) continue;

        const name = matched[1];
        const key = `crates.io:${name}@${version}`;
        pkgMap.set(key, {
          name,
          version,
          ecosystem: "crates.io",
          manifestFile: "Cargo.toml",
        });
      }
    }
  }

  return { manifests, packages: Array.from(pkgMap.values()) };
}

function parseSeverityLabel(raw?: string): Severity | null {
  if (!raw) return null;
  const upper = raw.trim().toUpperCase();
  if (upper === "CRITICAL") return "critical";
  if (upper === "HIGH") return "high";
  if (upper === "MODERATE" || upper === "MEDIUM") return "medium";
  if (upper === "LOW") return "low";
  if (upper === "INFO" || upper === "NONE") return "info";
  return null;
}

function scoreToSeverity(score: number): Severity {
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  if (score > 0.0) return "low";
  return "info";
}

function cvss3RoundUp(val: number): number {
  const intInput = Math.round(val * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function calculateCvssV3BaseScore(vector: string): number | null {
  const trimmed = vector.trim();
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const numeric = Number(trimmed);
    return Number.isFinite(numeric) && numeric >= 0 && numeric <= 10 ? numeric : null;
  }

  if (!/^CVSS:3\.[01]\//i.test(trimmed)) {
    return null;
  }

  const metrics: Record<string, string> = {};
  for (const part of trimmed.split("/").slice(1)) {
    const [k, v] = part.split(":");
    if (k && v) {
      metrics[k.toUpperCase()] = v.toUpperCase();
    }
  }

  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaMap: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

  const scope = metrics.S;
  if (scope !== "U" && scope !== "C") return null;

  const prMap: Record<string, number> =
    scope === "U" ? { N: 0.85, L: 0.62, H: 0.27 } : { N: 0.85, L: 0.68, H: 0.5 };

  const av = avMap[metrics.AV];
  const ac = acMap[metrics.AC];
  const pr = prMap[metrics.PR];
  const ui = uiMap[metrics.UI];
  const c = ciaMap[metrics.C];
  const i = ciaMap[metrics.I];
  const a = ciaMap[metrics.A];

  if (
    av === undefined ||
    ac === undefined ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return null;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    scope === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  if (impact <= 0) return 0;

  const exploitability = 8.22 * av * ac * pr * ui;
  const rawScore =
    scope === "U"
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10);

  return cvss3RoundUp(rawScore);
}

function mapOsvSeverity(vuln: OsvVulnMinimal): Severity {
  const fromDb = parseSeverityLabel(vuln.database_specific?.severity);
  if (fromDb) return fromDb;

  let bestFromCvss: Severity | null = null;
  for (const entry of vuln.severity ?? []) {
    if (!entry.score) continue;
    const score = calculateCvssV3BaseScore(entry.score);
    if (score !== null) {
      const mapped = scoreToSeverity(score);
      if (!bestFromCvss || SEVERITY_RANK[mapped] > SEVERITY_RANK[bestFromCvss]) {
        bestFromCvss = mapped;
      }
    }
  }
  if (bestFromCvss) return bestFromCvss;

  for (const aff of vuln.affected ?? []) {
    const fromEco = parseSeverityLabel(aff.ecosystem_specific?.severity);
    if (fromEco) return fromEco;
  }

  return "medium";
}

function extractFixedVersion(vuln: OsvVulnMinimal, packageName: string): string | undefined {
  if (!Array.isArray(vuln.affected)) return undefined;
  for (const aff of vuln.affected) {
    if (
      aff.package?.name &&
      aff.package.name.toLowerCase() !== packageName.toLowerCase()
    ) {
      continue;
    }
    for (const range of aff.ranges ?? []) {
      for (const ev of range.events ?? []) {
        if (ev.fixed) return ev.fixed;
      }
    }
  }
  return undefined;
}

async function readJsonBounded<T>(res: Response, maxBytes: number): Promise<T> {
  const declared = Number(res.headers?.get?.("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel?.().catch(() => {});
    throw new Error(`Ukuran respons OSV.dev melebihi batas maksimal (${maxBytes} byte).`);
  }

  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Ukuran respons OSV.dev melebihi batas maksimal (${maxBytes} byte).`);
      }
      chunks.push(value);
    }

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const text = new TextDecoder("utf-8", { fatal: false }).decode(merged);
    return JSON.parse(text) as T;
  }

  return (await res.json()) as T;
}

async function fetchJsonWithTimeout<T>(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchFn: FetchLike
): Promise<{ ok: true; data: T } | { ok: false; status: number }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {});
      return { ok: false, status: res.status };
    }
    const data = await readJsonBounded<T>(res, MAX_OSV_RESPONSE_BYTES);
    return { ok: true, data };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchVulnDetails(
  osvId: string,
  timeoutMs: number,
  fetchFn: FetchLike
): Promise<OsvVulnMinimal> {
  try {
    const result = await fetchJsonWithTimeout<OsvVulnMinimal>(
      `https://api.osv.dev/v1/vulns/${encodeURIComponent(osvId)}`,
      { method: "GET", headers: { accept: "application/json" } },
      timeoutMs,
      fetchFn
    );
    return result.ok ? result.data : { id: osvId };
  } catch {
    return { id: osvId };
  }
}

async function runWithConcurrency<T>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<void>
): Promise<void> {
  let cursor = 0;
  const workerCount = Math.min(limit, items.length);
  const runners = Array.from({ length: workerCount }, async () => {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      await worker(items[idx]);
    }
  });
  await Promise.all(runners);
}

export async function auditDependencies(
  projectPathOrWorkspace: string | WorkspaceProvider,
  options: DependencyAuditOptions = {}
): Promise<DependencyAuditResult> {
  const workspace = resolveWorkspace(projectPathOrWorkspace);
  const projectLabel =
    workspace instanceof LocalFsWorkspace ? workspace.rootPath : workspace.rootLabel;
  const ecosystem = options.ecosystem ?? "auto";
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchFn = options.fetchFn ?? fetch;

  const manifestFiles: string[] = [];
  const packages: ParsedPackage[] = [];
  const warnings: string[] = [];

  if (ecosystem === "auto" || ecosystem === "npm") {
    const res = await parseNpmManifests(workspace, warnings);
    manifestFiles.push(...res.manifests);
    packages.push(...res.packages);
  }
  if (ecosystem === "auto" || ecosystem === "pypi") {
    const res = await parsePyPiManifests(workspace, warnings);
    manifestFiles.push(...res.manifests);
    packages.push(...res.packages);
  }
  if (ecosystem === "auto" || ecosystem === "crates") {
    const res = await parseCratesManifests(workspace, warnings);
    manifestFiles.push(...res.manifests);
    packages.push(...res.packages);
  }

  if (packages.length === 0) {
    if (manifestFiles.length === 0) {
      warnings.push(
        "Tidak ditemukan file manifes yang didukung (package-lock.json, package.json, requirements.txt, Cargo.lock, atau Cargo.toml)."
      );
    }
    return {
      projectPath: projectLabel,
      manifestFiles,
      totalPackages: 0,
      vulnerablePackages: [],
      findings: [],
      warnings,
    };
  }

  const matchedPairs: Array<{ pkg: ParsedPackage; minimal: OsvVulnMinimal }> = [];

  for (let i = 0; i < packages.length; i += BATCH_CHUNK_SIZE) {
    const chunk = packages.slice(i, i + BATCH_CHUNK_SIZE);
    const payload = {
      queries: chunk.map((pkg) => ({
        version: pkg.version,
        package: {
          name: pkg.name,
          ecosystem: pkg.ecosystem,
        },
      })),
    };

    try {
      const res = await fetchJsonWithTimeout<OsvBatchResponse>(
        "https://api.osv.dev/v1/querybatch",
        {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify(payload),
        },
        timeoutMs,
        fetchFn
      );

      if (!res.ok) {
        warnings.push(`OSV.dev API mengembalikan HTTP ${res.status} pada batch ${Math.floor(i / BATCH_CHUNK_SIZE) + 1}.`);
        continue;
      }

      const results = res.data.results ?? [];

      for (let idx = 0; idx < results.length; idx += 1) {
        const vulns = results[idx]?.vulns ?? [];
        const pkg = chunk[idx];
        if (!pkg || vulns.length === 0) continue;

        for (const v of vulns) {
          if (v?.id) {
            matchedPairs.push({ pkg, minimal: v });
          }
        }
      }
    } catch (err) {
      warnings.push(
        `Gagal menghubungi OSV.dev API: ${err instanceof Error ? err.message : "kesalahan jaringan"}`
      );
    }
  }

  const detailCache = new Map<string, OsvVulnMinimal>();
  const uniqueIdsToFetch = new Set<string>();

  for (const { minimal } of matchedPairs) {
    if (minimal.summary || minimal.database_specific || minimal.aliases || minimal.severity) {
      detailCache.set(minimal.id, minimal);
    } else if (!detailCache.has(minimal.id)) {
      uniqueIdsToFetch.add(minimal.id);
    }
  }

  const idsArray = Array.from(uniqueIdsToFetch);
  await runWithConcurrency(idsArray, MAX_DETAIL_CONCURRENCY, async (id) => {
    const detail = await fetchVulnDetails(id, timeoutMs, fetchFn);
    detailCache.set(id, detail);
  });

  const vulnerablePackages: VulnerablePackage[] = [];
  const findings: Finding[] = [];
  const seenKeys = new Set<string>();

  for (const { pkg, minimal } of matchedPairs) {
    const dedupeKey = `${pkg.ecosystem}:${pkg.name}:${pkg.version}:${minimal.id}`;
    if (seenKeys.has(dedupeKey)) continue;
    seenKeys.add(dedupeKey);

    const detail = detailCache.get(minimal.id) ?? minimal;
    const severity = mapOsvSeverity(detail);
    const aliases = detail.aliases ?? [];
    const cveIds = aliases.filter((a) => a.startsWith("CVE-"));
    if (cveIds.length === 0 && minimal.id.startsWith("CVE-")) {
      cveIds.push(minimal.id);
    }
    const fixedVersion = extractFixedVersion(detail, pkg.name);
    const advisoryUrl = `https://osv.dev/vulnerability/${encodeURIComponent(minimal.id)}`;
    const summary = detail.summary ?? `Kerentanan teridentifikasi (${minimal.id}) pada ${pkg.name}@${pkg.version}.`;

    vulnerablePackages.push({
      packageName: pkg.name,
      currentVersion: pkg.version,
      ecosystem: pkg.ecosystem,
      manifestFile: pkg.manifestFile,
      osvId: minimal.id,
      cveIds,
      severity,
      summary,
      fixedVersion,
      advisoryUrl,
    });

    const displayId = cveIds[0] ?? minimal.id;
    findings.push({
      id: `CVE:${dedupeKey}`.slice(0, 480),
      ruleId: "DEP_VULNERABLE_PACKAGE",
      category: "dependency_cve",
      severity,
      title: `Library rentan: ${pkg.name}@${pkg.version} (${displayId})`.slice(0, 380),
      description: `${summary} Referensi: ${advisoryUrl}`.slice(0, 3900),
      remediation: (fixedVersion
        ? `Perbarui paket ${pkg.name} ke versi ${fixedVersion} atau lebih baru di ${pkg.manifestFile}.`
        : `Periksa advisory resmi (${advisoryUrl}) dan perbarui atau ganti paket ${pkg.name}.`).slice(0, 3900),
      cveIds: cveIds.length > 0 ? cveIds : [minimal.id],
      location: {
        file: pkg.manifestFile,
      },
      evidence: `${pkg.ecosystem} | ${pkg.name}@${pkg.version}${fixedVersion ? ` -> fix: ${fixedVersion}` : ""}`.slice(0, 950),
      patchable: true,
    });
  }

  return {
    projectPath: projectLabel,
    manifestFiles,
    totalPackages: packages.length,
    vulnerablePackages,
    findings,
    warnings,
  };
}
