import fs from "node:fs/promises";
import path from "node:path";
import type { Finding, Severity } from "./schema.js";
import type { FetchLike } from "./urlAuditor.js";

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

const DEFAULT_TIMEOUT_MS = 8000;
const BATCH_CHUNK_SIZE = 100;

async function fileExists(filePath: string): Promise<boolean> {
  try {
    const stat = await fs.stat(filePath);
    return stat.isFile();
  } catch {
    return false;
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

async function parseNpmManifests(
  projectRoot: string
): Promise<{ manifests: string[]; packages: ParsedPackage[] }> {
  const manifests: string[] = [];
  const pkgMap = new Map<string, ParsedPackage>();

  const lockPath = path.join(projectRoot, "package-lock.json");
  if (await fileExists(lockPath)) {
    manifests.push("package-lock.json");
    try {
      const raw = JSON.parse(await fs.readFile(lockPath, "utf8")) as {
        packages?: Record<string, { version?: string }>;
        dependencies?: Record<string, { version?: string }>;
      };

      if (raw.packages && typeof raw.packages === "object") {
        for (const [pkgKey, meta] of Object.entries(raw.packages)) {
          if (!pkgKey || !meta?.version) continue;
          const idx = pkgKey.lastIndexOf("node_modules/");
          if (idx === -1) continue;
          const name = pkgKey.slice(idx + "node_modules/".length);
          if (!name) continue;
          const key = `npm:${name}@${meta.version}`;
          pkgMap.set(key, {
            name,
            version: meta.version,
            ecosystem: "npm",
            manifestFile: "package-lock.json",
          });
        }
      } else if (raw.dependencies && typeof raw.dependencies === "object") {
        for (const [name, meta] of Object.entries(raw.dependencies)) {
          if (!meta?.version) continue;
          const key = `npm:${name}@${meta.version}`;
          pkgMap.set(key, {
            name,
            version: meta.version,
            ecosystem: "npm",
            manifestFile: "package-lock.json",
          });
        }
      }
    } catch {
      // Fallback ke package.json jika lockfile rusak
    }
  }

  if (pkgMap.size === 0) {
    const pkgJsonPath = path.join(projectRoot, "package.json");
    if (await fileExists(pkgJsonPath)) {
      manifests.push("package.json");
      try {
        const raw = JSON.parse(await fs.readFile(pkgJsonPath, "utf8")) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const merged = {
          ...(raw.dependencies ?? {}),
          ...(raw.devDependencies ?? {}),
        };
        for (const [name, rawVer] of Object.entries(merged)) {
          const version = cleanVersionRange(rawVer);
          if (!version) continue;
          const key = `npm:${name}@${version}`;
          pkgMap.set(key, {
            name,
            version,
            ecosystem: "npm",
            manifestFile: "package.json",
          });
        }
      } catch {
        // Abaikan jika package.json tidak valid
      }
    }
  }

  return { manifests, packages: Array.from(pkgMap.values()) };
}

async function parsePyPiManifests(
  projectRoot: string
): Promise<{ manifests: string[]; packages: ParsedPackage[] }> {
  const manifests: string[] = [];
  const pkgMap = new Map<string, ParsedPackage>();

  const reqPath = path.join(projectRoot, "requirements.txt");
  if (await fileExists(reqPath)) {
    manifests.push("requirements.txt");
    const content = await fs.readFile(reqPath, "utf8");
    const lines = content.split(/\r?\n/);

    for (const rawLine of lines) {
      const line = rawLine.split("#")[0].trim();
      if (!line || line.startsWith("-")) continue;

      const match = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([0-9][0-9A-Za-z._-]*)/);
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
  projectRoot: string
): Promise<{ manifests: string[]; packages: ParsedPackage[] }> {
  const manifests: string[] = [];
  const pkgMap = new Map<string, ParsedPackage>();

  const lockPath = path.join(projectRoot, "Cargo.lock");
  if (await fileExists(lockPath)) {
    manifests.push("Cargo.lock");
    const content = await fs.readFile(lockPath, "utf8");
    const blocks = content.split("[[package]]").slice(1);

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
    const tomlPath = path.join(projectRoot, "Cargo.toml");
    if (await fileExists(tomlPath)) {
      manifests.push("Cargo.toml");
      const content = await fs.readFile(tomlPath, "utf8");
      const lines = content.split(/\r?\n/);
      let inDepsSection = false;

      for (const rawLine of lines) {
        const line = rawLine.split("#")[0].trim();
        if (!line) continue;

        if (line.startsWith("[")) {
          inDepsSection = /^\[(?:dev-|build-)?dependencies\]$/i.test(line);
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

function mapOsvSeverity(vuln: OsvVulnMinimal): Severity {
  const dbSev = vuln.database_specific?.severity?.toUpperCase();
  if (dbSev === "CRITICAL") return "critical";
  if (dbSev === "HIGH") return "high";
  if (dbSev === "MODERATE" || dbSev === "MEDIUM") return "medium";
  if (dbSev === "LOW") return "low";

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

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchFn: FetchLike
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: controller.signal });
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
    const res = await fetchWithTimeout(
      `https://api.osv.dev/v1/vulns/${encodeURIComponent(osvId)}`,
      { method: "GET", headers: { accept: "application/json" } },
      timeoutMs,
      fetchFn
    );
    if (!res.ok) return { id: osvId };
    return (await res.json()) as OsvVulnMinimal;
  } catch {
    return { id: osvId };
  }
}

export async function auditDependencies(
  projectPath: string,
  options: DependencyAuditOptions = {}
): Promise<DependencyAuditResult> {
  const resolvedRoot = path.resolve(projectPath);
  const ecosystem = options.ecosystem ?? "auto";
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchFn = options.fetchFn ?? fetch;

  const manifestFiles: string[] = [];
  const packages: ParsedPackage[] = [];
  const warnings: string[] = [];

  if (ecosystem === "auto" || ecosystem === "npm") {
    const res = await parseNpmManifests(resolvedRoot);
    manifestFiles.push(...res.manifests);
    packages.push(...res.packages);
  }
  if (ecosystem === "auto" || ecosystem === "pypi") {
    const res = await parsePyPiManifests(resolvedRoot);
    manifestFiles.push(...res.manifests);
    packages.push(...res.packages);
  }
  if (ecosystem === "auto" || ecosystem === "crates") {
    const res = await parseCratesManifests(resolvedRoot);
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
      projectPath: resolvedRoot,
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
      const res = await fetchWithTimeout(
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

      const data = (await res.json()) as OsvBatchResponse;
      const results = data.results ?? [];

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

  // Ambil detail hanya untuk ID kerentanan unik yang belum punya metadata lengkap
  const detailCache = new Map<string, OsvVulnMinimal>();
  const uniqueIdsToFetch = new Set<string>();

  for (const { minimal } of matchedPairs) {
    if (minimal.summary || minimal.database_specific || minimal.aliases) {
      detailCache.set(minimal.id, minimal);
    } else if (!detailCache.has(minimal.id)) {
      uniqueIdsToFetch.add(minimal.id);
    }
  }

  const idsArray = Array.from(uniqueIdsToFetch);
  await Promise.all(
    idsArray.map(async (id) => {
      const detail = await fetchVulnDetails(id, timeoutMs, fetchFn);
      detailCache.set(id, detail);
    })
  );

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
      id: `CVE:${dedupeKey}`,
      ruleId: "DEP_VULNERABLE_PACKAGE",
      category: "dependency_cve",
      severity,
      title: `Library rentan: ${pkg.name}@${pkg.version} (${displayId})`,
      description: `${summary} Referensi: ${advisoryUrl}`,
      remediation: fixedVersion
        ? `Perbarui paket ${pkg.name} ke versi ${fixedVersion} atau lebih baru di ${pkg.manifestFile}.`
        : `Periksa advisory resmi (${advisoryUrl}) dan perbarui atau ganti paket ${pkg.name}.`,
      cveIds: cveIds.length > 0 ? cveIds : [minimal.id],
      location: {
        file: pkg.manifestFile,
      },
      evidence: `${pkg.ecosystem} | ${pkg.name}@${pkg.version}${fixedVersion ? ` -> fix: ${fixedVersion}` : ""}`,
      patchable: true,
    });
  }

  return {
    projectPath: resolvedRoot,
    manifestFiles,
    totalPackages: packages.length,
    vulnerablePackages,
    findings,
    warnings,
  };
}