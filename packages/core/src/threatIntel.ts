import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import net from "node:net";
import { isPrivateIp, type FetchLike } from "./urlAuditor.js";

export type ThreatSourceStatus =
  | "malicious"
  | "not_found"
  | "clean"
  | "rate_limited"
  | "skipped_no_key"
  | "error";

export interface SourceCheckResult {
  source: "malwarebazaar" | "urlhaus" | "virustotal";
  status: ThreatSourceStatus;
  detections?: number;
  totalEngines?: number;
  signature?: string;
  detail?: string;
}

export interface FileHashCheckResult {
  sha256: string;
  checksumMatch: boolean | null;
  threatStatus: "known_malware" | "not_found_in_public_db" | "inconclusive";
  detectionsCount: number;
  sourcesChecked: SourceCheckResult[];
  cached: boolean;
  disclaimer: string;
}

export interface UrlReputationResult {
  url: string;
  reputation: "malicious" | "clean" | "unknown";
  detectionsCount: number;
  sourcesChecked: SourceCheckResult[];
  cached: boolean;
  disclaimer: string;
}

export interface ThreatIntelOptions {
  virusTotalApiKey?: string;
  abuseChAuthKey?: string;
  timeoutMs?: number;
  bypassCache?: boolean;
  fetchFn?: FetchLike;
}

const SHA256_REGEX = /^[a-f0-9]{64}$/i;
const DEFAULT_TIMEOUT_MS = 5000;
const CACHE_TTL_MS = 6 * 60 * 60 * 1000;
const MAX_CACHE_ENTRIES = 500;
const MAX_INTEL_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB

const hashCache = new Map<
  string,
  { expiresAt: number; result: Omit<FileHashCheckResult, "checksumMatch" | "cached"> }
>();
const urlRepCache = new Map<
  string,
  { expiresAt: number; result: Omit<UrlReputationResult, "cached"> }
>();

const HASH_DISCLAIMER =
  "Tidak ditemukan di database ancaman publik yang diperiksa bukan jaminan 100% bebas dari malware baru (zero-day).";
const URL_DISCLAIMER =
  "Reputasi URL didasarkan pada daftar ancaman publik saat ini dan bukan jaminan mutlak keamanan situs.";

function sanitizeIntelError(err: unknown, fallback: string, secrets: Array<string | undefined>): string {
  let msg = err instanceof Error ? err.message : fallback;
  for (const raw of secrets) {
    const trimmed = raw?.trim();
    if (trimmed && trimmed.length >= 6) {
      msg = msg.split(trimmed).join("[REDACTED]");
      const encoded = encodeURIComponent(trimmed);
      if (encoded !== trimmed) {
        msg = msg.split(encoded).join("[REDACTED]");
      }
    }
  }
  msg = msg.replace(/\s+/g, " ").trim();
  if (!msg) return fallback;
  return msg.length > 220 ? `${msg.slice(0, 217)}...` : msg;
}

function setBoundedMap<T>(
  map: Map<string, { expiresAt: number; result: T }>,
  key: string,
  result: T
): void {
  const now = Date.now();
  if (map.size >= MAX_CACHE_ENTRIES) {
    for (const [k, v] of map.entries()) {
      if (v.expiresAt <= now) {
        map.delete(k);
      }
    }
    while (map.size >= MAX_CACHE_ENTRIES) {
      const oldestKey = map.keys().next().value;
      if (oldestKey === undefined) break;
      map.delete(oldestKey);
    }
  }
  map.set(key, { expiresAt: now + CACHE_TTL_MS, result: structuredClone(result) });
}

function getBoundedMap<T>(
  map: Map<string, { expiresAt: number; result: T }>,
  key: string
): T | null {
  const hit = map.get(key);
  if (!hit) return null;
  if (hit.expiresAt <= Date.now()) {
    map.delete(key);
    return null;
  }
  return structuredClone(hit.result);
}

async function cancelResponseBody(res: Response): Promise<void> {
  try {
    await res.body?.cancel();
  } catch {
    // Abaikan untuk mock response atau stream yang sudah ditutup
  }
}

async function readJsonBounded<T>(res: Response, maxBytes: number): Promise<T> {
  const declared = Number(res.headers?.get?.("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await cancelResponseBody(res);
    throw new Error(`Ukuran respons melebihi batas maksimal (${maxBytes} byte).`);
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
        throw new Error(`Ukuran respons melebihi batas maksimal (${maxBytes} byte).`);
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

export function normalizeSha256(rawHash: string): string {
  const cleaned = rawHash.trim().toLowerCase();
  if (!SHA256_REGEX.test(cleaned)) {
    throw new Error("Format SHA-256 tidak valid: harus 64 karakter heksadesimal.");
  }
  return cleaned;
}

export async function hashFileSha256(filePath: string): Promise<string> {
  const stat = await fsp.stat(filePath);
  if (!stat.isFile()) {
    throw new Error(`Path "${filePath}" bukan file reguler yang dapat di-hash.`);
  }

  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", (err) => reject(err));
  });
}

function sanitizePublicUrlForLookup(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`URL tidak valid: "${rawUrl}"`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Protokol tidak diizinkan untuk cek reputasi: "${parsed.protocol}".`);
  }

  if (parsed.username || parsed.password) {
    throw new Error("URL dengan kredensial (username/password) tidak diizinkan dikirim ke layanan reputasi.");
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (
    !host ||
    host === "localhost" ||
    host === "metadata" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa") ||
    (net.isIP(host) !== 0 && isPrivateIp(host))
  ) {
    throw new Error("URL lokal/privat tidak diizinkan dikirim ke layanan reputasi publik.");
  }

  // Hapus fragment (#...) agar token sisi klien tidak ikut terkirim ke API eksternal
  parsed.hash = "";
  return parsed.toString();
}

async function fetchAndReadResponse<T>(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchFn: FetchLike
): Promise<{ status: number; ok: boolean; data?: T }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });
    if (!res.ok) {
      await cancelResponseBody(res);
      return { status: res.status, ok: false };
    }
    const data = await readJsonBounded<T>(res, MAX_INTEL_RESPONSE_BYTES);
    return { status: res.status, ok: true, data };
  } finally {
    clearTimeout(timer);
  }
}

async function queryMalwareBazaar(
  sha256: string,
  timeoutMs: number,
  fetchFn: FetchLike,
  authKey?: string
): Promise<SourceCheckResult> {
  try {
    const headers: Record<string, string> = {
      "content-type": "application/x-www-form-urlencoded",
      "user-agent": "GateGuard-MCP/1.0",
    };
    if (authKey) {
      headers["Auth-Key"] = authKey;
    }

    const body = new URLSearchParams({ query: "get_info", hash: sha256 }).toString();
    const res = await fetchAndReadResponse<{
      query_status?: string;
      data?: Array<{ signature?: string | null }>;
    }>(
      "https://mb-api.abuse.ch/api/v1/",
      { method: "POST", headers, body },
      timeoutMs,
      fetchFn
    );

    if (res.status === 429) {
      return { source: "malwarebazaar", status: "rate_limited", detail: "Kuota permintaan MalwareBazaar tercapai." };
    }
    if (res.status === 401 || res.status === 403) {
      return { source: "malwarebazaar", status: "skipped_no_key", detail: "Membutuhkan ABUSECH_AUTH_KEY." };
    }
    if (!res.ok || !res.data) {
      return { source: "malwarebazaar", status: "error", detail: `HTTP ${res.status}` };
    }

    const data = res.data;

    if (data.query_status === "ok" && Array.isArray(data.data) && data.data.length > 0) {
      return {
        source: "malwarebazaar",
        status: "malicious",
        detections: 1,
        signature: data.data[0]?.signature ?? "Unknown Malware",
        detail: "Hash ditemukan di database MalwareBazaar.",
      };
    }

    if (data.query_status === "hash_not_found" || data.query_status === "no_results") {
      return {
        source: "malwarebazaar",
        status: "not_found",
        detections: 0,
        detail: "Hash tidak tercatat di MalwareBazaar.",
      };
    }

    return {
      source: "malwarebazaar",
      status: "error",
      detail: `Status respons MalwareBazaar tidak terduga: ${data.query_status ?? "unknown"}`,
    };
  } catch (err) {
    return {
      source: "malwarebazaar",
      status: "error",
      detail: sanitizeIntelError(err, "Gagal menghubungi MalwareBazaar.", [authKey]),
    };
  }
}

async function queryVirusTotalFile(
  sha256: string,
  timeoutMs: number,
  fetchFn: FetchLike,
  apiKey?: string
): Promise<SourceCheckResult> {
  if (!apiKey) {
    return {
      source: "virustotal",
      status: "skipped_no_key",
      detail: "VIRUSTOTAL_API_KEY tidak diatur (dilewati secara aman).",
    };
  }

  try {
    const res = await fetchAndReadResponse<{
      data?: {
        attributes?: {
          last_analysis_stats?: {
            malicious?: number;
            suspicious?: number;
            undetected?: number;
            harmless?: number;
          };
        };
      };
    }>(
      `https://www.virustotal.com/api/v3/files/${sha256}`,
      {
        method: "GET",
        headers: { "x-apikey": apiKey, accept: "application/json" },
      },
      timeoutMs,
      fetchFn
    );

    if (res.status === 404) {
      return { source: "virustotal", status: "not_found", detections: 0, detail: "Hash belum tercatat di VirusTotal." };
    }
    if (res.status === 429) {
      return { source: "virustotal", status: "rate_limited", detail: "Batas kuota free-tier VirusTotal tercapai (fallback aktif)." };
    }
    if (!res.ok || !res.data) {
      return { source: "virustotal", status: "error", detail: `HTTP ${res.status}` };
    }

    const stats = res.data.data?.attributes?.last_analysis_stats;
    const malicious = (stats?.malicious ?? 0) + (stats?.suspicious ?? 0);
    const total = malicious + (stats?.undetected ?? 0) + (stats?.harmless ?? 0);

    if (total === 0) {
      return {
        source: "virustotal",
        status: "not_found",
        detections: 0,
        totalEngines: 0,
        detail: "Belum ada hasil analisis engine di VirusTotal.",
      };
    }

    return {
      source: "virustotal",
      status: malicious > 0 ? "malicious" : "clean",
      detections: malicious,
      totalEngines: total,
      detail: `${malicious} / ${total} engine menandai ancaman.`,
    };
  } catch (err) {
    return {
      source: "virustotal",
      status: "error",
      detail: sanitizeIntelError(err, "Gagal menghubungi VirusTotal.", [apiKey]),
    };
  }
}

async function queryUrlhaus(
  url: string,
  timeoutMs: number,
  fetchFn: FetchLike,
  authKey?: string
): Promise<SourceCheckResult> {
  try {
    const headers: Record<string, string> = {
      "content-type": "application/x-www-form-urlencoded",
      "user-agent": "GateGuard-MCP/1.0",
    };
    if (authKey) {
      headers["Auth-Key"] = authKey;
    }

    const body = new URLSearchParams({ url }).toString();
    const res = await fetchAndReadResponse<{
      query_status?: string;
      threat?: string;
      url_status?: string;
    }>(
      "https://urlhaus-api.abuse.ch/v1/url/",
      { method: "POST", headers, body },
      timeoutMs,
      fetchFn
    );

    if (res.status === 429) {
      return { source: "urlhaus", status: "rate_limited", detail: "Kuota URLhaus tercapai." };
    }
    if (res.status === 401 || res.status === 403) {
      return { source: "urlhaus", status: "skipped_no_key", detail: "Membutuhkan ABUSECH_AUTH_KEY." };
    }
    if (!res.ok || !res.data) {
      return { source: "urlhaus", status: "error", detail: `HTTP ${res.status}` };
    }

    const data = res.data;

    if (data.query_status === "ok") {
      return {
        source: "urlhaus",
        status: "malicious",
        detections: 1,
        signature: data.threat ?? "malware_download",
        detail: `Tercatat di URLhaus (${data.url_status ?? "listed"}).`,
      };
    }

    if (data.query_status === "no_results") {
      return {
        source: "urlhaus",
        status: "not_found",
        detections: 0,
        detail: "URL tidak tercatat di URLhaus.",
      };
    }

    return {
      source: "urlhaus",
      status: "error",
      detail: `Status respons URLhaus tidak terduga: ${data.query_status ?? "unknown"}`,
    };
  } catch (err) {
    return {
      source: "urlhaus",
      status: "error",
      detail: sanitizeIntelError(err, "Gagal menghubungi URLhaus.", [authKey]),
    };
  }
}

async function queryVirusTotalUrl(
  url: string,
  timeoutMs: number,
  fetchFn: FetchLike,
  apiKey?: string
): Promise<SourceCheckResult> {
  if (!apiKey) {
    return {
      source: "virustotal",
      status: "skipped_no_key",
      detail: "VIRUSTOTAL_API_KEY tidak diatur (dilewati secara aman).",
    };
  }

  try {
    const urlId = Buffer.from(url, "utf8").toString("base64url");
    const res = await fetchAndReadResponse<{
      data?: {
        attributes?: {
          last_analysis_stats?: {
            malicious?: number;
            suspicious?: number;
            undetected?: number;
            harmless?: number;
          };
        };
      };
    }>(
      `https://www.virustotal.com/api/v3/urls/${urlId}`,
      {
        method: "GET",
        headers: { "x-apikey": apiKey, accept: "application/json" },
      },
      timeoutMs,
      fetchFn
    );

    if (res.status === 404) {
      return { source: "virustotal", status: "not_found", detections: 0, detail: "URL belum tercatat di VirusTotal." };
    }
    if (res.status === 429) {
      return { source: "virustotal", status: "rate_limited", detail: "Batas kuota free-tier VirusTotal tercapai (fallback aktif)." };
    }
    if (!res.ok || !res.data) {
      return { source: "virustotal", status: "error", detail: `HTTP ${res.status}` };
    }

    const stats = res.data.data?.attributes?.last_analysis_stats;
    const malicious = (stats?.malicious ?? 0) + (stats?.suspicious ?? 0);
    const total = malicious + (stats?.undetected ?? 0) + (stats?.harmless ?? 0);

    if (total === 0) {
      return {
        source: "virustotal",
        status: "not_found",
        detections: 0,
        totalEngines: 0,
        detail: "Belum ada hasil analisis engine di VirusTotal.",
      };
    }

    return {
      source: "virustotal",
      status: malicious > 0 ? "malicious" : "clean",
      detections: malicious,
      totalEngines: total,
      detail: `${malicious} / ${total} engine menandai ancaman.`,
    };
  } catch (err) {
    return {
      source: "virustotal",
      status: "error",
      detail: sanitizeIntelError(err, "Gagal menghubungi VirusTotal.", [apiKey]),
    };
  }
}

export function clearThreatIntelCache(): void {
  hashCache.clear();
  urlRepCache.clear();
}

export async function checkFileHash(
  input: { sha256?: string; filePath?: string; expectedSha256?: string },
  options: ThreatIntelOptions = {}
): Promise<FileHashCheckResult> {
  let sha256: string;
  if (input.sha256) {
    sha256 = normalizeSha256(input.sha256);
  } else if (input.filePath) {
    sha256 = await hashFileSha256(input.filePath);
  } else {
    throw new Error("Harap berikan sha256 atau filePath.");
  }

  const checksumMatch = input.expectedSha256
    ? sha256 === normalizeSha256(input.expectedSha256)
    : null;

  if (!options.bypassCache) {
    const cached = getBoundedMap(hashCache, sha256);
    if (cached) {
      return { ...cached, checksumMatch, cached: true };
    }
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchFn = options.fetchFn ?? fetch;
  const vtKey = (options.virusTotalApiKey ?? process.env.VIRUSTOTAL_API_KEY)?.trim() || undefined;
  const abuseKey = (options.abuseChAuthKey ?? process.env.ABUSECH_AUTH_KEY)?.trim() || undefined;

  const sourcesChecked = await Promise.all([
    queryMalwareBazaar(sha256, timeoutMs, fetchFn, abuseKey),
    queryVirusTotalFile(sha256, timeoutMs, fetchFn, vtKey),
  ]);

  const detectionsCount = sourcesChecked.reduce((acc, s) => acc + (s.detections ?? 0), 0);
  const hasMalicious = sourcesChecked.some((s) => s.status === "malicious");
  const hasSuccessfulCheck = sourcesChecked.some(
    (s) => s.status === "malicious" || s.status === "clean" || s.status === "not_found"
  );

  const threatStatus: FileHashCheckResult["threatStatus"] = hasMalicious
    ? "known_malware"
    : hasSuccessfulCheck
      ? "not_found_in_public_db"
      : "inconclusive";

  const baseResult: Omit<FileHashCheckResult, "checksumMatch" | "cached"> = {
    sha256,
    threatStatus,
    detectionsCount,
    sourcesChecked,
    disclaimer: HASH_DISCLAIMER,
  };

  if (!options.bypassCache && hasSuccessfulCheck) {
    setBoundedMap(hashCache, sha256, baseResult);
  }

  return { ...baseResult, checksumMatch, cached: false };
}

export async function checkUrlReputation(
  url: string,
  options: ThreatIntelOptions = {}
): Promise<UrlReputationResult> {
  const normalizedUrl = sanitizePublicUrlForLookup(url);

  if (!options.bypassCache) {
    const cached = getBoundedMap(urlRepCache, normalizedUrl);
    if (cached) {
      return { ...cached, cached: true };
    }
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchFn = options.fetchFn ?? fetch;
  const vtKey = (options.virusTotalApiKey ?? process.env.VIRUSTOTAL_API_KEY)?.trim() || undefined;
  const abuseKey = (options.abuseChAuthKey ?? process.env.ABUSECH_AUTH_KEY)?.trim() || undefined;

  const sourcesChecked = await Promise.all([
    queryUrlhaus(normalizedUrl, timeoutMs, fetchFn, abuseKey),
    queryVirusTotalUrl(normalizedUrl, timeoutMs, fetchFn, vtKey),
  ]);

  const detectionsCount = sourcesChecked.reduce((acc, s) => acc + (s.detections ?? 0), 0);
  const hasMalicious = sourcesChecked.some((s) => s.status === "malicious");
  const hasSuccessfulCheck = sourcesChecked.some(
    (s) => s.status === "malicious" || s.status === "clean" || s.status === "not_found"
  );

  const reputation: UrlReputationResult["reputation"] = hasMalicious
    ? "malicious"
    : hasSuccessfulCheck
      ? "clean"
      : "unknown";

  const baseResult: Omit<UrlReputationResult, "cached"> = {
    url: normalizedUrl,
    reputation,
    detectionsCount,
    sourcesChecked,
    disclaimer: URL_DISCLAIMER,
  };

  if (!options.bypassCache && hasSuccessfulCheck) {
    setBoundedMap(urlRepCache, normalizedUrl, baseResult);
  }

  return { ...baseResult, cached: false };
}
