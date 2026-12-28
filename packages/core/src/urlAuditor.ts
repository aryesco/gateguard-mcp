import dns from "node:dns/promises";
import net from "node:net";
import type { Finding, Grade, Severity, SeveritySummary } from "./schema.js";
import { calculateSecurityScore } from "./scoring.js";

export type FetchLike = typeof fetch;
export type DnsLookupLike = (hostname: string) => Promise<Array<{ address: string }>>;

export interface HeaderAuditItem {
  header: string;
  present: boolean;
  value: string | null;
  severity: Severity;
  recommendation: string;
}

export interface UrlAuditResult {
  inputUrl: string;
  finalUrl: string;
  statusCode: number;
  score: number;
  grade: Grade;
  summary: SeveritySummary;
  sslStatus: "https" | "http_only";
  corsStatus: "restricted_or_absent" | "wildcard" | "wildcard_with_credentials";
  headersAudit: HeaderAuditItem[];
  findings: Finding[];
  disclaimers: string[];
  cached: boolean;
}

export interface UrlAuditOptions {
  timeoutMs?: number;
  maxRedirects?: number;
  checkSensitiveFiles?: boolean;
  bypassCache?: boolean;
  fetchFn?: FetchLike;
  lookupFn?: DnsLookupLike;
}

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_REDIRECTS = 3;
const CACHE_TTL_MS = 5 * 60 * 1000;
const MAX_CACHE_ENTRIES = 200;
const MAX_PROBE_BODY_BYTES = 4096;

const urlAuditCache = new Map<string, { expiresAt: number; result: UrlAuditResult }>();

const REQUIRED_HEADERS: Array<{
  header: string;
  ruleId: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  cweId: string;
  validate?: (value: string | null, headers: Headers) => { valid: boolean; displayValue?: string | null };
}> = [
  {
    header: "content-security-policy",
    ruleId: "HDR_CSP_MISSING",
    severity: "medium",
    title: "Header Content-Security-Policy (CSP) belum dipasang",
    description: "Tanpa CSP, browser tidak membatasi sumber skrip yang boleh berjalan sehingga risiko serangan XSS meningkat.",
    remediation: "Tambahkan header Content-Security-Policy yang membatasi default-src dan script-src ke domain tepercaya.",
    cweId: "CWE-693",
  },
  {
    header: "strict-transport-security",
    ruleId: "HDR_HSTS_MISSING",
    severity: "medium",
    title: "Header Strict-Transport-Security (HSTS) belum dipasang atau tidak aktif",
    description: "Browser belum dipaksa untuk selalu mengakses situs lewat HTTPS pada kunjungan berikutnya (atau max-age bernilai 0).",
    remediation: "Tambahkan header Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    cweId: "CWE-319",
    validate: (val) => {
      if (!val) return { valid: false };
      const match = /\bmax-age\s*=\s*(\d+)/i.exec(val);
      const maxAge = match ? Number(match[1]) : 0;
      return { valid: Number.isFinite(maxAge) && maxAge > 0 };
    },
  },
  {
    header: "x-frame-options",
    ruleId: "HDR_XFO_MISSING",
    severity: "medium",
    title: "Header X-Frame-Options (atau CSP frame-ancestors) belum dipasang",
    description: "Halaman berisiko disematkan dalam iframe tersembunyi untuk serangan clickjacking.",
    remediation: "Tambahkan header X-Frame-Options: DENY atau SAMEORIGIN (atau frame-ancestors di CSP).",
    cweId: "CWE-1021",
    validate: (val, headers) => {
      if (val && /^(deny|sameorigin)$/i.test(val.trim())) {
        return { valid: true };
      }
      const csp = headers.get("content-security-policy") ?? "";
      if (/\bframe-ancestors\b/i.test(csp)) {
        return {
          valid: true,
          displayValue: val ?? "(protected via CSP frame-ancestors)",
        };
      }
      return { valid: false };
    },
  },
  {
    header: "x-content-type-options",
    ruleId: "HDR_XCTO_MISSING",
    severity: "low",
    title: "Header X-Content-Type-Options tidak bernilai nosniff",
    description: "Browser dapat mencoba menebak tipe MIME konten sehingga membuka celah MIME-sniffing.",
    remediation: "Tambahkan header X-Content-Type-Options: nosniff.",
    cweId: "CWE-16",
    validate: (val) => ({ valid: Boolean(val && val.toLowerCase().includes("nosniff")) }),
  },
  {
    header: "referrer-policy",
    ruleId: "HDR_REFERRER_MISSING",
    severity: "low",
    title: "Header Referrer-Policy belum diatur",
    description: "URL lengkap (termasuk parameter query) berpotensi bocor ke situs eksternal lewat header Referer.",
    remediation: "Tambahkan header Referrer-Policy: strict-origin-when-cross-origin.",
    cweId: "CWE-200",
  },
  {
    header: "permissions-policy",
    ruleId: "HDR_PERMISSIONS_MISSING",
    severity: "low",
    title: "Header Permissions-Policy belum diatur",
    description: "Fitur sensitif browser seperti kamera, mikrofon, dan geolokasi tidak dibatasi secara eksplisit.",
    remediation: "Tambahkan header Permissions-Policy untuk menonaktifkan fitur browser yang tidak dipakai aplikasi.",
    cweId: "CWE-693",
  },
];

function isPrivateIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (
    !Number.isInteger(a) || !Number.isInteger(b) || !Number.isInteger(c) || !Number.isInteger(d) ||
    a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255
  ) {
    return true;
  }
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p))) {
    return true;
  }
  const [a, b, c, d] = parts.map((p) => Number(p));
  return isPrivateIpv4Octets(a, b, c, d);
}

function groupsToIpv4Private(hi: number, lo: number): boolean {
  const a = (hi >> 8) & 0xff;
  const b = hi & 0xff;
  const c = (lo >> 8) & 0xff;
  const d = lo & 0xff;
  return isPrivateIpv4Octets(a, b, c, d);
}

function parseIpv6Groups(rawIp: string): number[] | null {
  let normalized = rawIp.trim().toLowerCase();
  if (normalized.includes("%")) {
    return null;
  }

  // Konversi akhiran IPv4 tertanam (misalnya ::ffff:127.0.0.1 atau 64:ff9b::127.0.0.1) ke 2 grup hex
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
    const ipv4Part = normalized.slice(lastColon + 1);
    const octets = ipv4Part.split(".");
    if (octets.length !== 4 || octets.some((p) => !/^\d{1,3}$/.test(p))) {
      return null;
    }
    const nums = octets.map((p) => Number(p));
    if (nums.some((n) => n < 0 || n > 255)) {
      return null;
    }
    const hi = ((nums[0] << 8) | nums[1]).toString(16);
    const lo = ((nums[2] << 8) | nums[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) {
    return null;
  }

  let groupStrings: string[];
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    const missing = 8 - left.length - right.length;
    if (missing < 1) {
      return null;
    }
    groupStrings = [...left, ...Array<string>(missing).fill("0"), ...right];
  } else {
    groupStrings = normalized.split(":");
    if (groupStrings.length !== 8) {
      return null;
    }
  }

  const groups: number[] = [];
  for (const part of groupStrings) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) {
      return null;
    }
    groups.push(parseInt(part, 16));
  }

  return groups;
}

export function isPrivateIp(ip: string): boolean {
  const cleaned = ip.replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!cleaned || cleaned.includes("%")) {
    return true;
  }

  const ipVersion = net.isIP(cleaned);

  if (ipVersion === 4) {
    return isPrivateIpv4(cleaned);
  }

  if (ipVersion === 6) {
    const groups = parseIpv6Groups(cleaned);
    if (!groups) {
      return true;
    }

    const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;

    // :: (unspecified) & ::1 (loopback)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      if (g6 === 0 && (g7 === 0 || g7 === 1)) {
        return true;
      }
      // IPv4-compatible ::/96
      return groupsToIpv4Private(g6, g7);
    }

    // IPv4-mapped ::ffff:0:0/96
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
      return groupsToIpv4Private(g6, g7);
    }

    // IPv4-translated ::ffff:0:0:0/96
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
      return groupsToIpv4Private(g6, g7);
    }

    // NAT64 well-known 64:ff9b::/96
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return groupsToIpv4Private(g6, g7);
    }

    // NAT64 local-use 64:ff9b:1::/48
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) {
      return true;
    }

    // Discard-only 100::/64
    if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) {
      return true;
    }

    // Teredo 2001:0000::/32 & Documentation 2001:db8::/32
    if (g0 === 0x2001 && (g1 === 0x0000 || g1 === 0x0db8)) {
      return true;
    }

    // 6to4 2002::/16 (menyematkan IPv4 pada g1 & g2)
    if (g0 === 0x2002) {
      return groupsToIpv4Private(g1, g2);
    }

    // Unique Local Address fc00::/7
    if ((g0 & 0xfe00) === 0xfc00) {
      return true;
    }

    // Link-local fe80::/10 & Site-local (deprecated) fec0::/10
    if ((g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0) {
      return true;
    }

    // Multicast ff00::/8
    if ((g0 & 0xff00) === 0xff00) {
      return true;
    }

    return false;
  }

  return true;
}

export async function assertSafePublicUrl(
  rawUrl: string,
  lookupFn: DnsLookupLike = (hostname) => dns.lookup(hostname, { all: true })
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`URL tidak valid: "${rawUrl}"`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Protokol tidak diizinkan: "${parsed.protocol}". Hanya http dan https yang didukung.`);
  }

  if (parsed.username || parsed.password) {
    throw new Error("URL tidak diizinkan memuat kredensial (username/password).");
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa")
  ) {
    throw new Error(`Akses SSRF diblokir: hostname lokal "${host || parsed.hostname}" tidak diizinkan.`);
  }

  if (net.isIP(host) !== 0) {
    if (isPrivateIp(host)) {
      throw new Error(`Akses SSRF diblokir: alamat IP privat/lokal "${host}" tidak diizinkan.`);
    }
    return parsed;
  }

  const records = await lookupFn(host);
  if (!records || records.length === 0) {
    throw new Error(`Hostname "${host}" tidak dapat di-resolve melalui DNS.`);
  }

  for (const record of records) {
    if (isPrivateIp(record.address)) {
      throw new Error(
        `Akses SSRF diblokir: domain "${host}" mengarah ke IP privat/lokal (${record.address}).`
      );
    }
  }

  return parsed;
}

async function cancelBodySafely(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Abaikan jika stream sudah ditutup atau bukan stream nyata (mock test)
  }
}

async function readBodyUpTo(response: Response, maxBytes: number): Promise<string> {
  if (!response.body || typeof response.body.getReader !== "function") {
    return (await response.text()).slice(0, maxBytes);
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) {
        break;
      }
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new TextDecoder("utf-8", { fatal: false }).decode(merged);
}

async function fetchWithSafeRedirects(
  validatedStartUrl: URL,
  timeoutMs: number,
  maxRedirects: number,
  fetchFn: FetchLike,
  lookupFn: DnsLookupLike
): Promise<{ response: Response; finalUrl: string }> {
  let currentUrl = validatedStartUrl.toString();

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let response: Response;
    try {
      response = await fetchFn(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "user-agent": "GateGuard-MCP/1.0 (Passive Security Auditor)",
        },
      });
    } finally {
      clearTimeout(timer);
    }

    const isRedirect = [301, 302, 303, 307, 308].includes(response.status);
    const locationHeader = response.headers.get("location");

    if (isRedirect && locationHeader) {
      await cancelBodySafely(response);
      if (hop === maxRedirects) {
        throw new Error(`Terlalu banyak redirect (maksimal ${maxRedirects}).`);
      }
      const nextUrl = new URL(locationHeader, currentUrl).toString();
      currentUrl = (await assertSafePublicUrl(nextUrl, lookupFn)).toString();
      continue;
    }

    return { response, finalUrl: currentUrl };
  }

  throw new Error(`Terlalu banyak redirect (maksimal ${maxRedirects}).`);
}

async function probeSensitiveFiles(
  origin: string,
  timeoutMs: number,
  fetchFn: FetchLike
): Promise<Finding[]> {
  const probes: Array<{
    path: string;
    ruleId: string;
    title: string;
    matcher: (body: string) => boolean;
  }> = [
    {
      path: "/.env",
      ruleId: "EXPOSURE_DOT_ENV",
      title: "File sensitif /.env dapat diakses publik",
      matcher: (body) => /^[A-Z0-9_]{2,}\s*=\s*\S+/m.test(body),
    },
    {
      path: "/.git/config",
      ruleId: "EXPOSURE_GIT_CONFIG",
      title: "Metadata repositori /.git/config terbuka ke publik",
      matcher: (body) => body.includes("[core]") && body.includes("repositoryformatversion"),
    },
  ];

  const findings: Finding[] = [];

  for (const probe of probes) {
    const targetUrl = `${origin}${probe.path}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(timeoutMs, 3000));
    try {
      const res = await fetchFn(targetUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "user-agent": "GateGuard-MCP/1.0 (Passive Security Auditor)",
        },
      });
      const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
      if (res.status === 200 && !contentType.includes("text/html")) {
        const text = await readBodyUpTo(res, MAX_PROBE_BODY_BYTES);
        if (probe.matcher(text)) {
          findings.push({
            id: `${probe.ruleId}:${origin}`,
            ruleId: probe.ruleId,
            category: "exposure",
            severity: "critical",
            title: probe.title,
            description: `Server mengembalikan isi ${probe.path} dengan status HTTP 200. Hal ini dapat membocorkan kredensial atau konfigurasi internal.`,
            remediation: `Blokir akses publik ke ${probe.path} di konfigurasi web server / reverse proxy dan segera rotasi kredensial yang terdampak.`,
            cweId: "CWE-538",
            location: { url: targetUrl },
            patchable: false,
          });
        }
      } else {
        await cancelBodySafely(res);
      }
    } catch {
      // Abaikan error jaringan pada probe opsional agar audit utama tetap selesai
    } finally {
      clearTimeout(timer);
    }
  }

  return findings;
}

function setBoundedCache(key: string, result: UrlAuditResult): void {
  const now = Date.now();
  if (urlAuditCache.size >= MAX_CACHE_ENTRIES) {
    for (const [entryKey, entryVal] of urlAuditCache.entries()) {
      if (entryVal.expiresAt <= now) {
        urlAuditCache.delete(entryKey);
      }
    }
    while (urlAuditCache.size >= MAX_CACHE_ENTRIES) {
      const oldestKey = urlAuditCache.keys().next().value;
      if (oldestKey === undefined) break;
      urlAuditCache.delete(oldestKey);
    }
  }
  urlAuditCache.set(key, { expiresAt: now + CACHE_TTL_MS, result: structuredClone(result) });
}

export function clearUrlAuditCache(): void {
  urlAuditCache.clear();
}

export async function auditUrlSecurity(
  rawUrl: string,
  options: UrlAuditOptions = {}
): Promise<UrlAuditResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const checkSensitiveFiles = options.checkSensitiveFiles ?? true;
  const fetchFn = options.fetchFn ?? fetch;
  const lookupFn = options.lookupFn ?? ((hostname) => dns.lookup(hostname, { all: true }));

  const validatedInput = await assertSafePublicUrl(rawUrl, lookupFn);
  const cacheKey = `${validatedInput.toString()}|sensitive:${checkSensitiveFiles}`;

  if (!options.bypassCache) {
    const hit = urlAuditCache.get(cacheKey);
    if (hit) {
      if (hit.expiresAt > Date.now()) {
        return { ...structuredClone(hit.result), cached: true };
      }
      urlAuditCache.delete(cacheKey);
    }
  }

  const { response, finalUrl } = await fetchWithSafeRedirects(
    validatedInput,
    timeoutMs,
    maxRedirects,
    fetchFn,
    lookupFn
  );

  // Kita hanya membutuhkan status & headers; tutup body agar tidak menyedot payload besar
  await cancelBodySafely(response);

  const finalParsed = new URL(finalUrl);
  const findings: Finding[] = [];
  const headersAudit: HeaderAuditItem[] = [];

  const sslStatus: UrlAuditResult["sslStatus"] =
    finalParsed.protocol === "https:" ? "https" : "http_only";

  if (sslStatus === "http_only") {
    findings.push({
      id: `SSL_NO_HTTPS:${finalParsed.origin}`,
      ruleId: "SSL_NO_HTTPS",
      category: "ssl",
      severity: "high",
      title: "Website tidak menggunakan HTTPS",
      description: "Lalu lintas data dikirim tanpa enkripsi TLS sehingga rentan disadap atau dimodifikasi di jaringan.",
      remediation: "Aktifkan sertifikat TLS/SSL dan alihkan seluruh trafik HTTP (port 80) ke HTTPS (port 443).",
      cweId: "CWE-319",
      location: { url: finalUrl },
      patchable: false,
    });
  }

  for (const rule of REQUIRED_HEADERS) {
    const rawValue = response.headers.get(rule.header);
    let isValid: boolean;
    let displayValue: string | null = rawValue;

    if (rule.validate) {
      const checked = rule.validate(rawValue, response.headers);
      isValid = checked.valid;
      if (checked.displayValue !== undefined) {
        displayValue = checked.displayValue;
      }
    } else {
      isValid = rawValue !== null && rawValue.trim().length > 0;
    }

    headersAudit.push({
      header: rule.header,
      present: isValid,
      value: displayValue,
      severity: rule.severity,
      recommendation: rule.remediation,
    });

    if (!isValid) {
      findings.push({
        id: `${rule.ruleId}:${finalParsed.origin}`,
        ruleId: rule.ruleId,
        category: "headers",
        severity: rule.severity,
        title: rule.title,
        description: rule.description,
        remediation: rule.remediation,
        cweId: rule.cweId,
        location: { url: finalUrl },
        patchable: false,
      });
    }
  }

  const acao = response.headers.get("access-control-allow-origin")?.trim() ?? "";
  const acac = response.headers.get("access-control-allow-credentials")?.trim().toLowerCase() ?? "";
  let corsStatus: UrlAuditResult["corsStatus"] = "restricted_or_absent";

  if (acao === "*" && acac === "true") {
    corsStatus = "wildcard_with_credentials";
    findings.push({
      id: `CORS_WILDCARD_CREDENTIALS:${finalParsed.origin}`,
      ruleId: "CORS_WILDCARD_CREDENTIALS",
      category: "cors",
      severity: "high",
      title: "Konfigurasi CORS wildcard (*) dikombinasikan dengan credentials",
      description: "Access-Control-Allow-Origin: * bersama Allow-Credentials: true sangat berisiko membuka kebocoran data lintas domain.",
      remediation: "Ganti wildcard (*) dengan daftar origin frontend resmi yang diizinkan secara eksplisit.",
      cweId: "CWE-942",
      location: { url: finalUrl },
      evidence: `Access-Control-Allow-Origin: ${acao}; Access-Control-Allow-Credentials: ${acac}`,
      patchable: false,
    });
  } else if (acao === "*") {
    corsStatus = "wildcard";
    findings.push({
      id: `CORS_WILDCARD:${finalParsed.origin}`,
      ruleId: "CORS_WILDCARD",
      category: "cors",
      severity: "medium",
      title: "Konfigurasi CORS terbuka untuk semua domain (*)",
      description: "Header Access-Control-Allow-Origin: * mengizinkan situs mana pun membaca respons dari endpoint ini.",
      remediation: "Batasi Access-Control-Allow-Origin hanya ke domain aplikasi yang membutuhkan jika endpoint tidak bersifat publik penuh.",
      cweId: "CWE-942",
      location: { url: finalUrl },
      evidence: `Access-Control-Allow-Origin: ${acao}`,
      patchable: false,
    });
  }

  if (checkSensitiveFiles) {
    const exposureFindings = await probeSensitiveFiles(finalParsed.origin, timeoutMs, fetchFn);
    findings.push(...exposureFindings);
  }

  const scored = calculateSecurityScore(findings);

  const result: UrlAuditResult = {
    inputUrl: rawUrl,
    finalUrl,
    statusCode: response.status,
    score: scored.score,
    grade: scored.grade,
    summary: scored.summary,
    sslStatus,
    corsStatus,
    headersAudit,
    findings,
    disclaimers: [
      "Audit URL bersifat pasif (hanya membaca respons HTTP standar tanpa simulasi serangan aktif).",
      "Skor tinggi tidak menjamin aplikasi bebas dari celah logika bisnis atau kerentanan di balik halaman login.",
    ],
    cached: false,
  };

  if (!options.bypassCache) {
    setBoundedCache(cacheKey, result);
  }

  return result;
}