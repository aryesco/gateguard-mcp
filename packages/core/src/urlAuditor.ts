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

const urlAuditCache = new Map<string, { expiresAt: number; result: UrlAuditResult }>();

const REQUIRED_HEADERS: Array<{
  header: string;
  ruleId: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  cweId: string;
  validate?: (value: string) => boolean;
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
    title: "Header Strict-Transport-Security (HSTS) belum dipasang",
    description: "Browser belum dipaksa untuk selalu mengakses situs lewat HTTPS pada kunjungan berikutnya.",
    remediation: "Tambahkan header Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    cweId: "CWE-319",
  },
  {
    header: "x-frame-options",
    ruleId: "HDR_XFO_MISSING",
    severity: "medium",
    title: "Header X-Frame-Options belum dipasang",
    description: "Halaman berisiko disematkan dalam iframe tersembunyi untuk serangan clickjacking.",
    remediation: "Tambahkan header X-Frame-Options: DENY atau SAMEORIGIN (atau frame-ancestors di CSP).",
    cweId: "CWE-1021",
  },
  {
    header: "x-content-type-options",
    ruleId: "HDR_XCTO_MISSING",
    severity: "low",
    title: "Header X-Content-Type-Options tidak bernilai nosniff",
    description: "Browser dapat mencoba menebak tipe MIME konten sehingga membuka celah MIME-sniffing.",
    remediation: "Tambahkan header X-Content-Type-Options: nosniff.",
    cweId: "CWE-16",
    validate: (val) => val.toLowerCase().includes("nosniff"),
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

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true;
  return false;
}

export function isPrivateIp(ip: string): boolean {
  const cleaned = ip.replace(/^\[|\]$/g, "").trim().toLowerCase();
  const ipVersion = net.isIP(cleaned);

  if (ipVersion === 4) {
    return isPrivateIpv4(cleaned);
  }

  if (ipVersion === 6) {
    if (cleaned === "::1" || cleaned === "::") return true;
    if (/^f[cd][0-9a-f]{2}:/.test(cleaned)) return true;
    if (/^fe[89ab][0-9a-f]:/.test(cleaned)) return true;

    if (cleaned.startsWith("::ffff:")) {
      const mapped = cleaned.slice(7);
      if (mapped.includes(".")) {
        return isPrivateIpv4(mapped);
      }
      if (/^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(mapped)) {
        const [hiHex, loHex] = mapped.split(":");
        const hi = parseInt(hiHex, 16);
        const lo = parseInt(loHex, 16);
        const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        return isPrivateIpv4(dotted);
      }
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

  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new Error(`Akses SSRF diblokir: hostname lokal "${host}" tidak diizinkan.`);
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

async function fetchWithSafeRedirects(
  startUrl: string,
  timeoutMs: number,
  maxRedirects: number,
  fetchFn: FetchLike,
  lookupFn: DnsLookupLike
): Promise<{ response: Response; finalUrl: string }> {
  let currentUrl = (await assertSafePublicUrl(startUrl, lookupFn)).toString();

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
        const text = (await res.text()).slice(0, 4096);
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
            patchable: true,
          });
        }
      }
    } catch {
      // Abaikan error jaringan pada probe opsional agar audit utama tetap selesai
    } finally {
      clearTimeout(timer);
    }
  }

  return findings;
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
    if (hit && hit.expiresAt > Date.now()) {
      return { ...hit.result, cached: true };
    }
  }

  const { response, finalUrl } = await fetchWithSafeRedirects(
    validatedInput.toString(),
    timeoutMs,
    maxRedirects,
    fetchFn,
    lookupFn
  );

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
      patchable: true,
    });
  }

  for (const rule of REQUIRED_HEADERS) {
    const rawValue = response.headers.get(rule.header);
    const isValid = rawValue !== null && (rule.validate ? rule.validate(rawValue) : rawValue.trim().length > 0);

    headersAudit.push({
      header: rule.header,
      present: isValid,
      value: rawValue,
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
        patchable: true,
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
      patchable: true,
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
      patchable: true,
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
    urlAuditCache.set(cacheKey, { expiresAt: Date.now() + CACHE_TTL_MS, result });
  }

  return result;
}