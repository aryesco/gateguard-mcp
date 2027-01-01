import { z } from "zod";
import {
  auditUrlSecurity,
  calculateSecurityScore,
  checkUrlReputation,
  type Finding,
} from "@gateguard/core";
import { apiJson, readJsonBodySafe, sanitizePublicErrorMessage } from "@/lib/apiUtils";
import { checkRateLimit, getClientIp, RATE_LIMIT_MAX_REQUESTS } from "@/lib/rateLimit";

export const runtime = "nodejs";

const AuditUrlRequestSchema = z.object({
  url: z
    .string()
    .trim()
    .min(1, "URL wajib diisi.")
    .max(2048, "URL terlalu panjang (maksimal 2048 karakter)."),
  checkReputation: z.boolean().optional().default(true),
  checkSensitiveFiles: z.boolean().optional().default(true),
});

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const limit = checkRateLimit(`audit-url:${ip}`);
  if (!limit.allowed) {
    return apiJson(
      { error: `Terlalu banyak permintaan. Coba lagi dalam ${limit.retryAfterSec} detik.` },
      {
        status: 429,
        headers: {
          "Retry-After": String(limit.retryAfterSec),
          "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
          "X-RateLimit-Remaining": "0",
        },
      }
    );
  }

  const bodyResult = await readJsonBodySafe(request);
  if (!bodyResult.ok) {
    return bodyResult.response;
  }

  const parsed = AuditUrlRequestSchema.safeParse(bodyResult.data);
  if (!parsed.success) {
    return apiJson(
      { error: parsed.error.issues[0]?.message ?? "Input URL tidak valid." },
      { status: 400 }
    );
  }

  try {
    const audit = await auditUrlSecurity(parsed.data.url, {
      checkSensitiveFiles: parsed.data.checkSensitiveFiles,
    });

    let reputation: Awaited<ReturnType<typeof checkUrlReputation>> | null = null;
    const combinedFindings: Finding[] = [...audit.findings];
    const disclaimers = [...audit.disclaimers];

    if (parsed.data.checkReputation) {
      try {
        reputation = await checkUrlReputation(audit.finalUrl);
        disclaimers.push(reputation.disclaimer);

        if (reputation.reputation === "malicious") {
          combinedFindings.push({
            id: `REPUTATION_URL_MALICIOUS:${audit.finalUrl}`,
            ruleId: "REPUTATION_URL_MALICIOUS",
            category: "reputation",
            severity: "critical",
            title: "URL tercatat berbahaya di database ancaman publik",
            description: `URL ${audit.finalUrl} terdeteksi berbahaya (${reputation.detectionsCount} deteksi) pada sumber threat intelligence.`,
            remediation:
              "Segera periksa apakah domain atau server disusupi, bersihkan file berbahaya, lalu ajukan peninjauan ulang.",
            location: { url: audit.finalUrl },
            patchable: false,
          });
        }
      } catch {
        disclaimers.push(
          "Pemeriksaan reputasi URL eksternal sedang tidak tersedia; hasil audit keamanan header, SSL, dan CORS tetap ditampilkan."
        );
      }
    }

    const dedupMap = new Map<string, Finding>();
    for (const f of combinedFindings) {
      if (!dedupMap.has(f.id)) {
        dedupMap.set(f.id, f);
      }
    }
    const uniqueFindings = Array.from(dedupMap.values());
    const scored = calculateSecurityScore(uniqueFindings);

    return apiJson(
      {
        inputUrl: audit.inputUrl,
        finalUrl: audit.finalUrl,
        statusCode: audit.statusCode,
        score: scored.score,
        grade: scored.grade,
        summary: scored.summary,
        sslStatus: audit.sslStatus,
        corsStatus: audit.corsStatus,
        headersAudit: audit.headersAudit,
        reputation,
        findings: uniqueFindings,
        surface: audit.surface,
        disclaimers,
        cached: audit.cached,
        auditedAt: new Date().toISOString(),
      },
      {
        headers: {
          "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
          "X-RateLimit-Remaining": String(limit.remaining),
        },
      }
    );
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : "";
    const isClientError = /SSRF|Protokol|URL tidak valid|kredensial|DNS|redirect/i.test(rawMsg);
    if (isClientError) {
      return apiJson(
        { error: sanitizePublicErrorMessage(err, "Input URL tidak valid atau diblokir.") },
        { status: 400 }
      );
    }

    return apiJson(
      {
        error:
          "Gagal menghubungi situs target untuk diaudit (timeout, WAF/firewall, atau gangguan jaringan).",
      },
      { status: 502 }
    );
  }
}
