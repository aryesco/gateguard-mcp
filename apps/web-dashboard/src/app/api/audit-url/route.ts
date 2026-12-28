import { NextResponse } from "next/server";
import { z } from "zod";
import {
  auditUrlSecurity,
  calculateSecurityScore,
  checkUrlReputation,
  type Finding,
} from "@gateguard/core";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";

export const runtime = "nodejs";

const AuditUrlRequestSchema = z.object({
  url: z.string().trim().min(1, "URL wajib diisi."),
  checkReputation: z.boolean().optional().default(true),
  checkSensitiveFiles: z.boolean().optional().default(true),
});

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const limit = checkRateLimit(`audit-url:${ip}`);
  if (!limit.allowed) {
    return NextResponse.json(
      { error: `Terlalu banyak permintaan. Coba lagi dalam ${limit.retryAfterSec} detik.` },
      { status: 429, headers: { "Retry-After": String(limit.retryAfterSec) } }
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Body JSON tidak valid." }, { status: 400 });
  }

  const parsed = AuditUrlRequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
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
    }

    const scored = calculateSecurityScore(combinedFindings);

    return NextResponse.json({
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
      findings: combinedFindings,
      disclaimers,
      cached: audit.cached,
      auditedAt: new Date().toISOString(),
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Gagal melakukan audit URL.";
    const isClientError = /SSRF|Protokol|URL tidak valid|DNS|redirect/i.test(message);
    return NextResponse.json({ error: message }, { status: isClientError ? 400 : 502 });
  }
}