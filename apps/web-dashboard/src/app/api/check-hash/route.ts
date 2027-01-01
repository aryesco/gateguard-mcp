import { z } from "zod";
import { checkFileHash } from "@gateguard/core";
import { apiJson, readJsonBodySafe, sanitizePublicErrorMessage } from "@/lib/apiUtils";
import { checkRateLimit, getClientIp, RATE_LIMIT_MAX_REQUESTS } from "@/lib/rateLimit";

export const runtime = "nodejs";

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/i;

const CheckHashRequestSchema = z.object({
  sha256: z
    .string()
    .trim()
    .regex(SHA256_HEX_REGEX, "Format SHA-256 harus 64 karakter heksadesimal."),
  expectedSha256: z
    .string()
    .trim()
    .refine(
      (val) => val.length === 0 || SHA256_HEX_REGEX.test(val),
      "Format Expected SHA-256 harus 64 karakter heksadesimal."
    )
    .optional(),
});

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const limit = checkRateLimit(`check-hash:${ip}`);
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

  const parsed = CheckHashRequestSchema.safeParse(bodyResult.data);
  if (!parsed.success) {
    return apiJson(
      { error: parsed.error.issues[0]?.message ?? "Input SHA-256 tidak valid." },
      { status: 400 }
    );
  }

  try {
    const expected =
      parsed.data.expectedSha256 && parsed.data.expectedSha256.length > 0
        ? parsed.data.expectedSha256.toLowerCase()
        : undefined;

    const result = await checkFileHash({
      sha256: parsed.data.sha256.toLowerCase(),
      expectedSha256: expected,
    });

    return apiJson(result, {
      headers: {
        "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
        "X-RateLimit-Remaining": String(limit.remaining),
      },
    });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : "";
    const isClientError = /SHA-256 tidak valid/i.test(rawMsg);
    if (isClientError) {
      return apiJson(
        { error: sanitizePublicErrorMessage(err, "Format SHA-256 tidak valid.") },
        { status: 400 }
      );
    }

    return apiJson(
      { error: "Gagal memeriksa hash ke layanan threat intelligence. Silakan coba lagi." },
      { status: 502 }
    );
  }
}
