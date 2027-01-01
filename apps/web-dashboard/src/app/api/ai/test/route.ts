import { completeChat } from "@gateguard/agent";
import { apiJson, readJsonBodySafe } from "@/lib/apiUtils";
import {
  AiConfigInputSchema,
  AiConfigValidationError,
  buildValidatedAiConfigAsync,
  sanitizeSecretError,
} from "@/lib/aiApiUtils";
import { checkRateLimit, getClientIp, RATE_LIMIT_MAX_REQUESTS } from "@/lib/rateLimit";

export const runtime = "nodejs";

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const limit = checkRateLimit(`ai-test:${ip}`);
  if (!limit.allowed) {
    return apiJson(
      { error: `Terlalu banyak permintaan. Coba lagi dalam ${limit.retryAfterSec} detik.` },
      { status: 429, headers: { "Retry-After": String(limit.retryAfterSec) } }
    );
  }

  const bodyRes = await readJsonBodySafe(request, 16 * 1024);
  if (!bodyRes.ok) return bodyRes.response;

  const parsed = AiConfigInputSchema.safeParse(bodyRes.data);
  if (!parsed.success) {
    return apiJson(
      { error: parsed.error.issues[0]?.message ?? "Konfigurasi AI tidak valid." },
      { status: 400 }
    );
  }

  const userApiKey = parsed.data.apiKey;

  try {
    const config = await buildValidatedAiConfigAsync(parsed.data);
    const startedAt = Date.now();
    const res = await completeChat(
      { ...config, maxTokens: 256, timeoutMs: 30_000 },
      [
        { role: "system", content: "You are GateGuard AI healthcheck. Reply concisely." },
        { role: "user", content: "Reply with: OK" },
      ]
    );

    return apiJson(
      {
        ok: true,
        provider: res.provider,
        model: res.model,
        latencyMs: Date.now() - startedAt,
        reply: res.text.slice(0, 80),
      },
      {
        headers: {
          "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
          "X-RateLimit-Remaining": String(limit.remaining),
        },
      }
    );
  } catch (err) {
    const status = err instanceof AiConfigValidationError ? 400 : 502;
    return apiJson(
      {
        ok: false,
        error: sanitizeSecretError(err, "Gagal terhubung ke API AI.", [userApiKey]),
      },
      { status }
    );
  }
}
