import { z } from "zod";
import {
  analyzeThreatWithAi,
  analyzeUrlWithAi,
  completeChat,
  redactSecretsForLlm,
} from "@gateguard/agent";
import type { UrlAuditResult } from "@gateguard/core";
import { apiJson, readJsonBodySafe } from "@/lib/apiUtils";
import {
  AiConfigInputSchema,
  buildValidatedAiConfig,
  sanitizeSecretError,
} from "@/lib/aiApiUtils";
import { checkRateLimit, getClientIp, RATE_LIMIT_MAX_REQUESTS } from "@/lib/rateLimit";

export const runtime = "nodejs";

const AnalyzeRequestSchema = z.discriminatedUnion("mode", [
  z.object({
    mode: z.literal("url"),
    aiConfig: AiConfigInputSchema,
    language: z.enum(["id", "en"]).optional().default("id"),
    urlAudit: z.record(z.string(), z.unknown()),
  }),
  z.object({
    mode: z.literal("threat"),
    aiConfig: AiConfigInputSchema,
    language: z.enum(["id", "en"]).optional().default("id"),
    threatReport: z.record(z.string(), z.unknown()),
  }),
  z.object({
    mode: z.literal("chat"),
    aiConfig: AiConfigInputSchema,
    language: z.enum(["id", "en"]).optional().default("id"),
    prompt: z.string().trim().min(1, "Instruksi tidak boleh kosong.").max(4000),
    activeFilePath: z.string().max(500).optional(),
    activeFileContent: z.string().max(40_000).optional(),
    findingsSummary: z.string().max(12_000).optional(),
  }),
]);

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const limit = checkRateLimit(`ai-analyze:${ip}`);
  if (!limit.allowed) {
    return apiJson(
      { error: `Terlalu banyak permintaan. Coba lagi dalam ${limit.retryAfterSec} detik.` },
      { status: 429, headers: { "Retry-After": String(limit.retryAfterSec) } }
    );
  }

  const bodyRes = await readJsonBodySafe(request, 256 * 1024);
  if (!bodyRes.ok) return bodyRes.response;

  const parsed = AnalyzeRequestSchema.safeParse(bodyRes.data);
  if (!parsed.success) {
    return apiJson(
      { error: parsed.error.issues[0]?.message ?? "Payload analisis AI tidak valid." },
      { status: 400 }
    );
  }

  const userApiKey = parsed.data.aiConfig.apiKey;

  try {
    const config = buildValidatedAiConfig(parsed.data.aiConfig);

    if (parsed.data.mode === "url") {
      const analysis = await analyzeUrlWithAi(
        config,
        parsed.data.urlAudit as unknown as UrlAuditResult,
        { language: parsed.data.language }
      );
      return apiJson(
        { mode: "url", analysis },
        {
          headers: {
            "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
            "X-RateLimit-Remaining": String(limit.remaining),
          },
        }
      );
    }

    if (parsed.data.mode === "threat") {
      const analysis = await analyzeThreatWithAi(config, parsed.data.threatReport, {
        language: parsed.data.language,
      });
      return apiJson(
        { mode: "threat", analysis },
        {
          headers: {
            "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
            "X-RateLimit-Remaining": String(limit.remaining),
          },
        }
      );
    }

    const contextBlocks: string[] = [];
    if (parsed.data.findingsSummary) {
      contextBlocks.push(
        `RINGKASAN TEMUAN SAAT INI:\n${redactSecretsForLlm(parsed.data.findingsSummary)}`
      );
    }
    if (parsed.data.activeFilePath && parsed.data.activeFileContent) {
      contextBlocks.push(
        `FILE AKTIF (${parsed.data.activeFilePath}, secret telah disamarkan):\n\`\`\`\n${redactSecretsForLlm(parsed.data.activeFileContent.slice(0, 12_000))}\n\`\`\``
      );
    }

    const chatRes = await completeChat(config, [
      {
        role: "system",
        content:
          parsed.data.language === "id"
            ? "Anda adalah GateGuard AI Security Workbench Assistant. Jawab secara ringkas, konkret, dan fokus pada analisis keamanan, penjelasan kerentanan, serta langkah perbaikan kode."
            : "You are the GateGuard AI Security Workbench Assistant. Respond concisely and concretely, focusing on security analysis, vulnerability explanation, and remediation steps.",
      },
      {
        role: "user",
        content:
          contextBlocks.length > 0
            ? `${contextBlocks.join("\n\n")}\n\nPERTANYAAN / PERINTAH USER:\n${parsed.data.prompt}`
            : parsed.data.prompt,
      },
    ]);

    return apiJson(
      {
        mode: "chat",
        reply: chatRes.text,
        provider: chatRes.provider,
        model: chatRes.model,
        usage: chatRes.usage,
      },
      {
        headers: {
          "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
          "X-RateLimit-Remaining": String(limit.remaining),
        },
      }
    );
  } catch (err) {
    return apiJson(
      {
        error: sanitizeSecretError(err, "Analisis AI gagal dijalankan.", [userApiKey]),
      },
      { status: 502 }
    );
  }
}