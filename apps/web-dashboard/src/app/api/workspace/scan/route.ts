import { z } from "zod";
import { runAutonomousAudit } from "@gateguard/agent";
import { MemoryWorkspace } from "@gateguard/core";
import { apiJson, readJsonBodySafe } from "@/lib/apiUtils";
import {
  AiConfigInputSchema,
  AiConfigValidationError,
  buildValidatedAiConfigAsync,
  MAX_WORKSPACE_PAYLOAD_BYTES,
  sanitizeSecretError,
  WorkspaceFilesSchema,
} from "@/lib/aiApiUtils";
import { checkRateLimit, getClientIp, RATE_LIMIT_MAX_REQUESTS } from "@/lib/rateLimit";

export const runtime = "nodejs";

const WorkspaceScanRequestSchema = z.object({
  rootLabel: z.string().trim().min(1).max(200).optional().default("browser-workspace"),
  files: WorkspaceFilesSchema,
  includeDependencies: z.boolean().optional().default(true),
  includeAiTriage: z.boolean().optional().default(true),
  includeSemanticAudit: z.boolean().optional().default(false),
  language: z.enum(["id", "en"]).optional().default("id"),
  aiConfig: AiConfigInputSchema.nullable().optional(),
});

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const limit = checkRateLimit(`workspace-scan:${ip}`);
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

  const bodyRes = await readJsonBodySafe(request, MAX_WORKSPACE_PAYLOAD_BYTES);
  if (!bodyRes.ok) return bodyRes.response;

  const parsed = WorkspaceScanRequestSchema.safeParse(bodyRes.data);
  if (!parsed.success) {
    return apiJson(
      { error: parsed.error.issues[0]?.message ?? "Payload workspace scan tidak valid." },
      { status: 400 }
    );
  }

  const userApiKey = parsed.data.aiConfig?.apiKey;
  let stage: "validate" | "run" = "validate";

  try {
    const workspace = new MemoryWorkspace(parsed.data.files, {
      rootLabel: parsed.data.rootLabel,
    });
    const aiConfig = parsed.data.aiConfig
      ? await buildValidatedAiConfigAsync(parsed.data.aiConfig)
      : null;

    stage = "run";
    const result = await runAutonomousAudit(aiConfig, {
      workspace,
      includeDependencies: parsed.data.includeDependencies,
      includeAiTriage: Boolean(aiConfig) && parsed.data.includeAiTriage,
      includeSemanticAudit: Boolean(aiConfig) && parsed.data.includeSemanticAudit,
      language: parsed.data.language,
    });

    return apiJson(
      {
        ...result,
        scannedAt: new Date().toISOString(),
        filesCount: Object.keys(parsed.data.files).length,
      },
      {
        headers: {
          "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
          "X-RateLimit-Remaining": String(limit.remaining),
        },
      }
    );
  } catch (err) {
    const status = stage === "validate" || err instanceof AiConfigValidationError ? 400 : 502;
    return apiJson(
      {
        error: sanitizeSecretError(err, "Pemindaian workspace gagal dijalankan.", [userApiKey]),
      },
      { status }
    );
  }
}
