import { z } from "zod";
import { generateSecurityPatchWithAi } from "@gateguard/agent";
import { MemoryWorkspace, normalizeWorkspacePath } from "@gateguard/core";
import { apiJson, readJsonBodySafe } from "@/lib/apiUtils";
import {
  AiConfigInputSchema,
  AiConfigValidationError,
  buildValidatedAiConfigAsync,
  MAX_WORKSPACE_PAYLOAD_BYTES,
  sanitizeSecretError,
  WorkspaceFilesSchema,
  WorkspaceFindingSchema,
} from "@/lib/aiApiUtils";
import { checkRateLimit, getClientIp, RATE_LIMIT_MAX_REQUESTS } from "@/lib/rateLimit";

export const runtime = "nodejs";

const WorkspacePatchRequestSchema = z.object({
  rootLabel: z.string().trim().min(1).max(200).optional().default("browser-workspace"),
  files: WorkspaceFilesSchema,
  finding: WorkspaceFindingSchema,
  aiConfig: AiConfigInputSchema,
  verifyRescan: z.boolean().optional().default(true),
  language: z.enum(["id", "en"]).optional().default("id"),
});

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const limit = checkRateLimit(`workspace-patch:${ip}`);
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

  const parsed = WorkspacePatchRequestSchema.safeParse(bodyRes.data);
  if (!parsed.success) {
    return apiJson(
      { error: parsed.error.issues[0]?.message ?? "Payload AI patch tidak valid." },
      { status: 400 }
    );
  }

  const userApiKey = parsed.data.aiConfig.apiKey;
  let stage: "validate" | "run" = "validate";

  try {
    const filePath = parsed.data.finding.location?.file;
    if (!filePath) {
      return apiJson(
        { error: "Temuan tidak memiliki lokasi file untuk dibuatkan patch." },
        { status: 400 }
      );
    }

    const normalizedPath = normalizeWorkspacePath(filePath);
    const workspace = new MemoryWorkspace(parsed.data.files, {
      rootLabel: parsed.data.rootLabel,
    });

    if (!(await workspace.exists(normalizedPath))) {
      return apiJson(
        { error: `File "${normalizedPath}" tidak ditemukan di workspace.` },
        { status: 404 }
      );
    }

    const originalContent = await workspace.readFile(normalizedPath);
    const aiConfig = await buildValidatedAiConfigAsync(parsed.data.aiConfig);

    const normalizedFinding = {
      ...parsed.data.finding,
      location: {
        ...parsed.data.finding.location,
        file: normalizedPath,
      },
    };

    stage = "run";
    // Dijalankan pada MemoryWorkspace sementara untuk menghasilkan diff & verifikasi re-scan
    // tanpa pernah menyentuh disk server atau GitHub.
    const patchResult = await generateSecurityPatchWithAi(
      aiConfig,
      workspace,
      normalizedFinding,
      {
        apply: true,
        verifyRescan: parsed.data.verifyRescan,
        maxAttempts: 2,
        language: parsed.data.language,
      }
    );

    const modifiedContent =
      patchResult.status === "applied"
        ? await workspace.readFile(normalizedPath)
        : originalContent;

    return apiJson(
      {
        ...patchResult,
        originalContent,
        modifiedContent,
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
        error: sanitizeSecretError(err, "Gagal menghasilkan patch AI.", [userApiKey]),
      },
      { status }
    );
  }
}
