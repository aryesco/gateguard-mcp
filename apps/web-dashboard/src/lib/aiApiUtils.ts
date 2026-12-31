import net from "node:net";
import { z } from "zod";
import {
  AI_PROVIDER_IDS,
  AI_PROVIDER_REGISTRY,
  type AiProviderConfig,
} from "@gateguard/agent";
import { isPrivateIp } from "@gateguard/core";
import { sanitizePublicErrorMessage } from "./apiUtils";

export const MAX_WORKSPACE_PAYLOAD_BYTES = 3 * 1024 * 1024; // 3 MB
export const MAX_WORKSPACE_FILES = 250;
export const MAX_SINGLE_FILE_CHARS = 250_000;

export const AiConfigInputSchema = z.object({
  provider: z.enum(AI_PROVIDER_IDS),
  apiKey: z.string().trim().max(512).optional().default(""),
  model: z.string().trim().max(160).optional(),
  baseUrl: z.string().trim().max(512).optional(),
  temperature: z.number().min(0).max(1).optional(),
});

export type AiConfigInput = z.infer<typeof AiConfigInputSchema>;

export const WorkspaceFindingSchema = z.object({
  id: z.string().min(1).max(400),
  ruleId: z.string().min(1).max(120),
  category: z.enum([
    "headers",
    "ssl",
    "cors",
    "exposure",
    "reputation",
    "secret",
    "sast",
    "dependency_cve",
    "malware_hash",
  ]),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  title: z.string().min(1).max(400),
  description: z.string().min(1).max(4000),
  remediation: z.string().min(1).max(4000),
  cweId: z.string().max(40).optional(),
  cveIds: z.array(z.string().max(64)).max(20).optional(),
  location: z
    .object({
      file: z.string().max(500).optional(),
      lineStart: z.number().int().min(1).optional(),
      lineEnd: z.number().int().min(1).optional(),
      url: z.string().max(2048).optional(),
    })
    .optional(),
  evidence: z.string().max(2000).optional(),
  patchable: z.boolean().default(true),
});

export const WorkspaceFilesSchema = z
  .record(z.string().min(1).max(500), z.string().max(MAX_SINGLE_FILE_CHARS))
  .refine(
    (obj) => Object.keys(obj).length <= MAX_WORKSPACE_FILES,
    `Jumlah file maksimal per pemindaian adalah ${MAX_WORKSPACE_FILES} file.`
  );

function assertSafeProviderBaseUrl(provider: AiConfigInput["provider"], rawBaseUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawBaseUrl);
  } catch {
    throw new Error("Base URL penyedia AI tidak valid.");
  }

  if (parsed.username || parsed.password) {
    throw new Error("Base URL penyedia AI tidak boleh menyertakan kredensial.");
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1";
  const allowLocalProvider = provider === "ollama" || provider === "openai-compatible";

  if (isLoopback) {
    if (!allowLocalProvider) {
      throw new Error("Endpoint localhost hanya diizinkan untuk penyedia Ollama atau Custom Local.");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("Protokol baseUrl harus http atau https.");
    }
    return parsed.toString().replace(/\/+$/, "");
  }

  if (parsed.protocol !== "https:") {
    throw new Error("Base URL penyedia AI eksternal wajib menggunakan HTTPS.");
  }

  if (
    host === "metadata.google.internal" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    (net.isIP(host) !== 0 && isPrivateIp(host))
  ) {
    throw new Error("Base URL mengarah ke alamat jaringan internal yang diblokir (SSRF guard).");
  }

  return parsed.toString().replace(/\/+$/, "");
}

export function buildValidatedAiConfig(input: AiConfigInput): AiProviderConfig {
  const descriptor = AI_PROVIDER_REGISTRY[input.provider];
  const apiKey = input.apiKey.trim();

  if (descriptor.requiresApiKey && !apiKey) {
    throw new Error(`API key wajib diisi untuk ${descriptor.label}.`);
  }

  const rawBaseUrl = (input.baseUrl?.trim() || descriptor.defaultBaseUrl).trim();
  if (!rawBaseUrl) {
    throw new Error(`Base URL wajib diisi untuk ${descriptor.label}.`);
  }

  const safeBaseUrl = assertSafeProviderBaseUrl(input.provider, rawBaseUrl);

  return {
    provider: input.provider,
    apiKey: apiKey || undefined,
    model: input.model?.trim() || descriptor.defaultModel,
    baseUrl: safeBaseUrl,
    temperature: input.temperature ?? 0.1,
    timeoutMs: 45_000,
  };
}

export function sanitizeSecretError(
  err: unknown,
  fallback: string,
  extraSecrets: Array<string | undefined> = []
): string {
  let msg = sanitizePublicErrorMessage(err, fallback);
  for (const secret of extraSecrets) {
    const trimmed = secret?.trim();
    if (trimmed && trimmed.length >= 6) {
      msg = msg.split(trimmed).join("[REDACTED]");
    }
  }
  return msg;
}