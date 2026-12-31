import { z } from "zod";

export const AI_PROVIDER_IDS = [
  "gemini",
  "openai",
  "anthropic",
  "groq",
  "openrouter",
  "ollama",
  "openai-compatible",
] as const;

export type AiProviderId = (typeof AI_PROVIDER_IDS)[number];

export interface AiProviderDescriptor {
  id: AiProviderId;
  label: string;
  requiresApiKey: boolean;
  defaultModel: string;
  defaultBaseUrl: string;
  freeTierFriendly: boolean;
}

export const AI_PROVIDER_REGISTRY: Record<AiProviderId, AiProviderDescriptor> = {
  gemini: {
    id: "gemini",
    label: "Google Gemini (BYOK)",
    requiresApiKey: true,
    defaultModel: "gemini-3.5-flash-lite",
    defaultBaseUrl: "https://generativelanguage.googleapis.com/v1beta",
    freeTierFriendly: true,
  },
  groq: {
    id: "groq",
    label: "Groq Cloud (BYOK)",
    requiresApiKey: true,
    defaultModel: "llama-3.3-70b-versatile",
    defaultBaseUrl: "https://api.groq.com/openai/v1",
    freeTierFriendly: true,
  },
  openrouter: {
    id: "openrouter",
    label: "OpenRouter (BYOK)",
    requiresApiKey: true,
    defaultModel: "meta-llama/llama-3.3-70b-instruct:free",
    defaultBaseUrl: "https://openrouter.ai/api/v1",
    freeTierFriendly: true,
  },
  ollama: {
    id: "ollama",
    label: "Ollama (Local LLM)",
    requiresApiKey: false,
    defaultModel: "qwen2.5-coder:7b",
    defaultBaseUrl: "http://127.0.0.1:11434/v1",
    freeTierFriendly: true,
  },
  openai: {
    id: "openai",
    label: "OpenAI (BYOK)",
    requiresApiKey: true,
    defaultModel: "gpt-4o-mini",
    defaultBaseUrl: "https://api.openai.com/v1",
    freeTierFriendly: false,
  },
  anthropic: {
    id: "anthropic",
    label: "Anthropic Claude (BYOK)",
    requiresApiKey: true,
    defaultModel: "claude-3-5-haiku-latest",
    defaultBaseUrl: "https://api.anthropic.com/v1",
    freeTierFriendly: false,
  },
  "openai-compatible": {
    id: "openai-compatible",
    label: "Custom OpenAI-Compatible Endpoint",
    requiresApiKey: false,
    defaultModel: "gpt-4o-mini",
    defaultBaseUrl: "",
    freeTierFriendly: true,
  },
};

export interface AiChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface AiProviderConfig {
  provider: AiProviderId;
  apiKey?: string;
  model?: string;
  baseUrl?: string;
  timeoutMs?: number;
  temperature?: number;
  maxTokens?: number;
  fetchFn?: typeof fetch;
}

export interface AiUsageMetrics {
  inputTokens?: number;
  outputTokens?: number;
  totalTokens?: number;
}

export interface AiCompletionResult {
  provider: AiProviderId;
  model: string;
  text: string;
  usage?: AiUsageMetrics;
}

const DEFAULT_TIMEOUT_MS = 45_000;
const DEFAULT_MAX_TOKENS = 2_048;

export function sanitizeProviderError(raw: string, apiKey?: string): string {
  let clean = raw.replace(/\s+/g, " ").trim();
  const trimmedKey = apiKey?.trim();
  if (trimmedKey && trimmedKey.length >= 6) {
    clean = clean.split(trimmedKey).join("[REDACTED_API_KEY]");
  }
  clean = clean.replace(/(?:Bearer|x-goog-api-key|x-api-key)\s+[A-Za-z0-9._\-+/=]+/gi, "[REDACTED_AUTH]");
  return clean.length > 350 ? `${clean.slice(0, 347)}...` : clean;
}

export function normalizeProviderBaseUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Base URL penyedia AI tidak valid: "${rawUrl}".`);
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Base URL penyedia AI hanya mengizinkan protokol http atau https.");
  }

  if (parsed.username || parsed.password) {
    throw new Error("Base URL penyedia AI tidak boleh menyertakan kredensial di dalam URL.");
  }

  return parsed.toString().replace(/\/+$/, "");
}

function resolveRuntimeConfig(config: AiProviderConfig): {
  provider: AiProviderId;
  apiKey: string;
  model: string;
  baseUrl: string;
  timeoutMs: number;
  temperature: number;
  maxTokens: number;
  fetchFn: typeof fetch;
} {
  const descriptor = AI_PROVIDER_REGISTRY[config.provider];
  if (!descriptor) {
    throw new Error(`Penyedia AI tidak dikenal: "${String(config.provider)}".`);
  }

  const apiKey = (config.apiKey ?? "").trim();
  if (descriptor.requiresApiKey && !apiKey) {
    throw new Error(`API key wajib diisi untuk penyedia "${descriptor.label}".`);
  }

  const rawBaseUrl = (config.baseUrl ?? descriptor.defaultBaseUrl).trim();
  if (!rawBaseUrl) {
    throw new Error(`baseUrl wajib diisi untuk penyedia "${descriptor.label}".`);
  }

  const baseUrl = normalizeProviderBaseUrl(rawBaseUrl);
  const model = (config.model ?? descriptor.defaultModel).trim();
  if (!model) {
    throw new Error(`Nama model AI tidak boleh kosong untuk penyedia "${descriptor.label}".`);
  }

  return {
    provider: config.provider,
    apiKey,
    model,
    baseUrl,
    timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    temperature: config.temperature ?? 0.1,
    maxTokens: config.maxTokens ?? DEFAULT_MAX_TOKENS,
    fetchFn: config.fetchFn ?? fetch,
  };
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchFn: typeof fetch
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: controller.signal });
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new Error(`Permintaan ke API AI timeout setelah ${timeoutMs}ms.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export async function completeChat(
  config: AiProviderConfig,
  messages: AiChatMessage[],
  options: { jsonMode?: boolean } = {}
): Promise<AiCompletionResult> {
  if (!messages || messages.length === 0) {
    throw new Error("Daftar pesan AI tidak boleh kosong.");
  }

  const rt = resolveRuntimeConfig(config);

  if (rt.provider === "gemini") {
    return callGemini(rt, messages, options.jsonMode ?? false);
  }

  if (rt.provider === "anthropic") {
    return callAnthropic(rt, messages);
  }

  return callOpenAiCompatible(rt, messages, options.jsonMode ?? false);
}

async function callGemini(
  rt: ReturnType<typeof resolveRuntimeConfig>,
  messages: AiChatMessage[],
  jsonMode: boolean
): Promise<AiCompletionResult> {
  const systemParts = messages
    .filter((m) => m.role === "system")
    .map((m) => ({ text: m.content }));

  const contents = messages
    .filter((m) => m.role !== "system")
    .map((m) => ({
      role: m.role === "assistant" ? "model" : "user",
      parts: [{ text: m.content }],
    }));

  if (contents.length === 0) {
    contents.push({ role: "user", parts: [{ text: "Lanjutkan analisis." }] });
  }

  const url = `${rt.baseUrl}/models/${encodeURIComponent(rt.model)}:generateContent`;
  const body: Record<string, unknown> = {
    contents,
    generationConfig: {
      temperature: rt.temperature,
      maxOutputTokens: rt.maxTokens,
      ...(jsonMode ? { responseMimeType: "application/json" } : {}),
    },
  };

  if (systemParts.length > 0) {
    body.systemInstruction = { parts: systemParts };
  }

  const res = await fetchWithTimeout(
    url,
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-goog-api-key": rt.apiKey,
      },
      body: JSON.stringify(body),
    },
    rt.timeoutMs,
    rt.fetchFn
  );

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(
      `Gemini API error (HTTP ${res.status}): ${sanitizeProviderError(errText, rt.apiKey)}`
    );
  }

  const data = (await res.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    usageMetadata?: {
      promptTokenCount?: number;
      candidatesTokenCount?: number;
      totalTokenCount?: number;
    };
  };

  const text = (data.candidates?.[0]?.content?.parts ?? [])
    .map((p) => p.text ?? "")
    .join("")
    .trim();

  if (!text) {
    throw new Error("Gemini API mengembalikan respons kosong.");
  }

  return {
    provider: rt.provider,
    model: rt.model,
    text,
    usage: data.usageMetadata
      ? {
          inputTokens: data.usageMetadata.promptTokenCount,
          outputTokens: data.usageMetadata.candidatesTokenCount,
          totalTokens: data.usageMetadata.totalTokenCount,
        }
      : undefined,
  };
}

async function callAnthropic(
  rt: ReturnType<typeof resolveRuntimeConfig>,
  messages: AiChatMessage[]
): Promise<AiCompletionResult> {
  const systemText = messages
    .filter((m) => m.role === "system")
    .map((m) => m.content)
    .join("\n\n")
    .trim();

  const chatMessages = messages
    .filter((m) => m.role !== "system")
    .map((m) => ({
      role: m.role === "assistant" ? "assistant" : "user",
      content: m.content,
    }));

  const url = `${rt.baseUrl}/messages`;
  const body: Record<string, unknown> = {
    model: rt.model,
    max_tokens: rt.maxTokens,
    temperature: rt.temperature,
    messages: chatMessages,
  };

  if (systemText) {
    body.system = systemText;
  }

  const res = await fetchWithTimeout(
    url,
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": rt.apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify(body),
    },
    rt.timeoutMs,
    rt.fetchFn
  );

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(
      `Anthropic API error (HTTP ${res.status}): ${sanitizeProviderError(errText, rt.apiKey)}`
    );
  }

  const data = (await res.json()) as {
    content?: Array<{ type?: string; text?: string }>;
    usage?: { input_tokens?: number; output_tokens?: number };
  };

  const text = (data.content ?? [])
    .filter((block) => block.type === "text" && typeof block.text === "string")
    .map((block) => block.text ?? "")
    .join("")
    .trim();

  if (!text) {
    throw new Error("Anthropic API mengembalikan respons kosong.");
  }

  return {
    provider: rt.provider,
    model: rt.model,
    text,
    usage: data.usage
      ? {
          inputTokens: data.usage.input_tokens,
          outputTokens: data.usage.output_tokens,
          totalTokens:
            (data.usage.input_tokens ?? 0) + (data.usage.output_tokens ?? 0),
        }
      : undefined,
  };
}

async function callOpenAiCompatible(
  rt: ReturnType<typeof resolveRuntimeConfig>,
  messages: AiChatMessage[],
  jsonMode: boolean
): Promise<AiCompletionResult> {
  const url = `${rt.baseUrl}/chat/completions`;
  const headers: Record<string, string> = {
    "content-type": "application/json",
  };

  if (rt.apiKey) {
    headers.authorization = `Bearer ${rt.apiKey}`;
  }
  if (rt.provider === "openrouter") {
    headers["http-referer"] = "https://gateguard.local";
    headers["x-title"] = "GateGuard AI Security Workbench";
  }

  const body: Record<string, unknown> = {
    model: rt.model,
    temperature: rt.temperature,
    max_tokens: rt.maxTokens,
    messages: messages.map((m) => ({ role: m.role, content: m.content })),
  };

  if (jsonMode && (rt.provider === "openai" || rt.provider === "groq")) {
    body.response_format = { type: "json_object" };
  }

  const res = await fetchWithTimeout(
    url,
    {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    },
    rt.timeoutMs,
    rt.fetchFn
  );

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(
      `${rt.provider} API error (HTTP ${res.status}): ${sanitizeProviderError(errText, rt.apiKey)}`
    );
  }

  const data = (await res.json()) as {
    choices?: Array<{ message?: { content?: string | null } }>;
    usage?: {
      prompt_tokens?: number;
      completion_tokens?: number;
      total_tokens?: number;
    };
  };

  const text = (data.choices?.[0]?.message?.content ?? "").trim();
  if (!text) {
    throw new Error(`${rt.provider} API mengembalikan respons kosong.`);
  }

  return {
    provider: rt.provider,
    model: rt.model,
    text,
    usage: data.usage
      ? {
          inputTokens: data.usage.prompt_tokens,
          outputTokens: data.usage.completion_tokens,
          totalTokens: data.usage.total_tokens,
        }
      : undefined,
  };
}

export function extractJsonFromText(rawText: string): string {
  const trimmed = rawText.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenced?.[1]) {
    return fenced[1].trim();
  }

  const firstBrace = trimmed.indexOf("{");
  const lastBrace = trimmed.lastIndexOf("}");
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    return trimmed.slice(firstBrace, lastBrace + 1);
  }

  const firstBracket = trimmed.indexOf("[");
  const lastBracket = trimmed.lastIndexOf("]");
  if (firstBracket !== -1 && lastBracket > firstBracket) {
    return trimmed.slice(firstBracket, lastBracket + 1);
  }

  return trimmed;
}

export async function completeJson<TSchema extends z.ZodType>(
  config: AiProviderConfig,
  messages: AiChatMessage[],
  schema: TSchema
): Promise<{ data: z.output<TSchema>; raw: AiCompletionResult }> {
  const raw = await completeChat(config, messages, { jsonMode: true });
  const extracted = extractJsonFromText(raw.text);

  let parsed: unknown;
  try {
    parsed = JSON.parse(extracted);
  } catch (err) {
    throw new Error(
      `Respons AI bukan JSON valid: ${err instanceof Error ? err.message : "parse error"}`
    );
  }

  const validated = schema.safeParse(parsed);
  if (!validated.success) {
    const firstIssue = validated.error.issues[0];
    throw new Error(
      `Struktur JSON dari AI tidak sesuai skema (${firstIssue?.path.join(".") || "root"}: ${firstIssue?.message ?? "invalid"}).`
    );
  }

  return { data: validated.data, raw };
}