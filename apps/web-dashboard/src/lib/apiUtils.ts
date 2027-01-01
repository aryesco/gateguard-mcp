import { NextResponse } from "next/server";

const DEFAULT_MAX_BODY_BYTES = 16 * 1024; // 16 KB
const MAX_ERROR_LEN = 300;

export type JsonReadResult =
  | { ok: true; data: unknown }
  | { ok: false; response: NextResponse };

export function apiJson(
  payload: unknown,
  init?: { status?: number; headers?: Record<string, string> }
): NextResponse {
  return NextResponse.json(payload, {
    status: init?.status ?? 200,
    headers: {
      "Cache-Control": "no-store, max-age=0",
      ...(init?.headers ?? {}),
    },
  });
}

export async function readJsonBodySafe(
  request: Request,
  maxBytes = DEFAULT_MAX_BODY_BYTES
): Promise<JsonReadResult> {
  const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
  if (!contentType.includes("application/json")) {
    return {
      ok: false,
      response: apiJson(
        { error: "Header Content-Type harus application/json." },
        { status: 415 }
      ),
    };
  }

  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader) {
    const declaredSize = Number(contentLengthHeader);
    if (Number.isFinite(declaredSize) && declaredSize > maxBytes) {
      return {
        ok: false,
        response: apiJson(
          { error: "Ukuran payload JSON melebihi batas maksimal yang diizinkan." },
          { status: 413 }
        ),
      };
    }
  }

  if (!request.body) {
    return {
      ok: false,
      response: apiJson({ error: "Body JSON tidak boleh kosong." }, { status: 400 }),
    };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return {
          ok: false,
          response: apiJson(
            { error: "Ukuran payload JSON melebihi batas maksimal yang diizinkan." },
            { status: 413 }
          ),
        };
      }
      chunks.push(value);
    }
  } catch {
    return {
      ok: false,
      response: apiJson({ error: "Gagal membaca body permintaan." }, { status: 400 }),
    };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const rawText = new TextDecoder("utf-8", { fatal: false }).decode(merged);
  try {
    const data: unknown = JSON.parse(rawText);
    return { ok: true, data };
  } catch {
    return {
      ok: false,
      response: apiJson({ error: "Body JSON tidak valid." }, { status: 400 }),
    };
  }
}

export function sanitizePublicErrorMessage(err: unknown, fallback: string): string {
  let msg = err instanceof Error ? err.message : fallback;
  const secrets = [process.env.VIRUSTOTAL_API_KEY, process.env.ABUSECH_AUTH_KEY]
    .map((v) => (typeof v === "string" ? v.trim() : ""))
    .filter((v) => v.length >= 8);

  for (const secret of secrets) {
    msg = msg.split(secret).join("[REDACTED]");
    const encoded = encodeURIComponent(secret);
    if (encoded !== secret) {
      msg = msg.split(encoded).join("[REDACTED]");
    }
  }

  msg = msg.replace(/\r?\n+/g, " ").trim();
  if (!msg) return fallback;
  if (msg.length > MAX_ERROR_LEN) {
    return `${msg.slice(0, MAX_ERROR_LEN - 3)}...`;
  }
  return msg;
}
