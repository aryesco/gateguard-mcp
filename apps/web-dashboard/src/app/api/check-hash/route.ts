import { NextResponse } from "next/server";
import { z } from "zod";
import { checkFileHash } from "@gateguard/core";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";

export const runtime = "nodejs";

const CheckHashRequestSchema = z.object({
  sha256: z
    .string()
    .trim()
    .regex(/^[a-f0-9]{64}$/i, "Format SHA-256 harus 64 karakter heksadesimal."),
  expectedSha256: z.string().trim().optional(),
});

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const limit = checkRateLimit(`check-hash:${ip}`);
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

  const parsed = CheckHashRequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: parsed.error.issues[0]?.message ?? "Input SHA-256 tidak valid." },
      { status: 400 }
    );
  }

  try {
    const expected =
      parsed.data.expectedSha256 && parsed.data.expectedSha256.length > 0
        ? parsed.data.expectedSha256
        : undefined;

    const result = await checkFileHash({
      sha256: parsed.data.sha256,
      expectedSha256: expected,
    });

    return NextResponse.json(result);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Gagal memeriksa hash file.";
    const isClientError = /SHA-256 tidak valid/i.test(message);
    return NextResponse.json({ error: message }, { status: isClientError ? 400 : 502 });
  }
}