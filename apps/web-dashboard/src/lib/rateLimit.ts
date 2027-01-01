import net from "node:net";

interface RateEntry {
  count: number;
  resetAt: number;
}

const store = new Map<string, RateEntry>();
const WINDOW_MS = 60_000; // 1 menit
export const RATE_LIMIT_MAX_REQUESTS = 20;
const MAX_STORE_ENTRIES = 5000;

function extractValidIp(raw: string | null, pickLast = false): string | null {
  if (!raw) return null;
  const parts = raw
    .split(",")
    .map((p) => p.trim().replace(/^\[|\]$/g, ""))
    .filter((p) => p.length > 0 && p.length <= 64);

  if (parts.length === 0) return null;
  const ordered = pickLast ? [...parts].reverse() : parts;

  for (const candidate of ordered) {
    if (net.isIP(candidate) !== 0) {
      return candidate.toLowerCase();
    }
  }
  return null;
}

export function getClientIp(request: Request): string {
  // Hanya percaya header proxy spesifik platform jika runtime benar-benar berjalan di platform tersebut
  if (process.env.VERCEL) {
    const vercelIp = extractValidIp(request.headers.get("x-vercel-forwarded-for"));
    if (vercelIp) return vercelIp;
  }

  if (process.env.GATEGUARD_TRUST_CLOUDFLARE === "true") {
    const cfIp = extractValidIp(request.headers.get("cf-connecting-ip"));
    if (cfIp) return cfIp;
  }

  return (
    extractValidIp(request.headers.get("x-real-ip")) ??
    extractValidIp(request.headers.get("x-forwarded-for"), true) ??
    "unknown"
  );
}

function pruneStoreIfNeeded(now: number): void {
  if (store.size < MAX_STORE_ENTRIES) return;

  for (const [k, v] of store.entries()) {
    if (v.resetAt <= now) {
      store.delete(k);
    }
  }

  while (store.size >= MAX_STORE_ENTRIES) {
    const oldestKey = store.keys().next().value;
    if (oldestKey === undefined) break;
    store.delete(oldestKey);
  }
}

export function checkRateLimit(key: string): {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
} {
  const now = Date.now();
  const entry = store.get(key);

  if (!entry || entry.resetAt <= now) {
    store.delete(key);
    pruneStoreIfNeeded(now);
    store.set(key, { count: 1, resetAt: now + WINDOW_MS });
    return { allowed: true, remaining: RATE_LIMIT_MAX_REQUESTS - 1, retryAfterSec: 0 };
  }

  if (entry.count >= RATE_LIMIT_MAX_REQUESTS) {
    const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  entry.count += 1;
  return {
    allowed: true,
    remaining: RATE_LIMIT_MAX_REQUESTS - entry.count,
    retryAfterSec: 0,
  };
}

export function clearRateLimitStore(): void {
  store.clear();
}
