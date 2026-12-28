import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { assertWithinWorkspace, maskSecret } from "../src/guards.js";
import {
  assertSafePublicUrl,
  auditUrlSecurity,
  clearUrlAuditCache,
  isPrivateIp,
} from "../src/urlAuditor.js";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  clearUrlAuditCache();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("Stage 1 Hardening — guards.ts", () => {
  it("menyensor secret pendek sepenuhnya dan membatasi eksposur secret sedang/panjang", () => {
    expect(maskSecret("short1234567")).toBe("****");
    expect(maskSecret("medium1234567")).toBe("me****67");
    expect(maskSecret("sk_live_1234567890abcdef")).toBe("sk_l****cdef");
  });

  it("mengizinkan file valid berawalan '..' di dalam workspace dan menolak traversal", () => {
    const workspace = createTempDir("gg-ws-");
    const allowed = assertWithinWorkspace(workspace, "..env");
    expect(allowed).toBe(path.resolve(workspace, "..env"));

    expect(() => assertWithinWorkspace(workspace, "../outside.txt")).toThrow(/Akses ditolak/i);
  });

  it("memblokir symlink/junction yang mengarah ke luar workspace", () => {
    const workspace = createTempDir("gg-ws-");
    const outside = createTempDir("gg-outside-");
    fs.writeFileSync(path.join(outside, "secret.txt"), "top-secret");

    const linkPath = path.join(workspace, "escape-link");
    const linkType = process.platform === "win32" ? "junction" : "dir";
    fs.symlinkSync(outside, linkPath, linkType);

    expect(() => assertWithinWorkspace(workspace, "escape-link/secret.txt")).toThrow(
      /Akses ditolak/i
    );
  });
});

describe("Stage 1 Hardening — urlAuditor.ts", () => {
  it("memblokir variasi IPv6 privat/khusus, IPv4 dokumentasi, dan zone ID", () => {
    const blockedIps = [
      "0:0:0:0:0:0:0:1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "64:ff9b::127.0.0.1",
      "64:ff9b::7f00:1",
      "2002:7f00:0001::",
      "2001:0000:4136:e378::1",
      "2001:db8::1",
      "fe80::1%eth0",
      "192.0.2.1",
      "198.51.100.5",
      "198.18.0.1",
    ];

    for (const ip of blockedIps) {
      expect(isPrivateIp(ip), `Seharusnya memblokir ${ip}`).toBe(true);
    }

    expect(isPrivateIp("1.1.1.1")).toBe(false);
    expect(isPrivateIp("2606:4700:4700::1111")).toBe(false);
  });

  it("memblokir trailing dot localhost, .home.arpa, dan URL berkredensial", async () => {
    const dummyLookup = async () => [{ address: "93.184.216.34" }];

    await expect(assertSafePublicUrl("http://localhost./", dummyLookup)).rejects.toThrow(/SSRF/i);
    await expect(assertSafePublicUrl("https://router.home.arpa/", dummyLookup)).rejects.toThrow(
      /SSRF/i
    );
    await expect(
      assertSafePublicUrl("https://admin:secret@example.com/", dummyLookup)
    ).rejects.toThrow(/kredensial/i);
  });

  it("memvalidasi nilai HSTS > 0, menolak XFO tidak valid, dan mengakui CSP frame-ancestors", async () => {
    let lookupCalls = 0;
    const lookupFn = async () => {
      lookupCalls += 1;
      return [{ address: "93.184.216.34" }];
    };

    const fetchFn = async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/.env") || url.endsWith("/.git/config")) {
        return new Response("Not Found", { status: 404 });
      }
      return new Response("ok", {
        status: 200,
        headers: {
          "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
          "strict-transport-security": "max-age=0",
          "x-frame-options": "ALLOWALL",
          "x-content-type-options": "nosniff",
          "referrer-policy": "strict-origin-when-cross-origin",
          "permissions-policy": "camera=()",
        },
      });
    };

    const result = await auditUrlSecurity("https://secure-test.example/", {
      bypassCache: true,
      lookupFn,
      fetchFn: fetchFn as typeof fetch,
    });

    expect(lookupCalls).toBe(1);

    const hsts = result.headersAudit.find((h) => h.header === "strict-transport-security");
    expect(hsts?.present).toBe(false);

    const xfo = result.headersAudit.find((h) => h.header === "x-frame-options");
    expect(xfo?.present).toBe(true);

    expect(result.findings.every((f) => f.patchable === false)).toBe(true);
  });

  it("membatasi pembacaan stream probeSensitiveFiles maksimal 4 KB agar tahan OOM", async () => {
    let chunksEmitted = 0;

    const fetchFn = async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/.env")) {
        const stream = new ReadableStream<Uint8Array>({
          pull(controller) {
            chunksEmitted += 1;
            const prefix = chunksEmitted === 1 ? "API_KEY=secret_value\n" : "";
            const chunkText = prefix + "A".repeat(2048);
            controller.enqueue(new TextEncoder().encode(chunkText));
            if (chunksEmitted >= 50) {
              controller.close();
            }
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      }
      if (url.endsWith("/.git/config")) {
        return new Response("Not Found", { status: 404 });
      }
      return new Response("ok", { status: 200 });
    };

    const result = await auditUrlSecurity("https://stream-test.example/", {
      bypassCache: true,
      lookupFn: async () => [{ address: "93.184.216.34" }],
      fetchFn: fetchFn as typeof fetch,
    });

    expect(result.findings.some((f) => f.ruleId === "EXPOSURE_DOT_ENV")).toBe(true);
    expect(chunksEmitted).toBeLessThanOrEqual(4);
  });
});