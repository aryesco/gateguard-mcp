import { beforeEach, describe, expect, it } from "vitest";
import { auditUrlSecurity, clearUrlAuditCache } from "../src/urlAuditor.js";

const publicLookup = async () => [{ address: "93.184.216.34" }];

describe("auditUrlSecurity — Passive Surface Extractor", () => {
  beforeEach(() => {
    clearUrlAuditCache();
  });

  it("mengekstrak tech stack, cookie metadata tanpa nilai, form insecure, script eksternal, dan API paths", async () => {
    const html = `<!doctype html>
      <html>
        <head>
          <title>Toko Demo App</title>
          <meta name="generator" content="CustomCMS 2.1" />
          <script src="https://cdn.example.net/lib.js"></script>
          <script src="https://cdn.example.net/safe.js" integrity="sha384-abc123"></script>
          <script>window.__NEXT_DATA__ = {}; fetch("/api/v1/orders");</script>
        </head>
        <body>
          <form action="http://insecure.example.com/login" method="POST"></form>
          <form action="/api/auth/logout" method="POST"></form>
        </body>
      </html>`;

    const headers = new Headers({
      "content-type": "text/html; charset=utf-8",
      server: "nginx/1.25",
      "x-powered-by": "Next.js",
      "x-vercel-id": "sin1::demo",
      "set-cookie": "session_id=SUPER_SECRET_TOKEN_123; HttpOnly; Secure; SameSite=Lax",
    });

    const mockFetch: typeof fetch = async () => new Response(html, { status: 200, headers });

    const res = await auditUrlSecurity("https://demo.example.com", {
      checkSensitiveFiles: false,
      bypassCache: true,
      fetchFn: mockFetch,
      lookupFn: publicLookup,
    });

    expect(res.surface).toBeDefined();
    expect(res.surface?.pageTitle).toBe("Toko Demo App");
    expect(res.surface?.serverHeader).toBe("nginx/1.25");
    expect(res.surface?.detectedTechnologies).toEqual(
      expect.arrayContaining(["Next.js", "Vercel", "CustomCMS 2.1"])
    );
    expect(res.surface?.cookies).toEqual([
      { name: "session_id", httpOnly: true, secure: true, sameSite: "lax" },
    ]);
    // Pastikan nilai rahasia cookie tidak pernah ikut masuk ke hasil surface
    expect(JSON.stringify(res.surface)).not.toContain("SUPER_SECRET_TOKEN_123");
    expect(res.surface?.formsCount).toBe(2);
    expect(res.surface?.insecureFormActions).toEqual(["http://insecure.example.com/login"]);
    expect(res.surface?.externalScripts).toEqual([
      { src: "https://cdn.example.net/lib.js", hasIntegrity: false },
      { src: "https://cdn.example.net/safe.js", hasIntegrity: true },
    ]);
    expect(res.surface?.inlineScriptsCount).toBe(1);
    expect(res.surface?.exposedApiPaths).toEqual(
      expect.arrayContaining(["/api/v1/orders", "/api/auth/logout"])
    );
    expect(res.surface?.truncated).toBe(false);
  });

  it("membatasi pembacaan HTML besar sesuai maxSurfaceBytes dan menandai truncated=true", async () => {
    const hugeHtml = `<html><head><title>Huge</title></head><body>${"A".repeat(4000)}</body></html>`;
    const mockFetch: typeof fetch = async () =>
      new Response(hugeHtml, {
        status: 200,
        headers: { "content-type": "text/html" },
      });

    const res = await auditUrlSecurity("https://huge.example.com", {
      checkSensitiveFiles: false,
      bypassCache: true,
      maxSurfaceBytes: 512,
      fetchFn: mockFetch,
      lookupFn: publicLookup,
    });

    expect(res.surface?.htmlSampledBytes).toBeLessThanOrEqual(512);
    expect(res.surface?.truncated).toBe(true);
    expect(res.surface?.pageTitle).toBe("Huge");
  });

  it("tidak mem-parse HTML untuk respons non-HTML (mis. JSON)", async () => {
    const mockFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json", "cf-ray": "12345-SIN" },
      });

    const res = await auditUrlSecurity("https://api.example.com/health", {
      checkSensitiveFiles: false,
      bypassCache: true,
      fetchFn: mockFetch,
      lookupFn: publicLookup,
    });

    expect(res.surface?.htmlSampledBytes).toBe(0);
    expect(res.surface?.detectedTechnologies).toContain("Cloudflare");
    expect(res.surface?.formsCount).toBe(0);
  });
});