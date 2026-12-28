import { beforeEach, describe, expect, it } from "vitest";
import {
  assertSafePublicUrl,
  auditUrlSecurity,
  clearUrlAuditCache,
  isPrivateIp,
  type DnsLookupLike,
  type FetchLike,
} from "../src/index.js";

const mockPublicDns: DnsLookupLike = async () => [{ address: "93.184.216.34" }];

describe("SSRF Protection", () => {
  it("mendeteksi IP privat, loopback, metadata cloud, dan IPv6 lokal", () => {
    expect(isPrivateIp("127.0.0.1")).toBe(true);
    expect(isPrivateIp("10.0.0.5")).toBe(true);
    expect(isPrivateIp("169.254.169.254")).toBe(true);
    expect(isPrivateIp("192.168.1.1")).toBe(true);
    expect(isPrivateIp("::1")).toBe(true);
    expect(isPrivateIp("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateIp("93.184.216.34")).toBe(false);
  });

  it("menolak localhost, protokol file, dan domain yang mengarah ke IP privat", async () => {
    await expect(assertSafePublicUrl("http://localhost:3000", mockPublicDns)).rejects.toThrow(/SSRF/);
    await expect(assertSafePublicUrl("file:///C:/Windows/win.ini", mockPublicDns)).rejects.toThrow(/Protokol/);
    await expect(
      assertSafePublicUrl("https://internal.example.com", async () => [{ address: "10.1.2.3" }])
    ).rejects.toThrow(/SSRF/);
  });
});

describe("Passive URL Security Auditor", () => {
  beforeEach(() => {
    clearUrlAuditCache();
  });

  it("memberikan Grade A (100) jika HTTPS dan seluruh 6 security header lengkap", async () => {
    const mockFetch: FetchLike = async (input) => {
      const url = String(input);
      if (url.endsWith("/.env") || url.endsWith("/.git/config")) {
        return new Response("Not Found", { status: 404 });
      }
      return new Response("<html>ok</html>", {
        status: 200,
        headers: {
          "content-security-policy": "default-src 'self'",
          "strict-transport-security": "max-age=31536000; includeSubDomains",
          "x-frame-options": "DENY",
          "x-content-type-options": "nosniff",
          "referrer-policy": "strict-origin-when-cross-origin",
          "permissions-policy": "camera=(), microphone=()",
        },
      });
    };

    const res = await auditUrlSecurity("https://secure-app.example.com", {
      fetchFn: mockFetch,
      lookupFn: mockPublicDns,
    });

    expect(res.score).toBe(100);
    expect(res.grade).toBe("A");
    expect(res.findings).toHaveLength(0);
    expect(res.cached).toBe(false);

    // Panggilan kedua harus mengambil dari cache
    const cachedRes = await auditUrlSecurity("https://secure-app.example.com", {
      fetchFn: mockFetch,
      lookupFn: mockPublicDns,
    });
    expect(cachedRes.cached).toBe(true);
  });

  it("mendeteksi CORS wildcard, header hilang, dan kebocoran /.env (tanpa false-positive HTML)", async () => {
    const mockFetch: FetchLike = async (input) => {
      const url = String(input);
      if (url.endsWith("/.env")) {
        return new Response("DATABASE_URL=postgres://user:pass@host/db\n", {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      }
      if (url.endsWith("/.git/config")) {
        return new Response("<html>SPA fallback</html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      return new Response("<html>app</html>", {
        status: 200,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-credentials": "true",
        },
      });
    };

    const res = await auditUrlSecurity("https://weak-app.example.com", {
      fetchFn: mockFetch,
      lookupFn: mockPublicDns,
    });

    expect(res.corsStatus).toBe("wildcard_with_credentials");
    expect(res.findings.some((f) => f.ruleId === "EXPOSURE_DOT_ENV")).toBe(true);
    expect(res.findings.some((f) => f.ruleId === "EXPOSURE_GIT_CONFIG")).toBe(false);
    expect(res.findings.some((f) => f.ruleId === "CORS_WILDCARD_CREDENTIALS")).toBe(true);
    expect(res.grade).toBe("F");
  });

  it("memblokir redirect yang mencoba mengarah ke alamat metadata cloud (SSRF via redirect)", async () => {
    const mockFetch: FetchLike = async () =>
      new Response(null, {
        status: 302,
        headers: { location: "http://169.254.169.254/latest/meta-data/" },
      });

    await expect(
      auditUrlSecurity("https://redirect.example.com", {
        fetchFn: mockFetch,
        lookupFn: mockPublicDns,
      })
    ).rejects.toThrow(/SSRF/);
  });
});