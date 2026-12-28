import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { scanCodeVulnerabilities, scanRepoSecrets } from "../src/codeScanner.js";
import { auditDependencies, calculateCvssV3BaseScore } from "../src/dependencyAuditor.js";
import {
  checkFileHash,
  checkUrlReputation,
  clearThreatIntelCache,
  hashFileSha256,
} from "../src/threatIntel.js";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  clearThreatIntelCache();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("Stage 2 Hardening — threatIntel.ts", () => {
  it("menolak URL berkredensial/non-http dan menghapus fragment sebelum dikirim ke pihak ketiga", async () => {
    const sentUrls: string[] = [];
    const fetchFn = async (input: string | URL | Request, init?: RequestInit) => {
      const target = String(input);
      if (target.includes("urlhaus")) {
        const body = String(init?.body ?? "");
        const params = new URLSearchParams(body);
        sentUrls.push(params.get("url") ?? "");
        return new Response(JSON.stringify({ query_status: "no_results" }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    await expect(
      checkUrlReputation("https://admin:pass123@target.org/login", {
        bypassCache: true,
        fetchFn: fetchFn as typeof fetch,
      })
    ).rejects.toThrow(/kredensial/i);

    await expect(
      checkUrlReputation("javascript:alert(1)", {
        bypassCache: true,
        fetchFn: fetchFn as typeof fetch,
      })
    ).rejects.toThrow(/Protokol/i);

    const res = await checkUrlReputation("https://target.org/cb#access_token=secret_frag_999", {
      bypassCache: true,
      fetchFn: fetchFn as typeof fetch,
      virusTotalApiKey: "",
    });

    expect(res.url).toBe("https://target.org/cb");
    expect(sentUrls[0]).toBe("https://target.org/cb");
    expect(sentUrls[0]).not.toContain("secret_frag_999");
  });

  it("membedakan error status MalwareBazaar dan VirusTotal totalEngines=0 dari status clean", async () => {
    const validHash = "a".repeat(64);
    const fetchFn = async (input: string | URL | Request) => {
      const target = String(input);
      if (target.includes("mb-api.abuse.ch")) {
        return new Response(JSON.stringify({ query_status: "illegal_hash" }), { status: 200 });
      }
      if (target.includes("virustotal.com")) {
        return new Response(
          JSON.stringify({
            data: {
              attributes: {
                last_analysis_stats: {
                  malicious: 0,
                  suspicious: 0,
                  undetected: 0,
                  harmless: 0,
                },
              },
            },
          }),
          { status: 200 }
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const res = await checkFileHash(
      { sha256: validHash },
      {
        bypassCache: true,
        virusTotalApiKey: "vt-key-for-unit",
        fetchFn: fetchFn as typeof fetch,
      }
    );

    const mb = res.sourcesChecked.find((s) => s.source === "malwarebazaar");
    const vt = res.sourcesChecked.find((s) => s.source === "virustotal");

    expect(mb?.status).toBe("error");
    expect(vt?.status).toBe("not_found");
  });

  it("menolak direktori pada hashFileSha256", async () => {
    const dir = createTempDir("gg-s2-dir-");
    await expect(hashFileSha256(dir)).rejects.toThrow(/bukan file reguler/i);
  });
});

describe("Stage 2 Hardening — codeScanner.ts", () => {
  it("menyensor seluruh secret di baris multi-secret dan memberi ID unik per temuan", async () => {
    const dir = createTempDir("gg-s2-sec-");
    const aws1 = "AKIAIOSFODNN7REALKY1";
    const aws2 = "AKIAIOSFODNN7REALKY2";
    const stripe = "sk_live_9876543210abcdef1234";

    fs.writeFileSync(
      path.join(dir, "config.ts"),
      `const keys = { a: "${aws1}", b: "${aws2}", c: "${stripe}" };\n`
    );
    fs.writeFileSync(
      path.join(dir, ".env"),
      "JWT_SECRET=ProdSecretValue998877\n"
    );

    const scan = await scanRepoSecrets(dir);
    expect(scan.findings.length).toBeGreaterThanOrEqual(4);

    const ids = scan.findings.map((f) => f.id);
    expect(new Set(ids).size).toBe(ids.length);

    for (const finding of scan.findings) {
      const ev = finding.evidence ?? "";
      expect(ev).not.toContain(aws1);
      expect(ev).not.toContain(aws2);
      expect(ev).not.toContain(stripe);
      expect(ev).not.toContain("ProdSecretValue998877");
    }
  });

  it("mendeteksi .innerHTML setelah tanda kurung serta menyensor secret di evidence SAST", async () => {
    const dir = createTempDir("gg-s2-sast-");
    const leakedKey = "sk_live_9876543210abcdef1234";

    fs.writeFileSync(
      path.join(dir, "render.ts"),
      [
        `document.getElementById("app").innerHTML = userInput;`,
        `const res = fetch("http://api.insecure-host.org/v1?k=${leakedKey}");`,
      ].join("\n")
    );

    const scan = await scanCodeVulnerabilities(dir);
    expect(scan.findings.some((f) => f.ruleId === "SAST_XSS_UNSAFE_HTML")).toBe(true);

    const httpFinding = scan.findings.find((f) => f.ruleId === "SAST_HARDCODED_HTTP_URL");
    expect(httpFinding).toBeDefined();
    expect(httpFinding?.evidence).not.toContain(leakedKey);
  });
});

describe("Stage 2 Hardening — dependencyAuditor.ts", () => {
  it("menghitung skor CVSS v3.1 dengan akurat saat database_specific tidak tersedia", () => {
    expect(
      calculateCvssV3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    ).toBe(9.8);
    expect(
      calculateCvssV3BaseScore("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    ).toBe(1.8);
  });

  it("membaca alias paket npm di lockfile v3 dan memetakan severitas critical dari CVSS v3", async () => {
    const dir = createTempDir("gg-s2-dep-");
    fs.writeFileSync(
      path.join(dir, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": { name: "app" },
          "node_modules/my-alias-pkg": {
            name: "lodash",
            version: "4.17.20",
          },
        },
      })
    );

    let queriedPkgName = "";
    const fetchFn = async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.includes("/querybatch")) {
        const parsed = JSON.parse(String(init?.body ?? "{}")) as {
          queries?: Array<{ package?: { name?: string } }>;
        };
        queriedPkgName = parsed.queries?.[0]?.package?.name ?? "";
        return new Response(
          JSON.stringify({
            results: [{ vulns: [{ id: "GHSA-test-cvss" }] }],
          }),
          { status: 200 }
        );
      }
      if (url.includes("/vulns/GHSA-test-cvss")) {
        return new Response(
          JSON.stringify({
            id: "GHSA-test-cvss",
            aliases: ["CVE-2021-23337"],
            summary: "Command injection via template",
            severity: [
              {
                type: "CVSS_V3",
                score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const result = await auditDependencies(dir, {
      ecosystem: "npm",
      fetchFn: fetchFn as typeof fetch,
    });

    expect(queriedPkgName).toBe("lodash");
    expect(result.vulnerablePackages).toHaveLength(1);
    expect(result.vulnerablePackages[0].packageName).toBe("lodash");
    expect(result.vulnerablePackages[0].severity).toBe("critical");
  });

  it("mencatat peringatan saat package-lock.json rusak lalu fallback ke package.json", async () => {
    const dir = createTempDir("gg-s2-corrupt-");
    fs.writeFileSync(path.join(dir, "package-lock.json"), "{ invalid json");
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ dependencies: { express: "^4.18.2" } })
    );

    const fetchFn = async () =>
      new Response(JSON.stringify({ results: [{ vulns: [] }] }), { status: 200 });

    const result = await auditDependencies(dir, {
      ecosystem: "npm",
      fetchFn: fetchFn as typeof fetch,
    });

    expect(result.warnings.some((w) => w.includes("package-lock.json"))).toBe(true);
    expect(result.totalPackages).toBe(1);
    expect(result.manifestFiles).toContain("package.json");
  });
});