import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { auditDependencies, type FetchLike } from "../src/index.js";

describe("Dependency CVE Auditor (OSV.dev)", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gateguard-deps-"));
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("membaca package.json, requirements.txt, dan Cargo.lock lalu mengambil detail CVE dari OSV.dev", async () => {
    await fs.writeFile(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        dependencies: { lodash: "^4.17.20", localpkg: "workspace:*" },
      }),
      "utf8"
    );
    await fs.writeFile(
      path.join(tmpDir, "requirements.txt"),
      "# komentar\nrequests==2.31.0\n",
      "utf8"
    );
    await fs.writeFile(
      path.join(tmpDir, "Cargo.lock"),
      '[[package]]\nname = "openssl"\nversion = "0.10.55"\n',
      "utf8"
    );

    const mockFetch: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/v1/querybatch")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          queries: Array<{ package: { name: string } }>;
        };
        const results = body.queries.map((q) => {
          if (q.package.name === "lodash") {
            return { vulns: [{ id: "GHSA-35jh-r3h4-6jhm" }] };
          }
          return {};
        });
        return new Response(JSON.stringify({ results }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      if (url.includes("/v1/vulns/GHSA-35jh-r3h4-6jhm")) {
        return new Response(
          JSON.stringify({
            id: "GHSA-35jh-r3h4-6jhm",
            aliases: ["CVE-2021-23337"],
            summary: "Command Injection in lodash",
            database_specific: { severity: "HIGH" },
            affected: [
              {
                package: { name: "lodash", ecosystem: "npm" },
                ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }

      return new Response("Not Found", { status: 404 });
    };

    const res = await auditDependencies(tmpDir, { fetchFn: mockFetch });

    expect(res.manifestFiles).toEqual(["package.json", "requirements.txt", "Cargo.lock"]);
    expect(res.totalPackages).toBe(3);
    expect(res.vulnerablePackages).toHaveLength(1);
    expect(res.vulnerablePackages[0]).toMatchObject({
      packageName: "lodash",
      currentVersion: "4.17.20",
      cveIds: ["CVE-2021-23337"],
      severity: "high",
      fixedVersion: "4.17.21",
    });
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0].severity).toBe("high");
    expect(res.findings[0].remediation).toContain("4.17.21");
  });

  it("mengembalikan warning yang jelas jika folder tidak memiliki file manifes", async () => {
    const res = await auditDependencies(tmpDir);
    expect(res.totalPackages).toBe(0);
    expect(res.findings).toHaveLength(0);
    expect(res.warnings.length).toBeGreaterThan(0);
  });
});