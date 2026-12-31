import { describe, expect, it } from "vitest";
import { scanCodeVulnerabilities } from "../src/codeScanner.js";
import { auditDependencies } from "../src/dependencyAuditor.js";
import { applySecurityPatch } from "../src/patcher.js";
import { MemoryWorkspace } from "../src/workspace.js";

describe("Integrasi MemoryWorkspace pada dependencyAuditor & patcher", () => {
  it("mengaudit dependensi langsung dari MemoryWorkspace tanpa akses disk", async () => {
    const ws = new MemoryWorkspace(
      {
        "package.json": JSON.stringify({
          name: "demo-web",
          dependencies: {
            lodash: "^4.17.15",
          },
        }),
      },
      { rootLabel: "github:aryesco/demo-web" }
    );

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/v1/querybatch")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                vulns: [
                  {
                    id: "GHSA-test-lodash",
                    aliases: ["CVE-2020-8203"],
                    summary: "Prototype Pollution in lodash",
                    database_specific: { severity: "HIGH" },
                    affected: [
                      {
                        package: { name: "lodash" },
                        ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
                      },
                    ],
                  },
                ],
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response("{}", { status: 404 });
    };

    const result = await auditDependencies(ws, { fetchFn: mockFetch });
    expect(result.projectPath).toBe("github:aryesco/demo-web");
    expect(result.manifestFiles).toContain("package.json");
    expect(result.vulnerablePackages).toHaveLength(1);
    expect(result.findings[0].cveIds).toContain("CVE-2020-8203");
  });

  it("menjalankan siklus penuh scan -> dryRun patch -> apply -> re-scan pada MemoryWorkspace", async () => {
    const ws = new MemoryWorkspace(
      {
        "src/render.ts": [
          "export function renderBio(el: HTMLElement, bio: string) {",
          "  el.innerHTML = bio;",
          "}",
        ].join("\n"),
      },
      { rootLabel: "zip:bio-app" }
    );

    const before = await scanCodeVulnerabilities(ws);
    expect(before.findings).toHaveLength(1);
    expect(before.findings[0].ruleId).toBe("SAST_XSS_UNSAFE_HTML");

    const preview = await applySecurityPatch({
      workspace: ws,
      filePath: "src/render.ts",
      originalSnippet: "  el.innerHTML = bio;",
      patchedSnippet: "  el.textContent = bio;",
      dryRun: true,
    });
    expect(preview.status).toBe("preview_only");
    expect(preview.unifiedDiff).toContain("-  el.innerHTML = bio;");
    expect(preview.unifiedDiff).toContain("+  el.textContent = bio;");
    expect(ws.getChangedFiles()).toHaveLength(0);

    const applied = await applySecurityPatch({
      workspace: ws,
      filePath: "src/render.ts",
      originalSnippet: "  el.innerHTML = bio;",
      patchedSnippet: "  el.textContent = bio;",
      dryRun: false,
    });
    expect(applied.status).toBe("applied");
    expect(applied.backupCreated).toBe(false);
    expect(ws.getChangedFiles()).toHaveLength(1);
    expect(ws.getChangedFiles()[0].path).toBe("src/render.ts");

    const after = await scanCodeVulnerabilities(ws);
    expect(after.findings).toHaveLength(0);
  });

  it("memblokir patch ke path terproteksi dan path traversal di MemoryWorkspace", async () => {
    const ws = new MemoryWorkspace({
      ".git/config": "[core]\n",
      "src/app.ts": "export const a = 1;\n",
    });

    await expect(
      applySecurityPatch({
        workspace: ws,
        filePath: ".git/config",
        originalSnippet: "[core]",
        patchedSnippet: "[core]\n# hack",
        dryRun: false,
      })
    ).rejects.toThrow(/Akses ditolak/i);

    await expect(
      applySecurityPatch({
        workspace: ws,
        filePath: "../outside.ts",
        originalSnippet: "a",
        patchedSnippet: "b",
        dryRun: false,
      })
    ).rejects.toThrow(/Akses ditolak/i);
  });
});