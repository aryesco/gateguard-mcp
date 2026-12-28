import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { scanCodeVulnerabilities, scanRepoSecrets } from "../src/index.js";

describe("Secret Scanner & Lightweight SAST", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gateguard-scan-"));
    await fs.mkdir(path.join(tmpDir, "src"), { recursive: true });
    await fs.mkdir(path.join(tmpDir, "tests"), { recursive: true });
    await fs.mkdir(path.join(tmpDir, "node_modules", "pkg"), { recursive: true });
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("mendeteksi secret di src/, selalu menyamarkan nilainya, mengabaikan node_modules, dan menurunkan severity di tests/", async () => {
    const rawStripeKey = "sk_live_9876543210abcdef1234";
    const rawGithubToken = "ghp_1234567890abcdefghij123456";

    await fs.writeFile(
      path.join(tmpDir, "src", "config.ts"),
      `export const stripeKey = "${rawStripeKey}";\nexport const demo = "your_placeholder_key";\n`,
      "utf8"
    );
    await fs.writeFile(
      path.join(tmpDir, "tests", "mock.test.ts"),
      `const mockToken = "${rawGithubToken}";\n`,
      "utf8"
    );
    await fs.writeFile(
      path.join(tmpDir, "node_modules", "pkg", "index.js"),
      `const ignored = "${rawStripeKey}";\n`,
      "utf8"
    );

    const res = await scanRepoSecrets(tmpDir);

    expect(res.scannedFilesCount).toBe(2);
    expect(res.findings).toHaveLength(2);

    const prodFinding = res.findings.find((f) => f.location?.file === "src/config.ts");
    expect(prodFinding?.severity).toBe("critical");
    expect(prodFinding?.evidence).not.toContain(rawStripeKey);
    expect(prodFinding?.evidence).toContain("sk_l****1234");

    const testFinding = res.findings.find((f) => f.location?.file === "tests/mock.test.ts");
    expect(testFinding?.severity).toBe("low");
    expect(testFinding?.evidence).not.toContain(rawGithubToken);
  });

  it("mendeteksi pola SQL Injection, XSS, CORS wildcard, dan cookie tidak aman, serta mendukung targetFiles untuk re-scan cepat", async () => {
    await fs.writeFile(
      path.join(tmpDir, "src", "server.ts"),
      [
        'const q = `SELECT * FROM users WHERE id = ${userId}`;',
        'app.use(cors({ origin: "*" }));',
        'res.cookie("sid", token, { httpOnly: false, secure: true });',
      ].join("\n"),
      "utf8"
    );
    await fs.writeFile(
      path.join(tmpDir, "src", "view.tsx"),
      'export const View = ({ html }: { html: string }) => <div dangerouslySetInnerHTML={{ __html: html }} />;',
      "utf8"
    );

    const fullScan = await scanCodeVulnerabilities(tmpDir);
    expect(fullScan.scannedFilesCount).toBe(2);
    expect(fullScan.findings.some((f) => f.ruleId === "SAST_SQL_INJECTION")).toBe(true);
    expect(fullScan.findings.some((f) => f.ruleId === "SAST_CORS_WILDCARD")).toBe(true);
    expect(fullScan.findings.some((f) => f.ruleId === "SAST_INSECURE_COOKIE")).toBe(true);
    expect(fullScan.findings.some((f) => f.ruleId === "SAST_XSS_UNSAFE_HTML")).toBe(true);

    const targeted = await scanCodeVulnerabilities(tmpDir, { targetFiles: ["src/view.tsx"] });
    expect(targeted.scannedFilesCount).toBe(1);
    expect(targeted.findings).toHaveLength(1);
    expect(targeted.findings[0].ruleId).toBe("SAST_XSS_UNSAFE_HTML");
  });

  it("menolak targetFiles yang mencoba path traversal keluar workspace", async () => {
    await expect(
      scanCodeVulnerabilities(tmpDir, { targetFiles: ["../../outside.ts"] })
    ).rejects.toThrow(/Akses ditolak/);
  });
});