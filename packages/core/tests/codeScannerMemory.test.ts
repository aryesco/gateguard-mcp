import { describe, expect, it } from "vitest";
import { scanCodeVulnerabilities, scanRepoSecrets } from "../src/codeScanner.js";
import { MemoryWorkspace } from "../src/workspace.js";

describe("codeScanner dengan MemoryWorkspace & reduksi false positive", () => {
  it("memindai secret pada MemoryWorkspace, menyamarkan nilai, dan mengabaikan node_modules", async () => {
    const ws = new MemoryWorkspace(
      {
        "src/config.ts": ('export const stripeKey = "sk_' + 'live_51AbCdEfGhIjKlMnOpQrStUv1234";\n'),
        "node_modules/ignored/index.js": ('const key = "sk_' + 'live_51AbCdEfGhIjKlMnOpQrStUv9999";\n'),
      },
      { rootLabel: "github:aryesco/demo" }
    );

    const result = await scanRepoSecrets(ws);
    expect(result.projectPath).toBe("github:aryesco/demo");
    expect(result.scannedFilesCount).toBe(1);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].location?.file).toBe("src/config.ts");
    expect(result.findings[0].evidence).not.toContain("51AbCdEfGhIjKlMnOpQrStUv");
  });

  it("tetap mendeteksi celah SAST nyata namun mengabaikan teks dokumentasi/string literal", async () => {
    const ws = new MemoryWorkspace(
      {
        "src/vulnerable.ts": [
          "export function run(input: string, el: HTMLElement) {",
          "  el.innerHTML = input;",
          "  return eval(input);",
          "}",
          "export const cookieCfg = { httpOnly: false };",
        ].join("\n"),
        "src/docs.ts": [
          'export const remediation = "Avoid dangerouslySetInnerHTML/innerHTML or sanitize HTML.";',
          'export const title = "Penggunaan eval() atau new Function() berisiko eksekusi kode.";',
          'export const cookieNote = "Jangan matikan (httpOnly: false atau secure: false)";',
          "/* eval(userInput); */",
        ].join("\n"),
      },
      { rootLabel: "memory:sast-check" }
    );

    const result = await scanCodeVulnerabilities(ws);
    const vulnFiles = result.findings.map((f) => f.location?.file);

    expect(result.scannedFilesCount).toBe(2);
    expect(result.findings.some((f) => f.ruleId === "SAST_XSS_UNSAFE_HTML")).toBe(true);
    expect(result.findings.some((f) => f.ruleId === "SAST_DYNAMIC_CODE_EXECUTION")).toBe(true);
    expect(result.findings.some((f) => f.ruleId === "SAST_INSECURE_COOKIE")).toBe(true);
    expect(vulnFiles.every((f) => f === "src/vulnerable.ts")).toBe(true);
  });
});