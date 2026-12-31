import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      await fs.rm(dir, { recursive: true, force: true });
    }
  }
});

describe("@gateguard/cli — Scan, SARIF 2.1.0, Quality Gate & AI Fix", () => {
  it("memindai proyek lokal, mengekspor SARIF 2.1.0 valid, dan mengembalikan exit code 1 pada --fail-on high", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "gateguard-cli-"));
    tempDirs.push(dir);

    await fs.mkdir(path.join(dir, "src"), { recursive: true });
    await fs.writeFile(
      path.join(dir, "src", "render.ts"),
      "export function show(el: HTMLElement, x: string) {\n  el.innerHTML = x;\n}\n",
      "utf8"
    );

    const sarifOut = path.join(dir, "reports", "gateguard.sarif");
    let stdout = "";
    let stderr = "";

    const code = await runCli(
      ["scan", dir, "--no-deps", "--format", "sarif", "--output", sarifOut, "--fail-on", "high"],
      {
        stdout: (t) => {
          stdout += t;
        },
        stderr: (t) => {
          stderr += t;
        },
      }
    );

    expect(code).toBe(1);
    expect(stdout).toContain("gateguard.sarif");
    expect(stderr).toContain("Quality gate gagal");

    const sarifRaw = await fs.readFile(sarifOut, "utf8");
    const sarif = JSON.parse(sarifRaw) as {
      version: string;
      runs: Array<{
        tool: { driver: { name: string; rules: Array<{ id: string }> } };
        results: Array<{ ruleId: string; level: string }>;
      }>;
    };

    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("GateGuard");
    expect(sarif.runs[0].results.some((r) => r.ruleId === "SAST_XSS_UNSAFE_HTML")).toBe(true);
    expect(sarif.runs[0].results[0].level).toBe("error");
  });

  it("menjalankan gateguard fix --apply dengan Ollama mock dan memverifikasi proyek bersih saat re-scan", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "gateguard-cli-fix-"));
    tempDirs.push(dir);

    await fs.mkdir(path.join(dir, "src"), { recursive: true });
    const targetFile = path.join(dir, "src", "render.ts");
    await fs.writeFile(
      targetFile,
      "export function show(el: HTMLElement, x: string) {\n  el.innerHTML = x;\n}\n",
      "utf8"
    );

    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  explanation: "Ganti innerHTML menjadi textContent untuk mencegah DOM XSS.",
                  originalSnippet: "  el.innerHTML = x;",
                  patchedSnippet: "  el.textContent = x;",
                  confidence: 0.98,
                }),
              },
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );

    let stdout = "";
    const fixCode = await runCli(
      ["fix", dir, "--provider", "ollama", "--severity", "high", "--apply"],
      {
        stdout: (t) => {
          stdout += t;
        },
        stderr: () => {},
        fetchFn: mockFetch,
      }
    );

    expect(fixCode).toBe(0);
    expect(stdout).toContain("CLEAN");
    expect(await fs.readFile(targetFile, "utf8")).toContain("el.textContent = x;");

    const rescanCode = await runCli(["scan", dir, "--no-deps", "--fail-on", "low"], {
      stdout: () => {},
      stderr: () => {},
    });
    expect(rescanCode).toBe(0);
  });

  it("menampilkan help saat dijalankan tanpa argumen", async () => {
    let out = "";
    const code = await runCli([], {
      stdout: (t) => {
        out += t;
      },
      stderr: () => {},
    });
    expect(code).toBe(0);
    expect(out).toContain("GateGuard CLI");
  });
});