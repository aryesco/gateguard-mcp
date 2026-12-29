import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import { createGateGuardServer, type GateGuardServerDeps } from "../src/server.js";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function connectClient(deps: GateGuardServerDeps = {}) {
  const server = createGateGuardServer(deps);
  const client = new Client({ name: "stage4-test-client", version: "1.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return {
    client,
    close: async () => {
      await client.close();
      await server.close();
    },
  };
}

function parseToolPayload(res: Awaited<ReturnType<Client["callTool"]>>): Record<string, unknown> {
  const content = (res.content as Array<{ type: string; text?: string }>) ?? [];
  const text = content[0]?.text ?? "{}";
  return JSON.parse(text) as Record<string, unknown>;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("Stage 4 Hardening — apps/mcp-server", () => {
  it("menolak project_path yang tidak ada atau bukan direktori tanpa membuat folder baru", async () => {
    const base = createTempDir("gg-s4-missing-");
    const nonExistent = path.join(base, "typo-folder-does-not-exist");
    const plainFile = path.join(base, "file.txt");
    fs.writeFileSync(plainFile, "hello");

    const { client, close } = await connectClient();
    try {
      const scanMissing = await client.callTool({
        name: "scan_repo_secrets",
        arguments: { project_path: nonExistent },
      });
      expect(scanMissing.isError).toBe(true);
      expect(String(parseToolPayload(scanMissing).error)).toMatch(/tidak ditemukan/i);

      const reportMissing = await client.callTool({
        name: "generate_security_report",
        arguments: { project_path: nonExistent },
      });
      expect(reportMissing.isError).toBe(true);
      expect(fs.existsSync(nonExistent)).toBe(false);

      const scanFile = await client.callTool({
        name: "scan_code_vulnerabilities",
        arguments: { project_path: plainFile },
      });
      expect(scanFile.isError).toBe(true);
      expect(String(parseToolPayload(scanFile).error)).toMatch(/bukan direktori/i);
    } finally {
      await close();
    }
  });

  it("menegakkan pembatasan allowedRoots pada tool direktori dan file", async () => {
    const allowedDir = createTempDir("gg-s4-allowed-");
    const forbiddenDir = createTempDir("gg-s4-forbidden-");
    fs.writeFileSync(path.join(allowedDir, "app.ts"), "export const ok = 1;\n");
    fs.writeFileSync(path.join(forbiddenDir, "secret.txt"), "top-secret\n");

    const { client, close } = await connectClient({
      allowedRoots: [allowedDir],
      fetchFn: async () =>
        new Response(JSON.stringify({ query_status: "hash_not_found" }), { status: 200 }),
    });

    try {
      const allowedScan = await client.callTool({
        name: "scan_repo_secrets",
        arguments: { project_path: allowedDir },
      });
      expect(allowedScan.isError).not.toBe(true);

      const blockedScan = await client.callTool({
        name: "scan_repo_secrets",
        arguments: { project_path: forbiddenDir },
      });
      expect(blockedScan.isError).toBe(true);
      expect(String(parseToolPayload(blockedScan).error)).toMatch(/GATEGUARD_ALLOWED_ROOTS/i);

      const blockedHash = await client.callTool({
        name: "check_file_hash",
        arguments: { file_path: path.join(forbiddenDir, "secret.txt") },
      });
      expect(blockedHash.isError).toBe(true);
      expect(String(parseToolPayload(blockedHash).error)).toMatch(/GATEGUARD_ALLOWED_ROOTS/i);
    } finally {
      await close();
    }
  });

  it("menolak kombinasi ambigu file_path dan sha256 bersamaan pada check_file_hash", async () => {
    const dir = createTempDir("gg-s4-hash-");
    const sample = path.join(dir, "sample.bin");
    fs.writeFileSync(sample, "abc");

    const { client, close } = await connectClient();
    try {
      const res = await client.callTool({
        name: "check_file_hash",
        arguments: {
          file_path: sample,
          sha256: "a".repeat(64),
        },
      });
      expect(res.isError).toBe(true);
      expect(String(parseToolPayload(res).error)).toMatch(/salah satu saja/i);
    } finally {
      await close();
    }
  });

  it("mengizinkan penghapusan baris rentan dengan patched_snippet kosong pada apply_security_patch", async () => {
    const dir = createTempDir("gg-s4-patch-del-");
    const targetFile = path.join(dir, "unsafe.ts");
    fs.writeFileSync(targetFile, "const a = 1;\neval(userInput);\nconst b = 2;\n");

    const { client, close } = await connectClient();
    try {
      const dryRunRes = await client.callTool({
        name: "apply_security_patch",
        arguments: {
          project_path: dir,
          file_path: "unsafe.ts",
          original_snippet: "eval(userInput);\n",
          patched_snippet: "",
          dry_run: true,
        },
      });
      expect(dryRunRes.isError).not.toBe(true);
      expect(parseToolPayload(dryRunRes).status).toBe("preview_only");

      const applyRes = await client.callTool({
        name: "apply_security_patch",
        arguments: {
          project_path: dir,
          file_path: "unsafe.ts",
          original_snippet: "eval(userInput);\n",
          patched_snippet: "",
          dry_run: false,
        },
      });
      expect(applyRes.isError).not.toBe(true);
      expect(parseToolPayload(applyRes).status).toBe("applied");
      expect(fs.readFileSync(targetFile, "utf8")).toBe("const a = 1;\nconst b = 2;\n");
    } finally {
      await close();
    }
  });

  it("meneruskan warnings OSV.dev, menolak output_path tanpa project_path, dan mengembalikan markdown in-memory", async () => {
    const dir = createTempDir("gg-s4-rep-");
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ dependencies: { express: "4.18.2" } })
    );

    const fetchFn = async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes("api.osv.dev")) {
        return new Response("Internal Error", { status: 500 });
      }
      if (url === "https://start.example/") {
        return new Response(null, {
          status: 301,
          headers: { location: "https://final.example/" },
        });
      }
      if (url === "https://final.example/") {
        return new Response("ok", { status: 200 });
      }
      if (url.includes("urlhaus")) {
        return new Response(JSON.stringify({ query_status: "no_results" }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const { client, close } = await connectClient({
      fetchFn: fetchFn as typeof fetch,
      lookupFn: async () => [{ address: "93.184.216.34" }],
    });

    try {
      const projectReport = await client.callTool({
        name: "generate_security_report",
        arguments: { project_path: dir, output_format: "json" },
      });
      expect(projectReport.isError).not.toBe(true);
      const projPayload = parseToolPayload(projectReport);
      const warnings = projPayload.warnings as string[];
      expect(warnings.some((w) => w.includes("HTTP 500"))).toBe(true);

      const savedJson = JSON.parse(
        fs.readFileSync(path.join(dir, "security-report.json"), "utf8")
      ) as { disclaimers: string[] };
      expect(savedJson.disclaimers.some((d) => d.includes("HTTP 500"))).toBe(true);

      const invalidOutputOpt = await client.callTool({
        name: "generate_security_report",
        arguments: { url: "https://start.example/", output_path: "out.json" },
      });
      expect(invalidOutputOpt.isError).toBe(true);

      const urlMdReport = await client.callTool({
        name: "generate_security_report",
        arguments: { url: "https://start.example/", output_format: "markdown" },
      });
      expect(urlMdReport.isError).not.toBe(true);
      const mdPayload = parseToolPayload(urlMdReport);
      expect(String(mdPayload.markdown)).toContain("# GateGuard MCP");
      expect((mdPayload.report as { target: { url?: string } }).target.url).toBe(
        "https://final.example/"
      );
    } finally {
      await close();
    }
  });

  it("menyensor API key sensitif jika muncul di pesan error", async () => {
    const secretVtKey = "vt_super_secret_token_99887766";
    const { client, close } = await connectClient({
      virusTotalApiKey: secretVtKey,
      lookupFn: async () => [{ address: "93.184.216.34" }],
      fetchFn: async () => {
        throw new Error(`Upstream failed with token ${secretVtKey}`);
      },
    });

    try {
      const res = await client.callTool({
        name: "audit_url_security",
        arguments: { url: "https://err-test.example/" },
      });
      expect(res.isError).toBe(true);
      const errText = String(parseToolPayload(res).error);
      expect(errText).not.toContain(secretVtKey);
      expect(errText).toContain("[REDACTED]");
    } finally {
      await close();
    }
  });
});