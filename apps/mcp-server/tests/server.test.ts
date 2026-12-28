import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { DnsLookupLike, FetchLike } from "@gateguard/core";
import { createGateGuardServer } from "../src/server.js";

function parseToolJson(result: Awaited<ReturnType<Client["callTool"]>>): Record<string, unknown> {
  const content = result.content as Array<{ type: string; text?: string }>;
  const firstText = content.find((c) => c.type === "text")?.text ?? "{}";
  return JSON.parse(firstText) as Record<string, unknown>;
}

const mockPublicDns: DnsLookupLike = async () => [{ address: "93.184.216.34" }];

const mockFetch: FetchLike = async (input) => {
  const url = String(input);

  if (url.endsWith("/v1/querybatch")) {
    return new Response(JSON.stringify({ results: [] }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }

  if (url.includes("urlhaus-api.abuse.ch")) {
    return new Response(JSON.stringify({ query_status: "no_results" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }

  if (url.includes("mb-api.abuse.ch")) {
    return new Response(JSON.stringify({ query_status: "hash_not_found" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }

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
      "permissions-policy": "camera=()",
    },
  });
};

describe("GateGuard MCP Server (End-to-End Protocol)", () => {
  let client: Client;
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gateguard-mcp-e2e-"));
    const server = createGateGuardServer({
      fetchFn: mockFetch,
      lookupFn: mockPublicDns,
      virusTotalApiKey: "",
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    client = new Client({ name: "gateguard-test-client", version: "0.1.0" });

    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);
  });

  afterEach(async () => {
    await client.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("mendaftarkan seluruh 7 tool MCP dengan anotasi readOnlyHint yang tepat", async () => {
    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name).sort();

    expect(names).toEqual([
      "apply_security_patch",
      "audit_dependencies",
      "audit_url_security",
      "check_file_hash",
      "generate_security_report",
      "scan_code_vulnerabilities",
      "scan_repo_secrets",
    ]);

    const byName = new Map(listed.tools.map((t) => [t.name, t]));
    for (const roTool of [
      "audit_url_security",
      "check_file_hash",
      "scan_repo_secrets",
      "audit_dependencies",
      "scan_code_vulnerabilities",
    ]) {
      expect(byName.get(roTool)?.annotations?.readOnlyHint).toBe(true);
    }

    expect(byName.get("apply_security_patch")?.annotations?.readOnlyHint).toBe(false);
    expect(byName.get("generate_security_report")?.annotations?.readOnlyHint).toBe(false);
  });

  it("menjalankan siklus penuh: Baseline -> Scan -> Dry-Run Patch -> Apply -> Re-Scan -> Post-Patch Report", async () => {
    await fs.mkdir(path.join(tmpDir, "src"), { recursive: true });
    const rawSecret = "sk_live_9876543210abcdef1234";
    await fs.writeFile(
      path.join(tmpDir, "src", "app.ts"),
      [
        `export const apiKey = "${rawSecret}";`,
        'app.use(cors({ origin: "*" }));',
      ].join("\n"),
      "utf8"
    );

    // 1. Baseline report
    const baselineRes = await client.callTool({
      name: "generate_security_report",
      arguments: {
        project_path: tmpDir,
        output_format: "json",
        output_path: "baseline-report.json",
      },
    });
    expect(baselineRes.isError).toBeFalsy();
    const baseline = parseToolJson(baselineRes);
    expect(baseline.overall_score).toBe(68); // 100 - 25 (critical secret) - 7 (medium CORS)
    expect(baseline.grade).toBe("C");

    // 2. Scan secret & pastikan nilainya disamarkan
    const secretRes = await client.callTool({
      name: "scan_repo_secrets",
      arguments: { project_path: tmpDir },
    });
    const secretJson = parseToolJson(secretRes);
    expect(secretJson.findings_count).toBe(1);
    expect(JSON.stringify(secretJson)).not.toContain(rawSecret);

    // 3. Dry-run patch (tidak boleh mengubah file)
    const dryRunRes = await client.callTool({
      name: "apply_security_patch",
      arguments: {
        project_path: tmpDir,
        file_path: "src/app.ts",
        original_snippet: `export const apiKey = "${rawSecret}";\napp.use(cors({ origin: "*" }));`,
        patched_snippet:
          'export const apiKey = process.env.STRIPE_KEY ?? "";\napp.use(cors({ origin: process.env.ALLOWED_ORIGIN }));',
        dry_run: true,
      },
    });
    const dryRun = parseToolJson(dryRunRes);
    expect(dryRun.status).toBe("preview_only");
    expect(String(dryRun.unified_diff)).toContain("process.env.ALLOWED_ORIGIN");

    // 4. Apply patch (dry_run: false)
    const applyRes = await client.callTool({
      name: "apply_security_patch",
      arguments: {
        project_path: tmpDir,
        file_path: "src/app.ts",
        original_snippet: `export const apiKey = "${rawSecret}";\napp.use(cors({ origin: "*" }));`,
        patched_snippet:
          'export const apiKey = process.env.STRIPE_KEY ?? "";\napp.use(cors({ origin: process.env.ALLOWED_ORIGIN }));',
        dry_run: false,
      },
    });
    const applied = parseToolJson(applyRes);
    expect(applied.status).toBe("applied");
    expect(applied.backup_created).toBe(true);

    // 5. Re-scan cepat file yang ditambal
    const reScanCode = parseToolJson(
      await client.callTool({
        name: "scan_code_vulnerabilities",
        arguments: { project_path: tmpDir, target_files: ["src/app.ts"] },
      })
    );
    expect(reScanCode.findings_count).toBe(0);

    // 6. Post-patch report dengan perbandingan baseline
    const postPatchRes = await client.callTool({
      name: "generate_security_report",
      arguments: {
        project_path: tmpDir,
        baseline_report_path: "baseline-report.json",
        output_format: "json",
        output_path: "security-report.json",
      },
    });
    const postPatch = parseToolJson(postPatchRes);
    expect(postPatch.overall_score).toBe(100);
    expect(postPatch.grade).toBe("A");
    expect(postPatch.baseline_score).toBe(68);
    expect(postPatch.score_delta).toBe(32);
  });

  it("menjalankan audit_url_security & check_file_hash serta memblokir URL SSRF dengan isError=true", async () => {
    const urlRes = await client.callTool({
      name: "audit_url_security",
      arguments: { url: "https://secure-app.example.com" },
    });
    expect(urlRes.isError).toBeFalsy();
    const urlJson = parseToolJson(urlRes);
    expect(urlJson.score).toBe(100);
    expect(urlJson.grade).toBe("A");

    const ssrfRes = await client.callTool({
      name: "audit_url_security",
      arguments: { url: "http://localhost:3000" },
    });
    expect(ssrfRes.isError).toBe(true);
    const ssrfJson = parseToolJson(ssrfRes);
    expect(String(ssrfJson.error)).toMatch(/SSRF/i);

    const sampleFile = path.join(tmpDir, "installer.bin");
    await fs.writeFile(sampleFile, "", "utf8");
    const hashRes = await client.callTool({
      name: "check_file_hash",
      arguments: {
        file_path: sampleFile,
        expected_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      },
    });
    expect(hashRes.isError).toBeFalsy();
    const hashJson = parseToolJson(hashRes);
    expect(hashJson.checksum_match).toBe(true);
    expect(hashJson.threat_status).toBe("not_found_in_public_db");
  });
});