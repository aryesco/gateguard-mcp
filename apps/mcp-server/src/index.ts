#!/usr/bin/env node
import path from "node:path";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createGateGuardServer } from "./server.js";

function parseAllowedRoots(raw: string | undefined): string[] | undefined {
  if (!raw || !raw.trim()) return undefined;
  const roots = raw
    .split(path.delimiter)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  return roots.length > 0 ? roots : undefined;
}

async function main(): Promise<void> {
  const allowedRoots = parseAllowedRoots(process.env.GATEGUARD_ALLOWED_ROOTS);
  const server = createGateGuardServer({ allowedRoots });
  const transport = new StdioServerTransport();
  await server.connect(transport);

  let closing = false;
  const shutdown = async () => {
    if (closing) return;
    closing = true;
    try {
      await server.close();
    } catch {
      // Abaikan error saat menutup transport
    }
    process.exit(0);
  };

  process.on("SIGINT", () => {
    void shutdown();
  });
  process.on("SIGTERM", () => {
    void shutdown();
  });

  console.error(
    allowedRoots
      ? `GateGuard MCP Server v0.1.0 aktif pada transport stdio (allowedRoots: ${allowedRoots.length}).`
      : "GateGuard MCP Server v0.1.0 aktif pada transport stdio."
  );
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`Gagal menjalankan GateGuard MCP Server: ${message}`);
  process.exit(1);
});