#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createGateGuardServer } from "./server.js";

async function main(): Promise<void> {
  const server = createGateGuardServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("GateGuard MCP Server v0.1.0 aktif pada transport stdio.");
}

main().catch((err) => {
  console.error("Gagal menjalankan GateGuard MCP Server:", err);
  process.exit(1);
});