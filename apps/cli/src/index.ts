#!/usr/bin/env node
import { sanitizeProviderError } from "@gateguard/agent";
import { runCli } from "./cli.js";

runCli(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    const raw = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Fatal CLI error: ${sanitizeProviderError(raw)}\n`);
    process.exitCode = 1;
  });
