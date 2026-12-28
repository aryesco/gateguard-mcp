# GateGuard MCP

Passive pre-release security auditor and human-in-the-loop automated code fixer built with TypeScript, Model Context Protocol (MCP), and Next.js — engineered to run on **100% zero-cost infrastructure**.

## Architecture

This repository is organized as an npm workspace monorepo:

| Workspace | Package Name | Purpose |
| :--- | :--- | :--- |
| `packages/core` | `@gateguard/core` | Shared passive auditing engine: SSRF-safe URL & header auditor, threat-intel adapters (URLhaus, MalwareBazaar, VirusTotal), secret scanner, dependency CVE auditor (OSV.dev), lightweight SAST rules, dry-run patcher, and JSON report generator. |
| `apps/mcp-server` | `@gateguard/mcp-server` | Local stdio MCP server exposing 7 security tools (5 read-only scanners + 2 approval-gated actions) for Cursor, VS Code, and Claude Desktop. |
| `apps/web-dashboard` | `@gateguard/web-dashboard` | Responsive Dark/Light Next.js dashboard featuring URL Security Auditor, 100% client-side SHA-256 File Hash Checker, Local MCP Report Visualizer, and MCP Setup guide. |

## Security & Privacy Design

* **Passive Auditing Only:** Inspects HTTP response headers, SSL/TLS redirect behavior, CORS configuration, and common sensitive file exposures (`.env`, `.git/config`) without active exploitation.
* **SSRF Protection:** Blocks localhost, private RFC1918 ranges, link-local metadata IPs, and non-HTTP(S) schemes before any outbound request.
* **100% Client-Side File Hashing:** Installer binaries (`.exe`, `.msi`, `.apk`, `.zip`) are hashed locally in the browser using the Web Crypto API (`SHA-256`). Raw files never leave the user's device.
* **Secret Masking:** Detected credentials are masked before being returned to AI clients or written into reports.
* **Human-in-the-Loop Patching:** `apply_security_patch` defaults to `dry_run: true`, showing a unified diff preview and creating a backup before modifying local files.

## 7 MCP Tools

### Read-Only Scanners (`readOnlyHint: true`)
1. `audit_url_security` — Inspect HTTP security headers, HTTPS/SSL, CORS, sensitive file exposure, and threat reputation.
2. `check_file_hash` — Compute/verify file SHA-256 checksums and query MalwareBazaar & VirusTotal.
3. `scan_repo_secrets` — Scan repositories for hardcoded API keys, tokens, and private credentials with automatic masking.
4. `audit_dependencies` — Cross-reference project lockfiles against OSV.dev CVE advisories.
5. `scan_code_vulnerabilities` — Static SAST checks for common risks (wildcard CORS, unsafe HTML sinks, injection patterns).

### Guided Actions (`readOnlyHint: false`)
6. `apply_security_patch` — Preview unified diffs (`dry_run: true`) and apply user-approved fixes with `.bak` backup.
7. `generate_security_report` — Export findings and optional baseline-vs-post-patch score deltas to `security-report.json`.

## Quick Start

### Prerequisites
* Node.js 20+ and npm 10+

### Install, Build & Test
~~~bash
npm install
npm run build
npm test
~~~

### Run Web Dashboard Locally
~~~bash
npm run dev -w @gateguard/web-dashboard
~~~
Open `http://localhost:3000`.

### Optional Free-Tier Threat Intelligence Keys
Copy `.env.example` to `apps/web-dashboard/.env.local` (or set environment variables in your MCP client / Vercel project):
* `ABUSECH_AUTH_KEY` — Free API key from `auth.abuse.ch` (URLhaus & MalwareBazaar).
* `VIRUSTOTAL_API_KEY` — Free API key from `virustotal.com`.

If omitted, GateGuard MCP gracefully skips those providers while keeping all core audits functional.

## Connecting Local MCP Server

After running `npm run build`, add the server to your AI client configuration (example for `.vscode/mcp.json`):

~~~json
{
  "servers": {
    "gateguard-mcp": {
      "type": "stdio",
      "command": "node",
      "args": ["<absolute-path-to-repo>/apps/mcp-server/dist/index.js"]
    }
  }
}
~~~

## Disclaimer

GateGuard MCP performs passive checks, public threat-intelligence lookups, and lightweight static analysis. A clean audit result or score of 100 does not guarantee protection against zero-day vulnerabilities, authenticated backend flaws, or business-logic bugs.