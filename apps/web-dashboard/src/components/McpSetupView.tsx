"use client";
import { usePersistedState } from "./DashboardStateProvider";

import { useState } from "react";
import {
  Check,
  Copy,
  FileDiff,
  Lock,
  ScanSearch,
  Shield,
  Terminal,
} from "lucide-react";

type ClientKey = "cursor" | "vscode" | "claude";
type ConfigMode = "npx" | "local";

interface ClientConfig {
  label: string;
  path: string;
  npxJson: string;
  localJson: string;
}

const CLIENT_CONFIGS: Record<ClientKey, ClientConfig> = {
  cursor: {
    label: "Cursor",
    path: "~/.cursor/mcp.json",
    npxJson: `{
  "mcpServers": {
    "gateguard-mcp": {
      "command": "npx",
      "args": ["-y", "@gateguard/mcp-server", "--stdio"],
      "env": {
        "GATEGUARD_MODE": "dry-run"
      }
    }
  }
}`,
    localJson: `{
  "mcpServers": {
    "gateguard-mcp": {
      "command": "node",
      "args": ["C:/Users/ACER/gateguard-mcp/apps/mcp-server/dist/index.js"],
      "env": {
        "GATEGUARD_MODE": "dry-run"
      }
    }
  }
}`,
  },
  vscode: {
    label: "VS Code",
    path: ".vscode/mcp.json",
    npxJson: `{
  "servers": {
    "gateguard-mcp": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@gateguard/mcp-server", "--stdio"]
    }
  }
}`,
    localJson: `{
  "servers": {
    "gateguard-mcp": {
      "type": "stdio",
      "command": "node",
      "args": ["C:/Users/ACER/gateguard-mcp/apps/mcp-server/dist/index.js"]
    }
  }
}`,
  },
  claude: {
    label: "Claude Desktop",
    path: "%APPDATA%\\Claude\\claude_desktop_config.json",
    npxJson: `{
  "mcpServers": {
    "gateguard-mcp": {
      "command": "npx",
      "args": ["-y", "@gateguard/mcp-server", "--stdio"],
      "env": {
        "GATEGUARD_MODE": "dry-run"
      }
    }
  }
}`,
    localJson: `{
  "mcpServers": {
    "gateguard-mcp": {
      "command": "node",
      "args": ["C:/Users/ACER/gateguard-mcp/apps/mcp-server/dist/index.js"],
      "env": {
        "GATEGUARD_MODE": "dry-run"
      }
    }
  }
}`,
  },
};

const EXAMPLE_PROMPTS = [
  "Audit this repo for secrets and CVEs, then propose dry-run patches",
  "Check my staging URL headers and generate security-report.json",
  "Scan src/ for wildcard CORS or XSS sinks before release",
] as const;

const READ_ONLY_TOOLS = [
  {
    name: "audit_url_security",
    description: "Inspect HTTP headers, SSL/TLS, CORS, and threat reputation for a URL.",
  },
  {
    name: "check_file_hash",
    description: "Verify installer SHA-256 digests against MalwareBazaar and VirusTotal.",
  },
  {
    name: "scan_repo_secrets",
    description: "Detect hardcoded API keys, tokens, and private credentials in source files.",
  },
  {
    name: "audit_dependencies",
    description: "Cross-reference lockfiles against known CVE advisories and upgrade paths.",
  },
  {
    name: "scan_code_vulnerabilities",
    description: "Run static SAST checks for injection, XSS, and unsafe CORS patterns.",
  },
] as const;

const GUIDED_ACTION_TOOLS = [
  {
    name: "apply_security_patch",
    description: "Preview dry-run diffs and apply approved security fixes to local files.",
  },
  {
    name: "generate_security_report",
    description: "Export baseline vs. post-patch findings to security-report.json.",
  },
] as const;

export function McpSetupView() {
  const [activeClient, setActiveClient] = usePersistedState<ClientKey>("mcpSetup.activeClient", "cursor");
  const [configMode, setConfigMode] = usePersistedState<ConfigMode>("mcpSetup.configMode", "npx");
  const [copiedJson, setCopiedJson] = useState(false);
  const [copiedPromptIdx, setCopiedPromptIdx] = useState<number | null>(null);

  const currentConfig = CLIENT_CONFIGS[activeClient];
  const jsonContent =
    configMode === "npx" ? currentConfig.npxJson : currentConfig.localJson;

  const handleCopyJson = () => {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(jsonContent).catch(() => {});
    }
    setCopiedJson(true);
    setTimeout(() => setCopiedJson(false), 1500);
  };

  const handleCopyPrompt = (idx: number, text: string) => {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    setCopiedPromptIdx(idx);
    setTimeout(() => {
      setCopiedPromptIdx((prev) => (prev === idx ? null : prev));
    }, 1500);
  };

  return (
    <div className="flex flex-col gap-6 md:gap-8">
      {/* 1. Compact 3-Step Horizontal Workflow Strip */}
      <section aria-label="Local MCP workflow">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-stretch">
          <div className="h-full bg-surface-container border border-outline-variant rounded-[10px] p-4 shadow-sm dark:shadow-none flex items-center gap-3">
            <div
              className="w-9 h-9 rounded-[6px] bg-primary-container text-on-primary-container flex items-center justify-center shrink-0"
              aria-hidden="true"
            >
              <Terminal size={18} />
            </div>
            <div className="flex flex-col gap-0.5">
              <span className="text-[15px] font-semibold text-on-surface">
                1. Connect Local MCP
              </span>
              <span className="text-[13px] text-on-surface-variant">
                stdio server on your machine
              </span>
            </div>
          </div>

          <div className="h-full bg-surface-container border border-outline-variant rounded-[10px] p-4 shadow-sm dark:shadow-none flex items-center gap-3">
            <div
              className="w-9 h-9 rounded-[6px] bg-primary-container text-on-primary-container flex items-center justify-center shrink-0"
              aria-hidden="true"
            >
              <ScanSearch size={18} />
            </div>
            <div className="flex flex-col gap-0.5">
              <span className="text-[15px] font-semibold text-on-surface">
                2. Audit via AI Chat
              </span>
              <span className="text-[13px] text-on-surface-variant">
                read-only scans for secrets, CVEs &amp; code
              </span>
            </div>
          </div>

          <div className="h-full bg-surface-container border border-outline-variant rounded-[10px] p-4 shadow-sm dark:shadow-none flex items-center gap-3">
            <div
              className="w-9 h-9 rounded-[6px] bg-warning-container text-on-warning-container flex items-center justify-center shrink-0"
              aria-hidden="true"
            >
              <FileDiff size={18} />
            </div>
            <div className="flex flex-col gap-0.5">
              <span className="text-[15px] font-semibold text-on-surface">
                3. Dry-Run Diff &amp; Patch
              </span>
              <span className="text-[13px] text-on-surface-variant">
                human-in-the-loop approval + re-scan
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* 2. Two-Column Main Area */}
      <section
        className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start"
        aria-label="MCP configuration and tools directory"
      >
        {/* Left Column: Client Configuration Panel */}
        <div className="lg:col-span-6 flex flex-col gap-6">
          <article className="bg-surface-container border border-outline-variant rounded-[10px] p-5 md:p-6 shadow-sm dark:shadow-none flex flex-col gap-5">
            <header className="flex flex-wrap items-center justify-between gap-3">
              <h1 className="text-[18px] font-semibold tracking-[-0.2px] text-on-surface">
                Client Configuration
              </h1>

              {/* Segmented Tabs: Cursor, VS Code, Claude Desktop */}
              <div
                className="inline-flex items-center p-1 rounded-[6px] bg-surface-container-high dark:bg-surface border border-outline-variant gap-1"
                role="tablist"
                aria-label="IDE client"
              >
                {(Object.keys(CLIENT_CONFIGS) as ClientKey[]).map((key) => {
                  const selected = activeClient === key;
                  return (
                    <button
                      key={key}
                      type="button"
                      role="tab"
                      aria-selected={selected}
                      onClick={() => setActiveClient(key)}
                      className={`px-3 py-1 rounded-[4px] text-[12px] font-medium whitespace-nowrap transition-colors duration-120 cursor-pointer ${
                        selected
                          ? "bg-surface-container dark:bg-surface-container-high text-on-surface shadow-sm dark:shadow-none"
                          : "text-on-surface-variant hover:text-on-surface"
                      }`}
                    >
                      {CLIENT_CONFIGS[key].label}
                    </button>
                  );
                })}
              </div>
            </header>

            {/* Mode switcher: npx vs local build */}
            <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
              <span className="text-on-surface-variant">Server execution mode:</span>
              <div
                role="group"
                aria-label="Execution mode"
                className="inline-flex items-center p-0.5 rounded-[6px] bg-surface-container-high dark:bg-surface border border-outline-variant gap-0.5"
              >
                <button
                  type="button"
                  onClick={() => setConfigMode("npx")}
                  className={`px-2.5 py-0.5 rounded-[4px] font-mono text-[11px] transition-colors duration-120 cursor-pointer ${
                    configMode === "npx"
                      ? "bg-surface-container dark:bg-surface-container-high text-on-surface shadow-sm dark:shadow-none"
                      : "text-on-surface-variant hover:text-on-surface"
                  }`}
                >
                  npx (Published)
                </button>
                <button
                  type="button"
                  onClick={() => setConfigMode("local")}
                  className={`px-2.5 py-0.5 rounded-[4px] font-mono text-[11px] transition-colors duration-120 cursor-pointer ${
                    configMode === "local"
                      ? "bg-surface-container dark:bg-surface-container-high text-on-surface shadow-sm dark:shadow-none"
                      : "text-on-surface-variant hover:text-on-surface"
                  }`}
                >
                  Local Build
                </button>
              </div>
            </div>

            {/* JSON Code Block */}
            <div className="bg-surface-container-high dark:bg-surface border border-outline-variant rounded-[10px] overflow-hidden">
              <div className="px-4 py-2 border-b border-outline-variant bg-surface-container dark:bg-surface-container-high flex items-center justify-between gap-3">
                <span className="font-mono text-[12px] text-on-surface-variant truncate">
                  {currentConfig.path}
                </span>
                <button
                  type="button"
                  onClick={handleCopyJson}
                  className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1 rounded-[6px] bg-surface-container border border-outline-variant text-on-surface text-[12px] font-medium hover:bg-surface-container-high hover:border-outline shadow-sm dark:shadow-none whitespace-nowrap transition-colors duration-120 cursor-pointer"
                >
                  {copiedJson ? (
                    <Check size={13} className="text-on-success-container" aria-hidden="true" />
                  ) : (
                    <Copy size={13} className="text-on-surface-variant" aria-hidden="true" />
                  )}
                  <span>{copiedJson ? "Copied" : "Copy JSON"}</span>
                </button>
              </div>
              <pre className="p-4 font-mono text-[12px] text-on-surface overflow-x-auto leading-relaxed">
                <code>{jsonContent}</code>
              </pre>
            </div>

            {/* Try These Prompts */}
            <div className="flex flex-col gap-3 pt-1">
              <h2 className="text-[12px] font-medium text-on-surface-variant">
                Try These Prompts
              </h2>
              <div className="flex flex-col gap-2">
                {EXAMPLE_PROMPTS.map((prompt, idx) => {
                  const isCopied = copiedPromptIdx === idx;
                  return (
                    <button
                      key={prompt}
                      type="button"
                      onClick={() => handleCopyPrompt(idx, prompt)}
                      className="text-left bg-surface-container-high border border-outline-variant hover:border-primary rounded-[6px] px-3 py-2.5 flex items-center justify-between gap-3 transition-colors duration-120 cursor-pointer"
                    >
                      <span className="font-mono text-[12px] text-on-surface">
                        &ldquo;{prompt}&rdquo;
                      </span>
                      {isCopied ? (
                        <Check
                          size={15}
                          className="text-on-success-container shrink-0"
                          aria-hidden="true"
                        />
                      ) : (
                        <Copy
                          size={15}
                          className="text-on-surface-variant shrink-0"
                          aria-hidden="true"
                        />
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          </article>
        </div>

        {/* Right Column: 7 MCP Tools Directory */}
        <div className="lg:col-span-6 flex flex-col gap-6">
          <article className="bg-surface-container border border-outline-variant rounded-[10px] p-5 md:p-6 shadow-sm dark:shadow-none flex flex-col gap-6">
            <header className="flex items-center justify-between gap-2">
              <h2 className="text-[18px] font-semibold tracking-[-0.2px] text-on-surface">
                7 MCP Tools Directory
              </h2>
              <span className="font-mono text-[12px] text-on-surface-variant tabular-nums">
                7 tools
              </span>
            </header>

            {/* Group 1: Read-Only Scanners */}
            <div className="flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-primary-container border border-outline-variant dark:border-transparent text-on-primary-container text-[12px] font-medium">
                  <Lock size={12} aria-hidden="true" />
                  <span>Read-Only Scanners</span>
                </span>
              </div>

              <div className="flex flex-col divide-y divide-outline-variant border border-outline-variant rounded-[10px] bg-surface-container-high overflow-hidden">
                {READ_ONLY_TOOLS.map((tool) => (
                  <div key={tool.name} className="px-4 py-3 flex flex-col gap-1">
                    <code className="font-mono text-[13px] font-medium text-primary">
                      {tool.name}
                    </code>
                    <span className="text-[13px] text-on-surface-variant">
                      {tool.description}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {/* Group 2: Guided Actions — Requires User Approval */}
            <div className="flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-warning-container border border-outline-variant dark:border-transparent text-on-warning-container text-[12px] font-medium">
                  <Shield size={12} aria-hidden="true" />
                  <span>Guided Actions — Requires User Approval</span>
                </span>
              </div>

              <div className="flex flex-col divide-y divide-outline-variant border border-outline-variant rounded-[10px] bg-surface-container-high overflow-hidden">
                {GUIDED_ACTION_TOOLS.map((tool) => (
                  <div key={tool.name} className="px-4 py-3 flex flex-col gap-1">
                    <code className="font-mono text-[13px] font-medium text-on-warning-container">
                      {tool.name}
                    </code>
                    <span className="text-[13px] text-on-surface-variant">
                      {tool.description}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </article>
        </div>
      </section>
    </div>
  );
}