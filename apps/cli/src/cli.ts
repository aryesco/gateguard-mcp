import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  AI_PROVIDER_IDS,
  AI_PROVIDER_REGISTRY,
  generateSecurityPatchWithAi,
  runAutonomousAudit,
  sanitizeProviderError,
  type AiProviderConfig,
  type AiProviderId,
} from "@gateguard/agent";
import { LocalFsWorkspace, type Severity } from "@gateguard/core";
import {
  buildSarifReport,
  formatMarkdownReport,
  formatTerminalReport,
} from "./formatters.js";

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env?: NodeJS.ProcessEnv;
  fetchFn?: typeof fetch;
}

const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const VALID_SEVERITIES = new Set<string>(["critical", "high", "medium", "low", "info"]);
const VALID_FORMATS = new Set<string>(["text", "json", "sarif", "markdown"]);
const PROTECTED_OUTPUT_SEGMENTS = new Set([".git", ".gateguard-backups"]);

const HELP_TEXT = `GateGuard CLI \u2014 Pre-Release Security Auditor & AI Auto-Patcher

Usage:
  gateguard scan [path] [options]
  gateguard fix [path] [options]
  gateguard --help

Commands:
  scan                  Memindai kode sumber (secret, SAST, CVE, opsional URL & AI)
  fix                   Membuat (atau menerapkan) patch keamanan AI dengan verifikasi re-scan

Scan Options:
  --url <url>           Audit pasif URL target
  --no-deps             Lewati audit CVE dependensi (OSV.dev)
  --ai-triage           Aktifkan AI triage untuk menyaring false positive (BYOK)
  --semantic            Aktifkan AI white-box semantic audit (BYOK)
  --fail-on <sev>       Exit code 1 jika ada temuan >= critical|high|medium|low|info
  --format <fmt>        Format output: text | json | sarif | markdown (default: text)
  --output <file>       Simpan output laporan ke file

Fix Options:
  --apply               Terapkan patch ke disk (default: dry-run preview)
  --max-fixes <n>       Batas jumlah temuan yang dipatch (default: 5, maks: 25)
  --severity <sev>      Minimal severity untuk dipatch (default: high)

AI BYOK Options (menggunakan env var agar API key aman dari shell history):
  --provider <id>       ${AI_PROVIDER_IDS.join(" | ")}
  --model <name>        Nama model LLM
  --base-url <url>      Custom endpoint (mis. Ollama http://127.0.0.1:11434/v1)
  --lang <id|en>        Bahasa output AI (default: id)

Environment Variables untuk BYOK API Key:
  GATEGUARD_AI_API_KEY, GEMINI_API_KEY, GROQ_API_KEY, OPENROUTER_API_KEY,
  OPENAI_API_KEY, ANTHROPIC_API_KEY
`;

function resolveEnvApiKey(
  provider: AiProviderId,
  env: NodeJS.ProcessEnv
): string | undefined {
  const generic = env.GATEGUARD_AI_API_KEY?.trim();
  if (generic) return generic;

  const map: Partial<Record<AiProviderId, string>> = {
    gemini: env.GEMINI_API_KEY,
    groq: env.GROQ_API_KEY,
    openrouter: env.OPENROUTER_API_KEY,
    openai: env.OPENAI_API_KEY,
    anthropic: env.ANTHROPIC_API_KEY,
  };
  const specific = map[provider]?.trim();
  return specific || undefined;
}

function resolveAiConfigFromFlags(
  values: {
    provider?: string;
    model?: string;
    "base-url"?: string;
  },
  env: NodeJS.ProcessEnv,
  required: boolean,
  fetchFn?: typeof fetch
): AiProviderConfig | null {
  const rawProvider = values.provider?.trim() || env.GATEGUARD_AI_PROVIDER?.trim();
  if (!rawProvider) {
    if (required) {
      throw new Error(
        `Penyedia AI wajib ditentukan lewat --provider (${AI_PROVIDER_IDS.join(", ")}) atau env GATEGUARD_AI_PROVIDER.`
      );
    }
    return null;
  }

  if (!AI_PROVIDER_IDS.includes(rawProvider as AiProviderId)) {
    throw new Error(
      `Provider AI "${rawProvider}" tidak dikenal. Pilih: ${AI_PROVIDER_IDS.join(", ")}.`
    );
  }

  const provider = rawProvider as AiProviderId;
  const descriptor = AI_PROVIDER_REGISTRY[provider];
  const apiKey = resolveEnvApiKey(provider, env);

  if (descriptor.requiresApiKey && !apiKey) {
    throw new Error(
      `API key tidak ditemukan untuk ${descriptor.label}. Set env GATEGUARD_AI_API_KEY atau key penyedia terkait.`
    );
  }

  return {
    provider,
    apiKey,
    model: values.model?.trim() || env.GATEGUARD_AI_MODEL?.trim() || descriptor.defaultModel,
    baseUrl: values["base-url"]?.trim() || env.GATEGUARD_AI_BASE_URL?.trim() || descriptor.defaultBaseUrl,
    fetchFn,
  };
}

async function assertExistingDirectory(targetDir: string, displayInput: string): Promise<void> {
  let stat;
  try {
    stat = await fs.stat(targetDir);
  } catch {
    throw new Error(`Direktori target tidak ditemukan atau tidak dapat diakses: "${displayInput}".`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`Target "${displayInput}" bukan direktori yang valid.`);
  }
}

async function writeOutputFileSafe(rawOutputPath: string, content: string): Promise<string> {
  if (!rawOutputPath.trim() || rawOutputPath.includes("\0")) {
    throw new Error("Path --output tidak valid.");
  }

  const outPath = path.resolve(rawOutputPath);
  const segments = outPath.split(/[\\/]+/).filter(Boolean);
  if (segments.some((seg) => PROTECTED_OUTPUT_SEGMENTS.has(seg.toLowerCase()))) {
    throw new Error(
      `Akses ditolak: penulisan output ke direktori internal ("${rawOutputPath}") tidak diizinkan.`
    );
  }

  try {
    const existing = await fs.lstat(outPath);
    if (existing.isSymbolicLink() || existing.isDirectory()) {
      throw new Error(
        `Akses ditolak: path --output "${rawOutputPath}" adalah symbolic link atau direktori.`
      );
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code !== "ENOENT") {
      throw err;
    }
  }

  await fs.mkdir(path.dirname(outPath), { recursive: true });
  const tmpPath = path.join(
    path.dirname(outPath),
    `.gateguard-out-tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`
  );
  try {
    await fs.writeFile(tmpPath, content, { encoding: "utf8", flag: "wx", mode: 0o644 });
    await fs.rename(tmpPath, outPath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }

  return outPath;
}

export function meetsSeverityThreshold(
  severity: Severity,
  threshold: Severity
): boolean {
  return SEVERITY_WEIGHT[severity] >= SEVERITY_WEIGHT[threshold];
}

export async function runCli(
  argv: string[],
  io: CliIo = {
    stdout: (t) => process.stdout.write(t),
    stderr: (t) => process.stderr.write(t),
  }
): Promise<number> {
  const env = io.env ?? process.env;

  if (argv.length === 0 || argv[0] === "-h" || argv[0] === "--help" || argv[0] === "help") {
    io.stdout(HELP_TEXT);
    return 0;
  }

  const command = argv[0];
  if (command !== "scan" && command !== "fix") {
    io.stderr(`Perintah tidak dikenal: "${command}". Gunakan "gateguard --help".\n`);
    return 2;
  }

  let parsed;
  try {
    parsed = parseArgs({
      args: argv.slice(1),
      allowPositionals: true,
      options: {
        help: { type: "boolean", short: "h", default: false },
        url: { type: "string" },
        "no-deps": { type: "boolean", default: false },
        "ai-triage": { type: "boolean", default: false },
        semantic: { type: "boolean", default: false },
        "fail-on": { type: "string" },
        format: { type: "string", default: "text" },
        output: { type: "string", short: "o" },
        apply: { type: "boolean", default: false },
        "max-fixes": { type: "string", default: "5" },
        severity: { type: "string", default: "high" },
        provider: { type: "string" },
        model: { type: "string" },
        "base-url": { type: "string" },
        lang: { type: "string", default: "id" },
      },
    });
  } catch (err) {
    io.stderr(`Argumen tidak valid: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  if (parsed.values.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }

  const lang = parsed.values.lang?.toLowerCase() === "en" ? "en" : "id";
  const rawPositional = parsed.positionals[0];
  const targetDir = rawPositional ? path.resolve(rawPositional) : process.cwd();

  let activeApiKey: string | undefined;

  try {
    if (command === "scan") {
      const format = (parsed.values.format ?? "text").toLowerCase();
      if (!VALID_FORMATS.has(format)) {
        io.stderr(`Format "${format}" tidak didukung. Pilih: text, json, sarif, markdown.\n`);
        return 2;
      }

      const failOnRaw = parsed.values["fail-on"]?.toLowerCase();
      if (failOnRaw && !VALID_SEVERITIES.has(failOnRaw)) {
        io.stderr(`Nilai --fail-on "${failOnRaw}" tidak valid. Pilih: critical, high, medium, low, info.\n`);
        return 2;
      }

      const needsAi = Boolean(parsed.values["ai-triage"] || parsed.values.semantic);
      const wantsAi = needsAi || Boolean(parsed.values.provider?.trim());
      const aiConfig = wantsAi
        ? resolveAiConfigFromFlags(parsed.values, env, needsAi, io.fetchFn)
        : null;
      activeApiKey = aiConfig?.apiKey;

      const onlyUrl = Boolean(parsed.values.url && parsed.positionals.length === 0);
      if (!onlyUrl) {
        await assertExistingDirectory(targetDir, rawPositional ?? targetDir);
      }
      const workspace = onlyUrl ? undefined : new LocalFsWorkspace(targetDir);

      const result = await runAutonomousAudit(aiConfig, {
        workspace,
        url: parsed.values.url,
        includeDependencies: !parsed.values["no-deps"],
        includeAiTriage: Boolean(parsed.values["ai-triage"]),
        includeSemanticAudit: Boolean(parsed.values.semantic),
        language: lang,
        dependencyOptions: io.fetchFn ? { fetchFn: io.fetchFn } : undefined,
        urlOptions: io.fetchFn ? { fetchFn: io.fetchFn } : undefined,
      });

      let rendered: string;
      if (format === "sarif") {
        rendered = `${JSON.stringify(buildSarifReport(result), null, 2)}\n`;
      } else if (format === "json") {
        rendered = `${JSON.stringify(result, null, 2)}\n`;
      } else if (format === "markdown") {
        rendered = formatMarkdownReport(result);
      } else {
        rendered = formatTerminalReport(result);
      }

      if (parsed.values.output) {
        const outPath = await writeOutputFileSafe(parsed.values.output, rendered);
        io.stdout(`Laporan (${format}) disimpan ke: ${outPath}\n`);
      } else {
        io.stdout(rendered);
      }

      if (failOnRaw) {
        const threshold = failOnRaw as Severity;
        const breached = result.findings.some((f) =>
          meetsSeverityThreshold(f.severity, threshold)
        );
        if (breached) {
          io.stderr(
            `Quality gate gagal: ditemukan kerentanan dengan severity >= ${threshold.toUpperCase()}.\n`
          );
          return 1;
        }
      }

      return 0;
    }

    // --- command === "fix" ---
    const minSevRaw = (parsed.values.severity ?? "high").toLowerCase();
    if (!VALID_SEVERITIES.has(minSevRaw)) {
      io.stderr(`Severity "${minSevRaw}" tidak valid.\n`);
      return 2;
    }
    const minSev = minSevRaw as Severity;

    const rawMaxFixes = parsed.values["max-fixes"] ?? "5";
    const parsedMaxFixes = Number(rawMaxFixes);
    if (!Number.isInteger(parsedMaxFixes) || parsedMaxFixes < 1 || parsedMaxFixes > 25) {
      io.stderr(`Nilai --max-fixes "${rawMaxFixes}" tidak valid (harus bilangan bulat 1-25).\n`);
      return 2;
    }
    const maxFixes = parsedMaxFixes;

    await assertExistingDirectory(targetDir, rawPositional ?? targetDir);

    const aiConfig = resolveAiConfigFromFlags(parsed.values, env, true, io.fetchFn);
    if (!aiConfig) {
      io.stderr("Konfigurasi AI wajib untuk perintah fix.\n");
      return 2;
    }
    activeApiKey = aiConfig.apiKey;

    const workspace = new LocalFsWorkspace(targetDir);
    const audit = await runAutonomousAudit(null, {
      workspace,
      includeDependencies: false,
      includeAiTriage: false,
      includeSemanticAudit: false,
      language: lang,
    });

    const candidates = audit.findings
      .filter(
        (f) =>
          f.patchable &&
          Boolean(f.location?.file) &&
          meetsSeverityThreshold(f.severity, minSev)
      )
      .slice(0, maxFixes);

    if (candidates.length === 0) {
      io.stdout(
        `Tidak ada temuan patchable dengan severity >= ${minSev.toUpperCase()} di ${targetDir}.\n`
      );
      return 0;
    }

    const applyMode = Boolean(parsed.values.apply);
    io.stdout(
      `Memproses ${candidates.length} temuan (mode: ${applyMode ? "APPLY" : "DRY-RUN PREVIEW"})...\n\n`
    );

    let failedCount = 0;
    for (const finding of candidates) {
      try {
        const patchRes = await generateSecurityPatchWithAi(aiConfig, workspace, finding, {
          apply: applyMode,
          verifyRescan: applyMode,
          maxAttempts: 2,
          language: lang,
        });

        io.stdout(
          `=== [${patchRes.status.toUpperCase()}] ${finding.ruleId} (${patchRes.filePath}) ===\n`
        );
        io.stdout(`Alasan: ${patchRes.explanation}\n`);
        if (patchRes.patchResult.unifiedDiff) {
          io.stdout(`${patchRes.patchResult.unifiedDiff}\n`);
        }
        if (patchRes.status === "applied" && patchRes.verifiedClean !== undefined) {
          io.stdout(
            `Verifikasi re-scan: ${patchRes.verifiedClean ? "CLEAN" : "MASIH ADA TEMUAN"}\n`
          );
          if (!patchRes.verifiedClean) {
            failedCount += 1;
          }
        }
        if (patchRes.status === "rejected") {
          failedCount += 1;
          io.stderr(`Patch ditolak: ${patchRes.patchResult.reason ?? "alasan tidak diketahui"}\n`);
        }
        io.stdout("\n");
      } catch (patchErr) {
        failedCount += 1;
        io.stderr(
          `Gagal memproses patch untuk ${finding.ruleId} (${finding.location?.file ?? "-"}): ${sanitizeProviderError(
            patchErr instanceof Error ? patchErr.message : String(patchErr),
            activeApiKey
          )}\n\n`
        );
      }
    }

    if (!applyMode) {
      io.stdout("Dry-run selesai. Tambahkan --apply untuk menulis tambalan ke disk.\n");
    }

    return failedCount > 0 ? 1 : 0;
  } catch (err) {
    io.stderr(
      `GateGuard CLI error: ${sanitizeProviderError(
        err instanceof Error ? err.message : String(err),
        activeApiKey
      )}\n`
    );
    return 1;
  }
}
