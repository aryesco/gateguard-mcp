import fs from "node:fs/promises";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  applySecurityPatch,
  assertWithinWorkspace,
  auditDependencies,
  auditUrlSecurity,
  buildSecurityReport,
  calculateSecurityScore,
  checkFileHash,
  checkUrlReputation,
  deduplicateFindingsHighestSeverity,
  formatReportMarkdown,
  saveSecurityReport,
  scanCodeVulnerabilities,
  scanRepoSecrets,
  type DnsLookupLike,
  type FetchLike,
  type Finding,
} from "@gateguard/core";

export interface GateGuardServerDeps {
  fetchFn?: FetchLike;
  lookupFn?: DnsLookupLike;
  virusTotalApiKey?: string;
  abuseChAuthKey?: string;
  allowedRoots?: string[];
}

const MAX_ERROR_MESSAGE_LENGTH = 500;
const MAX_REPORT_DISCLAIMERS = 50;
const MAX_DISCLAIMER_LEN = 1000;

function okResult(payload: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }],
  };
}

function collectSensitiveTokens(deps: GateGuardServerDeps): string[] {
  const candidates = [
    deps.virusTotalApiKey,
    deps.abuseChAuthKey,
    process.env.VIRUSTOTAL_API_KEY,
    process.env.ABUSECH_AUTH_KEY,
  ];
  return candidates
    .map((v) => (typeof v === "string" ? v.trim() : ""))
    .filter((v) => v.length >= 8);
}

function sanitizeErrorMessage(err: unknown, sensitiveTokens: string[]): string {
  let message = err instanceof Error ? err.message : String(err);
  for (const token of sensitiveTokens) {
    message = message.split(token).join("[REDACTED]");
    const encoded = encodeURIComponent(token);
    if (encoded !== token) {
      message = message.split(encoded).join("[REDACTED]");
    }
  }
  message = message.replace(/\r?\n+/g, " ").trim();
  if (message.length > MAX_ERROR_MESSAGE_LENGTH) {
    return `${message.slice(0, MAX_ERROR_MESSAGE_LENGTH - 3)}...`;
  }
  return message || "Terjadi kesalahan internal saat memproses permintaan.";
}

function makeErrorResult(sensitiveTokens: string[], err: unknown, hint?: string) {
  return {
    isError: true as const,
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(
          {
            error: sanitizeErrorMessage(err, sensitiveTokens),
            ...(hint ? { hint } : {}),
          },
          null,
          2
        ),
      },
    ],
  };
}

function assertWithinAllowedRoots(targetPath: string, allowedRoots?: string[]): string {
  if (typeof targetPath !== "string" || targetPath.includes("\0")) {
    throw new Error("Akses ditolak: path mengandung karakter tidak valid.");
  }

  const resolved = path.resolve(targetPath);
  if (!allowedRoots || allowedRoots.length === 0) {
    return resolved;
  }

  for (const root of allowedRoots) {
    const resolvedRoot = path.resolve(root);
    try {
      assertWithinWorkspace(resolvedRoot, resolved);
      return resolved;
    } catch {
      // Coba root berikutnya yang diizinkan
    }
  }

  throw new Error(
    `Akses ditolak: path "${targetPath}" berada di luar daftar direktori yang diizinkan (GATEGUARD_ALLOWED_ROOTS).`
  );
}

async function assertExistingProjectDirectory(
  projectPath: string,
  allowedRoots?: string[]
): Promise<string> {
  const resolved = assertWithinAllowedRoots(projectPath, allowedRoots);
  try {
    const stat = await fs.stat(resolved);
    if (!stat.isDirectory()) {
      throw new Error(`Path "${projectPath}" bukan direktori proyek yang valid.`);
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes("bukan direktori")) {
      throw err;
    }
    throw new Error(`Direktori proyek "${projectPath}" tidak ditemukan atau tidak dapat diakses.`);
  }
  return resolved;
}

export function createGateGuardServer(deps: GateGuardServerDeps = {}): McpServer {
  const server = new McpServer({
    name: "gateguard-mcp",
    version: "0.1.0",
  });

  const sensitiveTokens = collectSensitiveTokens(deps);
  const errorResult = (err: unknown, hint?: string) => makeErrorResult(sensitiveTokens, err, hint);

  // 1. audit_url_security (Read-Only)
  server.registerTool(
    "audit_url_security",
    {
      title: "Passive URL Security Auditor",
      description:
        "Menjalankan audit keamanan pasif pada URL publik (6 Security Headers, HTTPS/SSL, CORS, kebocoran .env/.git, dan reputasi malware/phishing URLhaus/VirusTotal). Hanya untuk pemeriksaan pasif; tidak mengirim payload serangan aktif.",
      inputSchema: {
        url: z.string().min(1).max(2048).url().describe("URL website publik yang diawali http:// atau https://"),
        check_reputation: z
          .boolean()
          .default(true)
          .describe("Cek reputasi URL ke database ancaman publik (URLhaus/VirusTotal)"),
        check_sensitive_files: z
          .boolean()
          .default(true)
          .describe("Lakukan probe pasif apakah /.env atau /.git/config terbuka ke publik"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ url, check_reputation, check_sensitive_files }) => {
      try {
        const audit = await auditUrlSecurity(url, {
          checkSensitiveFiles: check_sensitive_files,
          fetchFn: deps.fetchFn,
          lookupFn: deps.lookupFn,
        });

        let reputation: Awaited<ReturnType<typeof checkUrlReputation>> | null = null;
        const combinedFindings: Finding[] = [...audit.findings];
        const disclaimers = [...audit.disclaimers];

        if (check_reputation) {
          try {
            reputation = await checkUrlReputation(audit.finalUrl, {
              fetchFn: deps.fetchFn,
              virusTotalApiKey: deps.virusTotalApiKey,
              abuseChAuthKey: deps.abuseChAuthKey,
            });
            disclaimers.push(reputation.disclaimer);

            if (reputation.reputation === "malicious") {
              combinedFindings.push({
                id: `REPUTATION_URL_MALICIOUS:${audit.finalUrl}`.slice(0, 480),
                ruleId: "REPUTATION_URL_MALICIOUS",
                category: "reputation",
                severity: "critical",
                title: "URL tercatat berbahaya di database ancaman publik",
                description: `URL ${audit.finalUrl} terdeteksi berbahaya (${reputation.detectionsCount} deteksi) pada sumber threat intelligence.`,
                remediation:
                  "Segera periksa apakah domain atau server disusupi, bersihkan file berbahaya, lalu ajukan peninjauan ulang ke penyedia threat intelligence.",
                location: { url: audit.finalUrl },
                patchable: false,
              });
            }
          } catch {
            disclaimers.push(
              "Pemeriksaan reputasi URL eksternal sedang tidak tersedia; hasil audit header, SSL, dan CORS tetap ditampilkan."
            );
          }
        }

        const uniqueFindings = deduplicateFindingsHighestSeverity(combinedFindings);
        const scored = calculateSecurityScore(uniqueFindings);

        return okResult({
          input_url: audit.inputUrl,
          final_url: audit.finalUrl,
          status_code: audit.statusCode,
          score: scored.score,
          grade: scored.grade,
          summary: scored.summary,
          ssl_status: audit.sslStatus,
          cors_status: audit.corsStatus,
          headers_audit: audit.headersAudit,
          reputation: reputation
            ? {
                status: reputation.reputation,
                detections_count: reputation.detectionsCount,
                sources_checked: reputation.sourcesChecked,
                cached: reputation.cached,
              }
            : null,
          findings: uniqueFindings,
          disclaimers,
          cached: audit.cached,
        });
      } catch (err) {
        return errorResult(
          err,
          "Pastikan URL valid, dapat diakses publik (bukan localhost/IP privat), dan gunakan protokol http/https."
        );
      }
    }
  );

  // 2. check_file_hash (Read-Only)
  server.registerTool(
    "check_file_hash",
    {
      title: "File SHA-256 Hash & Malware Checker",
      description:
        "Menghitung hash SHA-256 dari file lokal (atau menerima hash SHA-256 langsung), membandingkannya dengan expected checksum opsional, dan mencocokkannya ke MalwareBazaar/VirusTotal tanpa mengunggah isi file.",
      inputSchema: {
        file_path: z
          .string()
          .min(1)
          .max(1024)
          .optional()
          .describe("Path file lokal (.exe, .msi, .apk, .zip, dll.) yang akan dihitung hash SHA-256-nya"),
        sha256: z
          .string()
          .min(1)
          .max(128)
          .optional()
          .describe("Hash SHA-256 (64 karakter hex) jika ingin mengecek hash secara langsung"),
        expected_sha256: z
          .string()
          .min(1)
          .max(128)
          .optional()
          .describe("Checksum SHA-256 resmi untuk verifikasi integritas file"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ file_path, sha256, expected_sha256 }) => {
      try {
        if (file_path && sha256) {
          return errorResult(
            new Error("Harap berikan salah satu saja: file_path atau sha256 (jangan keduanya bersamaan)."),
            "Gunakan file_path untuk menghitung hash file lokal, atau sha256 untuk memeriksa hash secara langsung."
          );
        }

        const safeFilePath = file_path
          ? assertWithinAllowedRoots(file_path, deps.allowedRoots)
          : undefined;

        const result = await checkFileHash(
          {
            filePath: safeFilePath,
            sha256,
            expectedSha256: expected_sha256,
          },
          {
            fetchFn: deps.fetchFn,
            virusTotalApiKey: deps.virusTotalApiKey,
            abuseChAuthKey: deps.abuseChAuthKey,
          }
        );

        return okResult({
          sha256: result.sha256,
          checksum_match: result.checksumMatch,
          threat_status: result.threatStatus,
          detections_count: result.detectionsCount,
          sources_checked: result.sourcesChecked,
          cached: result.cached,
          disclaimer: result.disclaimer,
        });
      } catch (err) {
        return errorResult(
          err,
          "Berikan minimal salah satu parameter: file_path (file lokal yang valid) atau sha256 (64 karakter hex)."
        );
      }
    }
  );

  // 3. scan_repo_secrets (Read-Only)
  server.registerTool(
    "scan_repo_secrets",
    {
      title: "Repository Secret Scanner",
      description:
        "Memindai folder proyek lokal untuk menemukan API key, token, password, atau private key yang hardcoded. Seluruh nilai rahasia disamarkan (masked) sebelum dikembalikan agar tidak bocor ke LLM.",
      inputSchema: {
        project_path: z.string().min(1).max(1024).describe("Path direktori root proyek lokal yang akan dipindai"),
        include_ignored: z
          .boolean()
          .default(false)
          .describe("Sertakan folder yang biasanya diabaikan seperti dist/build (default: false)"),
        target_files: z
          .array(z.string().min(1).max(512))
          .max(500)
          .optional()
          .describe("Daftar path file relatif opsional untuk re-scan cepat setelah patching"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ project_path, include_ignored, target_files }) => {
      try {
        const safeProjectPath = await assertExistingProjectDirectory(project_path, deps.allowedRoots);
        const result = await scanRepoSecrets(safeProjectPath, {
          includeIgnored: include_ignored,
          targetFiles: target_files,
        });

        return okResult({
          project_path: result.projectPath,
          scanned_files_count: result.scannedFilesCount,
          findings_count: result.findings.length,
          findings: result.findings,
        });
      } catch (err) {
        return errorResult(
          err,
          "Pastikan project_path adalah direktori yang ada, valid, dan seluruh target_files berada di dalam workspace tersebut."
        );
      }
    }
  );

  // 4. audit_dependencies (Read-Only)
  server.registerTool(
    "audit_dependencies",
    {
      title: "Dependency CVE Auditor (OSV.dev)",
      description:
        "Membaca file manifes proyek (package-lock.json/package.json, requirements.txt, Cargo.lock/Cargo.toml) lalu memeriksa celah CVE resmi ke OSV.dev API secara batch tanpa biaya.",
      inputSchema: {
        project_path: z.string().min(1).max(1024).describe("Path direktori root proyek lokal"),
        ecosystem: z
          .enum(["npm", "pypi", "crates", "auto"])
          .default("auto")
          .describe("Ekosistem paket yang ingin diaudit (default: auto)"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ project_path, ecosystem }) => {
      try {
        const safeProjectPath = await assertExistingProjectDirectory(project_path, deps.allowedRoots);
        const result = await auditDependencies(safeProjectPath, {
          ecosystem,
          fetchFn: deps.fetchFn,
        });

        return okResult({
          project_path: result.projectPath,
          manifest_files: result.manifestFiles,
          total_packages: result.totalPackages,
          vulnerable_packages_count: result.vulnerablePackages.length,
          vulnerable_packages: result.vulnerablePackages,
          findings: result.findings,
          warnings: result.warnings,
        });
      } catch (err) {
        return errorResult(err, "Pastikan project_path adalah direktori proyek yang ada dan dapat dibaca.");
      }
    }
  );

  // 5. scan_code_vulnerabilities (Read-Only)
  server.registerTool(
    "scan_code_vulnerabilities",
    {
      title: "Lightweight SAST Code Scanner",
      description:
        "Mendeteksi pola kode rawan serangan di proyek lokal (SQL Injection, eval/new Function, XSS unsafe HTML, CORS wildcard, cookie tidak aman, HTTP hardcoded). Mendukung target_files untuk re-scan cepat pasca tambalan.",
      inputSchema: {
        project_path: z.string().min(1).max(1024).describe("Path direktori root proyek lokal"),
        target_files: z
          .array(z.string().min(1).max(512))
          .max(500)
          .optional()
          .describe("Daftar path file relatif opsional untuk memindai file tertentu saja"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ project_path, target_files }) => {
      try {
        const safeProjectPath = await assertExistingProjectDirectory(project_path, deps.allowedRoots);
        const result = await scanCodeVulnerabilities(safeProjectPath, {
          targetFiles: target_files,
        });

        return okResult({
          project_path: result.projectPath,
          scanned_files_count: result.scannedFilesCount,
          findings_count: result.findings.length,
          findings: result.findings,
        });
      } catch (err) {
        return errorResult(
          err,
          "Pastikan project_path adalah direktori yang valid dan seluruh target_files berada di dalam workspace."
        );
      }
    }
  );

  // 6. apply_security_patch (Write / Guided Action)
  server.registerTool(
    "apply_security_patch",
    {
      title: "Guided Security Patcher (Dry-Run & Backup)",
      description:
        "Menambal celah keamanan pada file di dalam project_path secara presisi. ATURAN WAJIB: Selalu panggil dengan dry_run: true terlebih dahulu untuk memperlihatkan unified_diff kepada pengguna dan meminta persetujuan eksplisit. Hanya panggil dry_run: false setelah pengguna menyetujui, lalu segera jalankan scan ulang pada file tersebut.",
      inputSchema: {
        project_path: z.string().min(1).max(1024).describe("Path direktori root proyek lokal"),
        file_path: z.string().min(1).max(512).describe("Path file relatif di dalam project_path yang akan ditambal"),
        original_snippet: z
          .string()
          .min(1)
          .max(200_000)
          .describe("Potongan kode asli persis (harus cocok tepat satu kali di file target)"),
        patched_snippet: z
          .string()
          .max(200_000)
          .describe("Potongan kode perbaikan yang menggantikan original_snippet (boleh kosong untuk menghapus baris rentan)"),
        dry_run: z
          .boolean()
          .default(true)
          .describe("true = hanya pratinjau unified diff tanpa mengubah file; false = tulis perubahan + buat backup"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async ({ project_path, file_path, original_snippet, patched_snippet, dry_run }) => {
      try {
        const safeProjectPath = await assertExistingProjectDirectory(project_path, deps.allowedRoots);
        const result = await applySecurityPatch({
          projectPath: safeProjectPath,
          filePath: file_path,
          originalSnippet: original_snippet,
          patchedSnippet: patched_snippet,
          dryRun: dry_run,
        });

        return okResult({
          status: result.status,
          file_path: result.filePath,
          unified_diff: result.unifiedDiff,
          backup_created: result.backupCreated,
          backup_path: result.backupPath ?? null,
          reason: result.reason ?? null,
          next_step: result.nextStep,
        });
      } catch (err) {
        return errorResult(
          err,
          "Pastikan project_path valid, file_path berada di dalam project_path (bukan .git), dan original_snippet cocok tepat satu kali."
        );
      }
    }
  );

  // 7. generate_security_report (Write / Reporting)
  server.registerTool(
    "generate_security_report",
    {
      title: "Security Report Generator (A-F Score)",
      description:
        "Menjalankan gabungan pemindaian proyek lokal dan/atau URL, menghitung Skor Keamanan 0-100 (Grade A-F) serta delta skor dari baseline opsional, lalu menyimpan file security-report.json (siap diimpor ke Web Dashboard) atau Markdown.",
      inputSchema: {
        project_path: z
          .string()
          .min(1)
          .max(1024)
          .optional()
          .describe("Path direktori root proyek lokal (diperlukan untuk menyimpan file laporan dan audit kode)"),
        url: z
          .string()
          .min(1)
          .max(2048)
          .url()
          .optional()
          .describe("URL staging/produksi opsional untuk digabungkan ke laporan"),
        baseline_report_path: z
          .string()
          .min(1)
          .max(512)
          .optional()
          .describe("Path relatif file baseline JSON di dalam project_path untuk menghitung score_delta"),
        output_format: z
          .enum(["json", "markdown"])
          .default("json")
          .describe("Format file laporan: json (default, kompatibel Web Dashboard) atau markdown"),
        output_path: z
          .string()
          .min(1)
          .max(512)
          .optional()
          .describe("Nama/path relatif file output di dalam project_path (default: security-report.json atau security-report.md)"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async ({ project_path, url, baseline_report_path, output_format, output_path }) => {
      try {
        if (!project_path && !url) {
          return errorResult(
            new Error("Harap berikan minimal project_path atau url."),
            "Sertakan project_path untuk audit repositori lokal dan/atau url untuk audit website."
          );
        }

        if (!project_path && (baseline_report_path || output_path)) {
          return errorResult(
            new Error("Parameter baseline_report_path dan output_path memerlukan project_path."),
            "Sertakan project_path jika ingin membaca file baseline atau menyimpan file laporan ke disk."
          );
        }

        const findings: Finding[] = [];
        const disclaimers = new Set<string>();
        const warnings: string[] = [];
        const target: { url?: string; projectName?: string } = {};

        const addDisclaimer = (text: string) => {
          if (disclaimers.size >= MAX_REPORT_DISCLAIMERS) return;
          const clean = text.replace(/\r?\n+/g, " ").trim();
          if (!clean) return;
          disclaimers.add(
            clean.length > MAX_DISCLAIMER_LEN
              ? `${clean.slice(0, MAX_DISCLAIMER_LEN - 3)}...`
              : clean
          );
        };

        let safeProjectPath: string | undefined;
        if (project_path) {
          safeProjectPath = await assertExistingProjectDirectory(project_path, deps.allowedRoots);
          const rawName = path.basename(safeProjectPath) || safeProjectPath;
          target.projectName = rawName.slice(0, 200);
          const [secrets, depsAudit, codeScan] = await Promise.all([
            scanRepoSecrets(safeProjectPath),
            auditDependencies(safeProjectPath, { fetchFn: deps.fetchFn }),
            scanCodeVulnerabilities(safeProjectPath),
          ]);
          findings.push(...secrets.findings, ...depsAudit.findings, ...codeScan.findings);
          for (const warning of depsAudit.warnings) {
            warnings.push(warning);
            addDisclaimer(`Peringatan audit dependensi: ${warning}`);
          }
        }

        if (url) {
          const urlAudit = await auditUrlSecurity(url, {
            fetchFn: deps.fetchFn,
            lookupFn: deps.lookupFn,
          });
          target.url = urlAudit.finalUrl.slice(0, 2048);
          findings.push(...urlAudit.findings);
          for (const d of urlAudit.disclaimers) addDisclaimer(d);

          try {
            const rep = await checkUrlReputation(urlAudit.finalUrl, {
              fetchFn: deps.fetchFn,
              virusTotalApiKey: deps.virusTotalApiKey,
              abuseChAuthKey: deps.abuseChAuthKey,
            });
            addDisclaimer(rep.disclaimer);
            if (rep.reputation === "malicious") {
              findings.push({
                id: `REPUTATION_URL_MALICIOUS:${urlAudit.finalUrl}`.slice(0, 480),
                ruleId: "REPUTATION_URL_MALICIOUS",
                category: "reputation",
                severity: "critical",
                title: "URL tercatat berbahaya di database ancaman publik",
                description: `URL ${urlAudit.finalUrl} terdeteksi berbahaya (${rep.detectionsCount} deteksi).`,
                remediation: "Segera lakukan investigasi dan pembersihan domain/server.",
                location: { url: urlAudit.finalUrl },
                patchable: false,
              });
            }
          } catch {
            addDisclaimer(
              "Pemeriksaan reputasi URL eksternal sedang tidak tersedia; hasil audit lainnya tetap disertakan."
            );
          }
        }

        const disclaimerList =
          disclaimers.size > 0
            ? Array.from(disclaimers)
            : [
                "Laporan dihasilkan dengan pemindaian pasif dan analisis statis ringan.",
                "Hasil bersih bukan jaminan 100% bebas dari celah logika bisnis atau ancaman zero-day.",
              ];

        if (safeProjectPath) {
          const saved = await saveSecurityReport({
            projectPath: safeProjectPath,
            target,
            findings,
            baselineReportPath: baseline_report_path,
            outputFormat: output_format,
            outputPath: output_path,
            disclaimers: disclaimerList,
          });

          return okResult({
            overall_score: saved.report.score,
            grade: saved.report.grade,
            baseline_score: saved.report.baselineScore ?? null,
            score_delta: saved.report.scoreDelta ?? null,
            summary_by_severity: saved.report.summary,
            findings_count: saved.report.findings.length,
            saved_report_path: saved.savedReportPath,
            output_format: saved.outputFormat,
            warnings,
          });
        }

        const inMemoryReport = buildSecurityReport({
          target,
          findings,
          disclaimers: disclaimerList,
        });

        return okResult({
          overall_score: inMemoryReport.score,
          grade: inMemoryReport.grade,
          baseline_score: null,
          score_delta: null,
          summary_by_severity: inMemoryReport.summary,
          findings_count: inMemoryReport.findings.length,
          saved_report_path: null,
          output_format,
          warnings,
          report: inMemoryReport,
          ...(output_format === "markdown"
            ? { markdown: formatReportMarkdown(inMemoryReport) }
            : {}),
        });
      } catch (err) {
        return errorResult(
          err,
          "Periksa kembali parameter project_path, url, atau baseline_report_path."
        );
      }
    }
  );

  return server;
}
