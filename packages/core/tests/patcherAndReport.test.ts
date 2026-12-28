import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  applySecurityPatch,
  formatReportMarkdown,
  saveSecurityReport,
  type Finding,
} from "../src/index.js";

const sampleFinding: Finding = {
  id: "SAST_CORS_WILDCARD:src/server.ts:2",
  ruleId: "SAST_CORS_WILDCARD",
  category: "sast",
  severity: "medium",
  title: "Konfigurasi CORS wildcard (*) terlalu permisif",
  description: "Mengizinkan semua origin membuka akses lintas domain.",
  remediation: "Ganti wildcard (*) dengan allowlist origin resmi.",
  cweId: "CWE-942",
  location: { file: "src/server.ts", lineStart: 2, lineEnd: 2 },
  evidence: 'app.use(cors({ origin: "*" }));',
  patchable: true,
};

describe("Safe Patcher (dry_run & backup)", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gateguard-patch-"));
    await fs.mkdir(path.join(tmpDir, "src"), { recursive: true });
    await fs.writeFile(
      path.join(tmpDir, "src", "server.ts"),
      'import cors from "cors";\r\napp.use(cors({ origin: "*" }));\r\nexport default app;\r\n',
      "utf8"
    );
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("menampilkan unified diff tanpa mengubah file saat dryRun=true, lalu menambal dan membuat backup saat dryRun=false", async () => {
    const preview = await applySecurityPatch({
      projectPath: tmpDir,
      filePath: "src/server.ts",
      originalSnippet: 'app.use(cors({ origin: "*" }));',
      patchedSnippet: 'app.use(cors({ origin: process.env.ALLOWED_ORIGIN }));',
      dryRun: true,
    });

    expect(preview.status).toBe("preview_only");
    expect(preview.backupCreated).toBe(false);
    expect(preview.unifiedDiff).toContain('-app.use(cors({ origin: "*" }));');
    expect(preview.unifiedDiff).toContain('+app.use(cors({ origin: process.env.ALLOWED_ORIGIN }));');

    const contentAfterDryRun = await fs.readFile(path.join(tmpDir, "src", "server.ts"), "utf8");
    expect(contentAfterDryRun).toContain('origin: "*"');

    const applied = await applySecurityPatch({
      projectPath: tmpDir,
      filePath: "src/server.ts",
      originalSnippet: 'app.use(cors({ origin: "*" }));',
      patchedSnippet: 'app.use(cors({ origin: process.env.ALLOWED_ORIGIN }));',
      dryRun: false,
    });

    expect(applied.status).toBe("applied");
    expect(applied.backupCreated).toBe(true);
    expect(applied.backupPath).toMatch(/^\.gateguard-backups\//);

    const contentAfterApply = await fs.readFile(path.join(tmpDir, "src", "server.ts"), "utf8");
    expect(contentAfterApply).toContain("process.env.ALLOWED_ORIGIN");
    expect(contentAfterApply).toContain("\r\n");

    const backupContent = await fs.readFile(path.join(tmpDir, applied.backupPath!), "utf8");
    expect(backupContent).toContain('origin: "*"');
  });

  it("menolak tambalan jika snippet tidak ditemukan atau ambigu (muncul lebih dari sekali)", async () => {
    await fs.writeFile(path.join(tmpDir, "src", "dup.ts"), "const x = 1;\nconst x = 1;\n", "utf8");

    const notFound = await applySecurityPatch({
      projectPath: tmpDir,
      filePath: "src/dup.ts",
      originalSnippet: "const y = 2;",
      patchedSnippet: "const y = 3;",
      dryRun: true,
    });
    expect(notFound.status).toBe("rejected");

    const ambiguous = await applySecurityPatch({
      projectPath: tmpDir,
      filePath: "src/dup.ts",
      originalSnippet: "const x = 1;",
      patchedSnippet: "const x = 2;",
      dryRun: true,
    });
    expect(ambiguous.status).toBe("rejected");
    expect(ambiguous.reason).toMatch(/ambigu/i);
  });

  it("menolak path traversal ke luar workspace", async () => {
    await expect(
      applySecurityPatch({
        projectPath: tmpDir,
        filePath: "../../outside.ts",
        originalSnippet: "a",
        patchedSnippet: "b",
        dryRun: true,
      })
    ).rejects.toThrow(/Akses ditolak/);
  });
});

describe("Security Report Generator", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gateguard-report-"));
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("menyimpan baseline JSON lalu menghitung scoreDelta positif pada laporan pasca-perbaikan dan mendukung format Markdown", async () => {
    const baseline = await saveSecurityReport({
      projectPath: tmpDir,
      target: { projectName: "demo-app" },
      findings: [sampleFinding],
      outputFormat: "json",
      outputPath: "baseline-report.json",
    });
    expect(baseline.report.score).toBe(93);
    expect(baseline.report.grade).toBe("A");

    const postPatch = await saveSecurityReport({
      projectPath: tmpDir,
      target: { projectName: "demo-app" },
      findings: [],
      baselineReportPath: "baseline-report.json",
      outputFormat: "markdown",
      outputPath: "security-report.md",
    });

    expect(postPatch.report.score).toBe(100);
    expect(postPatch.report.baselineScore).toBe(93);
    expect(postPatch.report.scoreDelta).toBe(7);

    const md = formatReportMarkdown(postPatch.report);
    expect(md).toContain("Grade A");
    expect(md).toContain("+7 dari baseline 93");
  });
});