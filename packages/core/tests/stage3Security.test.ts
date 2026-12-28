import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { applySecurityPatch } from "../src/patcher.js";
import {
  buildSecurityReport,
  formatReportMarkdown,
  saveSecurityReport,
} from "../src/reportGenerator.js";
import { SecurityReportSchema, type Finding } from "../src/schema.js";
import { calculateSecurityScore } from "../src/scoring.js";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeFinding(overrides: Partial<Finding>): Finding {
  return {
    id: "TEST-1",
    ruleId: "RULE_TEST",
    category: "sast",
    severity: "low",
    title: "Temuan uji",
    description: "Deskripsi uji",
    remediation: "Remediasi uji",
    patchable: false,
    ...overrides,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("Stage 3 Hardening — schema.ts & scoring.ts", () => {
  it("menolak URL non-http, SHA-256 invalid, lineEnd < lineStart, dan scoreDelta tidak konsisten", () => {
    const base = {
      schemaVersion: "1.0" as const,
      generatedAt: "2026-12-28T07:00:00.000Z",
      target: { url: "https://example.com", fileHashSha256: "a".repeat(64) },
      score: 80,
      grade: "B" as const,
      baselineScore: 50,
      scoreDelta: 30,
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      findings: [] as Finding[],
      disclaimers: ["Catatan pengujian."],
    };

    expect(SecurityReportSchema.safeParse(base).success).toBe(true);

    expect(
      SecurityReportSchema.safeParse({
        ...base,
        target: { ...base.target, url: "javascript:alert(1)" },
      }).success
    ).toBe(false);

    expect(
      SecurityReportSchema.safeParse({
        ...base,
        target: { ...base.target, fileHashSha256: "not-a-sha256" },
      }).success
    ).toBe(false);

    expect(
      SecurityReportSchema.safeParse({
        ...base,
        scoreDelta: 10,
      }).success
    ).toBe(false);

    expect(
      SecurityReportSchema.safeParse({
        ...base,
        findings: [
          makeFinding({
            location: { file: "src/app.ts", lineStart: 10, lineEnd: 5 },
          }),
        ],
      }).success
    ).toBe(false);
  });

  it("mempertahankan severitas tertinggi saat terjadi duplikasi id temuan", () => {
    const scored = calculateSecurityScore([
      makeFinding({ id: "DUP-1", severity: "low" }),
      makeFinding({ id: "DUP-1", severity: "critical" }),
    ]);

    expect(scored.uniqueFindingsCount).toBe(1);
    expect(scored.summary.critical).toBe(1);
    expect(scored.summary.low).toBe(0);
    expect(scored.score).toBe(75);
  });
});

describe("Stage 3 Hardening — patcher.ts", () => {
  it("memblokir modifikasi .git, .gateguard-backups, dan symlink menuju .git", async () => {
    const dir = createTempDir("gg-s3-patch-prot-");
    const gitDir = path.join(dir, ".git");
    const backupDir = path.join(dir, ".gateguard-backups");
    fs.mkdirSync(gitDir, { recursive: true });
    fs.mkdirSync(backupDir, { recursive: true });
    fs.writeFileSync(path.join(gitDir, "config"), "[core]\n");
    fs.writeFileSync(path.join(backupDir, "old.bak"), "old\n");

    const linkPath = path.join(dir, "git-alias");
    const linkType = process.platform === "win32" ? "junction" : "dir";
    fs.symlinkSync(gitDir, linkPath, linkType);

    await expect(
      applySecurityPatch({
        projectPath: dir,
        filePath: ".git/config",
        originalSnippet: "[core]",
        patchedSnippet: "[evil]",
        dryRun: false,
      })
    ).rejects.toThrow(/Akses ditolak/i);

    await expect(
      applySecurityPatch({
        projectPath: dir,
        filePath: ".gateguard-backups/old.bak",
        originalSnippet: "old",
        patchedSnippet: "new",
        dryRun: false,
      })
    ).rejects.toThrow(/Akses ditolak/i);

    await expect(
      applySecurityPatch({
        projectPath: dir,
        filePath: "git-alias/config",
        originalSnippet: "[core]",
        patchedSnippet: "[evil]",
        dryRun: false,
      })
    ).rejects.toThrow(/Akses ditolak/i);
  });

  it("menolak file biner dan kecocokan overlapping yang ambigu", async () => {
    const dir = createTempDir("gg-s3-patch-edge-");
    fs.writeFileSync(path.join(dir, "bin.dat"), Buffer.from([0x61, 0x00, 0x62]));
    fs.writeFileSync(path.join(dir, "overlap.txt"), "const s = 'aaa';\n");

    const binRes = await applySecurityPatch({
      projectPath: dir,
      filePath: "bin.dat",
      originalSnippet: "a",
      patchedSnippet: "b",
      dryRun: true,
    });
    expect(binRes.status).toBe("rejected");
    expect(binRes.reason).toMatch(/biner/i);

    const overlapRes = await applySecurityPatch({
      projectPath: dir,
      filePath: "overlap.txt",
      originalSnippet: "aa",
      patchedSnippet: "bb",
      dryRun: true,
    });
    expect(overlapRes.status).toBe("rejected");
    expect(overlapRes.reason).toMatch(/2 lokasi|ambigu/i);
  });

  it("menghasilkan unifiedDiff baris penuh untuk patch tengah baris dan nama backup unik", async () => {
    const dir = createTempDir("gg-s3-patch-diff-");
    fs.writeFileSync(
      path.join(dir, "api.ts"),
      'line1\nconst url = "http://a.test"; // comment\nline3\n'
    );

    const preview = await applySecurityPatch({
      projectPath: dir,
      filePath: "api.ts",
      originalSnippet: "http://a.test",
      patchedSnippet: "https://a.test",
      dryRun: true,
    });
    expect(preview.status).toBe("preview_only");
    expect(preview.unifiedDiff).toContain('-const url = "http://a.test"; // comment');
    expect(preview.unifiedDiff).toContain('+const url = "https://a.test"; // comment');

    const apply1 = await applySecurityPatch({
      projectPath: dir,
      filePath: "api.ts",
      originalSnippet: "http://a.test",
      patchedSnippet: "https://a.test",
      dryRun: false,
    });
    const apply2 = await applySecurityPatch({
      projectPath: dir,
      filePath: "api.ts",
      originalSnippet: "https://a.test",
      patchedSnippet: "https://b.test",
      dryRun: false,
    });

    expect(apply1.status).toBe("applied");
    expect(apply2.status).toBe("applied");
    expect(apply1.backupPath).not.toBe(apply2.backupPath);
    expect(fs.existsSync(path.join(dir, apply1.backupPath ?? ""))).toBe(true);
    expect(fs.existsSync(path.join(dir, apply2.backupPath ?? ""))).toBe(true);
  });
});

describe("Stage 3 Hardening — reportGenerator.ts", () => {
  it("merender em-dash UTF-8 bersih, membungkus backtick dinamis, dan menyaring newline", () => {
    const report = buildSecurityReport({
      target: { projectName: "demo\nproject" },
      findings: [
        makeFinding({
          id: "SQL-1",
          severity: "low",
          title: "Judul\n## Palsu",
          evidence: "`SELECT * FROM users WHERE id = ${id}`",
        }),
        makeFinding({
          id: "SQL-1",
          severity: "critical",
          title: "Judul\n## Palsu",
          evidence: "`SELECT * FROM users WHERE id = ${id}`",
        }),
      ],
    });

    expect(report.summary.critical).toBe(1);
    expect(report.score).toBe(75);

    const md = formatReportMarkdown(report);
    expect(md).toContain("# GateGuard MCP \u2014 Security Report");
    expect(md).not.toContain("\u00e2\u20ac\u201d");
    expect(md).toContain("`` `SELECT * FROM users WHERE id = ${id}` ``");
    expect(md).not.toContain("\n## Palsu");
    expect(md).toContain("demo project");
  });

  it("memblokir penulisan laporan ke .git dan .gateguard-backups serta menolak baseline direktori", async () => {
    const dir = createTempDir("gg-s3-rep-");
    const subDir = path.join(dir, "baseline-dir");
    fs.mkdirSync(subDir, { recursive: true });

    await expect(
      saveSecurityReport({
        projectPath: dir,
        target: { projectName: "demo" },
        findings: [],
        outputPath: ".git/report.json",
      })
    ).rejects.toThrow(/Akses ditolak/i);

    await expect(
      saveSecurityReport({
        projectPath: dir,
        target: { projectName: "demo" },
        findings: [],
        outputPath: ".gateguard-backups/report.json",
      })
    ).rejects.toThrow(/Akses ditolak/i);

    await expect(
      saveSecurityReport({
        projectPath: dir,
        target: { projectName: "demo" },
        findings: [],
        baselineReportPath: "baseline-dir",
      })
    ).rejects.toThrow(/bukan file reguler/i);
  });
});