import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  assertWithinWorkspace,
  calculateSecurityScore,
  maskSecret,
  SecurityReportSchema,
  type Finding,
} from "../src/index.js";

const makeFinding = (id: string, severity: Finding["severity"]): Finding => ({
  id,
  ruleId: `RULE_${severity.toUpperCase()}`,
  category: "sast",
  severity,
  title: `Temuan ${severity}`,
  description: "Deskripsi contoh",
  remediation: "Langkah perbaikan contoh",
  patchable: true,
});

describe("Scoring Engine", () => {
  it("memberikan skor 100 dan Grade A jika tidak ada temuan", () => {
    const res = calculateSecurityScore([]);
    expect(res.score).toBe(100);
    expect(res.grade).toBe("A");
  });

  it("mengurangi poin sesuai bobot dan mengabaikan ID duplikat", () => {
    const findings: Finding[] = [
      makeFinding("f1", "critical"),
      makeFinding("f1", "critical"),
      makeFinding("f2", "high"),
      makeFinding("f3", "medium"),
      makeFinding("f4", "low"),
    ];
    const res = calculateSecurityScore(findings);
    expect(res.score).toBe(51);
    expect(res.grade).toBe("D");
    expect(res.summary).toEqual({ critical: 1, high: 1, medium: 1, low: 1, info: 0 });
  });

  it("membatasi skor minimum pada angka 0 (Grade F)", () => {
    const findings = Array.from({ length: 6 }, (_, i) => makeFinding(`c${i}`, "critical"));
    const res = calculateSecurityScore(findings);
    expect(res.score).toBe(0);
    expect(res.grade).toBe("F");
  });
});

describe("Security Guards", () => {
  it("menyamarkan secret panjang dan menyembunyikan total secret pendek", () => {
    expect(maskSecret("ghp_1234567890abcdef")).toBe("ghp_****cdef");
    expect(maskSecret("pass1234")).toBe("****");
  });

  it("mengizinkan path di dalam workspace dan menolak path traversal", () => {
    const root = path.resolve("mock-workspace");
    const safePath = assertWithinWorkspace(root, "src/index.ts");
    expect(safePath).toBe(path.join(root, "src", "index.ts"));

    expect(() => assertWithinWorkspace(root, "../../etc/passwd")).toThrow(/Akses ditolak/);
  });
});

describe("SecurityReportSchema", () => {
  it("memvalidasi struktur JSON rapor yang sesuai PRD", () => {
    const report = SecurityReportSchema.parse({
      schemaVersion: "1.0",
      generatedAt: new Date().toISOString(),
      target: { url: "https://example.com" },
      score: 93,
      grade: "A",
      summary: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
      findings: [makeFinding("h1", "medium")],
      disclaimers: ["Cek pasif bukan jaminan bebas ancaman zero-day."],
    });
    expect(report.grade).toBe("A");
  });
});