import { z } from "zod";

const SHA256_REGEX = /^[a-f0-9]{64}$/i;

function isSafeHttpUrl(val: string): boolean {
  try {
    const parsed = new URL(val);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      !parsed.username &&
      !parsed.password
    );
  } catch {
    return false;
  }
}

export const SeveritySchema = z.enum(["critical", "high", "medium", "low", "info"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const GradeSchema = z.enum(["A", "B", "C", "D", "F"]);
export type Grade = z.infer<typeof GradeSchema>;

export const FindingCategorySchema = z.enum([
  "headers",
  "ssl",
  "cors",
  "reputation",
  "malware_hash",
  "secret",
  "dependency_cve",
  "sast",
  "exposure",
]);
export type FindingCategory = z.infer<typeof FindingCategorySchema>;

export const FindingSchema = z.object({
  id: z.string().min(1).max(500),
  ruleId: z.string().min(1).max(120),
  category: FindingCategorySchema,
  severity: SeveritySchema,
  title: z.string().min(1).max(400),
  description: z.string().min(1).max(4000),
  remediation: z.string().min(1).max(4000),
  cweId: z.string().max(64).optional(),
  cveIds: z.array(z.string().min(1).max(64)).max(100).optional(),
  location: z
    .object({
      file: z.string().max(512).optional(),
      lineStart: z.number().int().positive().optional(),
      lineEnd: z.number().int().positive().optional(),
      url: z
        .string()
        .max(2048)
        .refine(isSafeHttpUrl, "URL lokasi harus menggunakan skema http/https tanpa kredensial.")
        .optional(),
    })
    .refine(
      (loc) =>
        loc.lineStart === undefined ||
        loc.lineEnd === undefined ||
        loc.lineEnd >= loc.lineStart,
      "lineEnd harus lebih besar atau sama dengan lineStart."
    )
    .optional(),
  evidence: z.string().max(2000).optional(),
  patchable: z.boolean().default(false),
});
export type Finding = z.infer<typeof FindingSchema>;

export const SeveritySummarySchema = z.object({
  critical: z.number().int().nonnegative(),
  high: z.number().int().nonnegative(),
  medium: z.number().int().nonnegative(),
  low: z.number().int().nonnegative(),
  info: z.number().int().nonnegative(),
});
export type SeveritySummary = z.infer<typeof SeveritySummarySchema>;

export const SecurityReportSchema = z
  .object({
    schemaVersion: z.literal("1.0"),
    generatedAt: z.string().datetime(),
    target: z.object({
      url: z
        .string()
        .max(2048)
        .refine(isSafeHttpUrl, "URL target harus menggunakan skema http/https tanpa kredensial.")
        .optional(),
      projectName: z.string().max(200).optional(),
      fileHashSha256: z
        .string()
        .regex(SHA256_REGEX, "fileHashSha256 harus berupa 64 karakter heksadesimal.")
        .optional(),
    }),
    score: z.number().int().min(0).max(100),
    grade: GradeSchema,
    baselineScore: z.number().int().min(0).max(100).optional(),
    scoreDelta: z.number().int().min(-100).max(100).optional(),
    summary: SeveritySummarySchema,
    findings: z.array(FindingSchema).max(5000),
    disclaimers: z.array(z.string().max(1000)).max(50),
  })
  .refine(
    (report) =>
      report.scoreDelta === undefined ||
      (report.baselineScore !== undefined &&
        report.scoreDelta === report.score - report.baselineScore),
    "scoreDelta tidak konsisten dengan selisih score dan baselineScore."
  );
export type SecurityReport = z.infer<typeof SecurityReportSchema>;
