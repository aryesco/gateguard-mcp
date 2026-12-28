import { z } from "zod";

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
  id: z.string(),
  ruleId: z.string(),
  category: FindingCategorySchema,
  severity: SeveritySchema,
  title: z.string(),
  description: z.string(),
  remediation: z.string(),
  cweId: z.string().optional(),
  cveIds: z.array(z.string()).optional(),
  location: z
    .object({
      file: z.string().optional(),
      lineStart: z.number().int().positive().optional(),
      lineEnd: z.number().int().positive().optional(),
      url: z.string().optional(),
    })
    .optional(),
  evidence: z.string().optional(),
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

export const SecurityReportSchema = z.object({
  schemaVersion: z.literal("1.0"),
  generatedAt: z.string().datetime(),
  target: z.object({
    url: z.string().optional(),
    projectName: z.string().optional(),
    fileHashSha256: z.string().optional(),
  }),
  score: z.number().int().min(0).max(100),
  grade: GradeSchema,
  baselineScore: z.number().int().min(0).max(100).optional(),
  scoreDelta: z.number().int().optional(),
  summary: SeveritySummarySchema,
  findings: z.array(FindingSchema),
  disclaimers: z.array(z.string()),
});
export type SecurityReport = z.infer<typeof SecurityReportSchema>;