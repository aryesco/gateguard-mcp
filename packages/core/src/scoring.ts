import type { Finding, Grade, Severity, SeveritySummary } from "./schema.js";

export const SEVERITY_PENALTIES: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 2,
  info: 0,
};

export interface ScoreResult {
  score: number;
  grade: Grade;
  summary: SeveritySummary;
  uniqueFindingsCount: number;
}

export function scoreToGrade(score: number): Grade {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

export function calculateSecurityScore(findings: Finding[]): ScoreResult {
  const uniqueMap = new Map<string, Finding>();
  for (const finding of findings) {
    if (!uniqueMap.has(finding.id)) {
      uniqueMap.set(finding.id, finding);
    }
  }

  const summary: SeveritySummary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  let penalty = 0;
  for (const finding of uniqueMap.values()) {
    summary[finding.severity] += 1;
    penalty += SEVERITY_PENALTIES[finding.severity];
  }

  const score = Math.max(0, 100 - penalty);
  return {
    score,
    grade: scoreToGrade(score),
    summary,
    uniqueFindingsCount: uniqueMap.size,
  };
}

export function computeScoreDelta(
  baselineScore: number | undefined,
  currentScore: number
): number | undefined {
  if (baselineScore === undefined) return undefined;
  return currentScore - baselineScore;
}