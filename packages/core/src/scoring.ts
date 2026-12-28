import type { Finding, Grade, Severity, SeveritySummary } from "./schema.js";

export const SEVERITY_PENALTIES: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 2,
  info: 0,
};

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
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

export function deduplicateFindingsHighestSeverity(findings: Finding[]): Finding[] {
  const uniqueMap = new Map<string, Finding>();
  for (const finding of findings) {
    const existing = uniqueMap.get(finding.id);
    if (!existing || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.severity]) {
      uniqueMap.set(finding.id, finding);
    }
  }
  return Array.from(uniqueMap.values());
}

export function calculateSecurityScore(findings: Finding[]): ScoreResult {
  const uniqueFindings = deduplicateFindingsHighestSeverity(findings);

  const summary: SeveritySummary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  let penalty = 0;
  for (const finding of uniqueFindings) {
    summary[finding.severity] += 1;
    penalty += SEVERITY_PENALTIES[finding.severity];
  }

  const score = Math.max(0, 100 - penalty);
  return {
    score,
    grade: scoreToGrade(score),
    summary,
    uniqueFindingsCount: uniqueFindings.length,
  };
}

export function computeScoreDelta(
  baselineScore: number | undefined,
  currentScore: number
): number | undefined {
  if (baselineScore === undefined) return undefined;
  return currentScore - baselineScore;
}