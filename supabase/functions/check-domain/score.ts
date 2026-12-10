// Overall score 0..100 and grade A..F.
import type { CheckResult, Status } from "./types.ts";

export const WEIGHTS = { dmarc: 30, spf: 25, https: 20, dkim: 15, mx: 10 } as const;
export type CheckName = keyof typeof WEIGHTS;

// info = "could not prove either way" (e.g. DKIM not found by common selectors): half the weight.
const FRACTION: Record<Exclude<Status, "error">, number> = { pass: 1, warn: 0.5, info: 0.5, fail: 0 };

export type Grade = "A" | "B" | "C" | "D" | "F";

export function gradeFor(score: number): Grade {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

export function computeScore(
  checks: Record<CheckName, CheckResult<unknown>>,
  opts: { spoofable: boolean; spfPlusAll: boolean },
): { score: number | null; grade: Grade | null } {
  let earned = 0;
  let total = 0;
  for (const name of Object.keys(WEIGHTS) as CheckName[]) {
    const c = checks[name];
    if (c.status === "error" || c.skipped) continue; // not measured -> not counted
    earned += WEIGHTS[name] * FRACTION[c.status];
    total += WEIGHTS[name];
  }
  if (total === 0) return { score: null, grade: null };

  let score = Math.round((earned / total) * 100);
  // Caps: anyone can spoof the domain -> at most C; SPF "+all" authorizes the whole internet -> at most D.
  if (opts.spoofable) score = Math.min(score, 74);
  if (opts.spfPlusAll) score = Math.min(score, 59);
  return { score, grade: gradeFor(score) };
}
