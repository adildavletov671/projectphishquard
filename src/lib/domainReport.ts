// Turning check-domain codes into text: shared by the result card and the
// plain-text report, so both always say exactly the same thing.
import type { CheckName, CheckResult, DomainCheckResult, Finding } from "@/lib/supabase";
import { CHECK_NAMES } from "@/lib/supabase";
import type { TFunction } from "@/lib/i18n";

export const SERVICE_URL = "https://projectphishquard.vercel.app";

/**
 * What the user typed -> a bare domain. Only for convenience: strips the scheme,
 * "www.", any path/query and a trailing dot; the server validates strictly anyway.
 */
export function cleanDomainInput(input: string): string {
  let d = input.trim().toLowerCase();
  d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  d = d.split(/[/?#]/)[0];
  d = d.replace(/^www\./, "");
  d = d.replace(/\.$/, "");
  return d;
}

/** A check that is not in the score: skipped (does not apply) or could not be verified. */
export function isNotScored(check: CheckResult): boolean {
  return check.skipped === true || check.status === "error";
}

export function statusKey(check: CheckResult): string {
  return isNotScored(check) ? "dc.status.notScored" : `dc.status.${check.status}`;
}

const SEVERITY_ORDER: Record<Finding["severity"], number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** Most serious first (critical/high on top); equal severities keep the server's order. */
export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
}

// SPF findings about the final "all" qualifier.
const SPF_ALL_CODES = new Set(["spf_plus_all", "spf_neutral_all", "spf_softfail", "spf_hardfail", "spf_no_all"]);

/**
 * When the record itself has no "all" term but has redirect=, the effective "all" comes
 * from the redirect target. Saying "SPF ends with ~all" would contradict the record shown
 * next to it, so these findings get "_redirect" wording with the target. Returns the target.
 */
function spfAllViaRedirect(check: CheckResult | undefined): string | null {
  const redirect = check?.details?.redirect;
  if (typeof redirect !== "string" || !redirect || !check?.record) return null;
  const hasOwnAll = /(^|\s)[-+~?]?all(\s|$)/i.test(check.record);
  return hasOwnAll ? null : redirect;
}

function findingKey(f: Finding, check?: CheckResult): string {
  // "at least N lookups" when the walk stopped early.
  if (f.code === "spf_too_many_lookups" && f.params?.atLeast === true) return "spf_too_many_lookups_atLeast";
  // Exactly at the limit (e.g. 10 of 10) is "at the limit", not "close to it".
  if (f.code === "spf_lookups_near_limit" && typeof f.params?.count === "number" && f.params.count === f.params.limit) {
    return "spf_lookups_near_limit_atLimit";
  }
  if (SPF_ALL_CODES.has(f.code) && spfAllViaRedirect(check)) return `${f.code}_redirect`;
  return f.code;
}

function findingParams(f: Finding, t: TFunction, check?: CheckResult): Record<string, unknown> {
  const p: Record<string, unknown> = { ...(f.params ?? {}) };
  const redirect = SPF_ALL_CODES.has(f.code) ? spfAllViaRedirect(check) : null;
  if (redirect) p.redirect = redirect;
  if (typeof p.provider === "string") p.provider = t(`dc.provider.${p.provider}`);
  if (typeof p.maxAge === "number") p.days = Math.round(p.maxAge / 86400);
  return p;
}

export interface FindingText {
  severity: Finding["severity"];
  text: string;
  recommendation: string | null;
}

export function describeFinding(
  f: Finding,
  check: CheckResult | undefined,
  t: TFunction,
  has: (key: string) => boolean,
): FindingText {
  const key = findingKey(f, check);
  const params = findingParams(f, t, check);
  const textKey = `dc.f.${key}`;
  const recKey = `dc.r.${key}`;
  return {
    severity: f.severity,
    // Unknown code (server newer than the frontend): show the code instead of nothing.
    text: has(textKey) ? t(textKey, params) : f.code,
    recommendation: has(recKey) ? t(recKey, params) : null,
  };
}

// Order for the "Key issues" list when severities are equal: by weight in the score.
const MAIN_ORDER: CheckName[] = ["dmarc", "spf", "https", "dkim", "mx"];

export interface MainIssue {
  check: CheckName;
  severity: Finding["severity"];
  /** One line: "DMARC: …" */
  line: string;
}

/** Up to 3 critical/high findings across all checks, most serious first. Empty = show no block. */
export function mainIssues(r: DomainCheckResult, t: TFunction, has: (key: string) => boolean): MainIssue[] {
  const all: MainIssue[] = [];
  for (const name of MAIN_ORDER) {
    const check = r.checks[name];
    for (const f of check.findings) {
      if (f.severity !== "critical" && f.severity !== "high") continue;
      const key = findingKey(f, check);
      const shortKey = `dc.s.${key}`;
      const text = has(shortKey) ? t(shortKey, findingParams(f, t, check)) : describeFinding(f, check, t, has).text;
      all.push({ check: name, severity: f.severity, line: `${t(`dc.check.${name}.name`)}: ${text}` });
    }
  }
  return all.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]).slice(0, 3);
}

/** MX hosts in a readable form, e.g. "10 mx1.example.kz, 20 mx2.example.kz". */
export function mxHosts(check: CheckResult): string | null {
  const recs = check.details?.records;
  if (!Array.isArray(recs) || recs.length === 0) return null;
  const list = recs
    .filter((r): r is { priority: number; host: string } => typeof r?.host === "string" && r.host !== "" && r.host !== ".")
    .map((r) => `${r.priority} ${r.host}`);
  return list.length > 0 ? list.join(", ") : null;
}

/**
 * "08.12.2026, 20:59" in the user's local time. Numeric on purpose: browsers often
 * lack Kazakh locale data and print things like "2026 M12 8" for kk-KZ.
 */
export function formatDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getDate())}.${p(d.getMonth() + 1)}.${d.getFullYear()}, ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** Plain-text report in the current UI language, for pasting into an email. */
export function buildDomainReport(
  r: DomainCheckResult,
  t: TFunction,
  has: (key: string) => boolean,
): string {
  const lines: string[] = [];
  lines.push(t("dc.report.title", { domain: r.domain }));
  lines.push(`${t("dc.report.date")}: ${formatDate(r.checkedAt)}`);
  lines.push(
    r.grade !== null && r.score !== null
      ? `${t("dc.gradeLabel")}: ${r.grade} (${r.score}/100)`
      : `${t("dc.gradeLabel")}: ${t("dc.noScore")}`,
  );
  const main = mainIssues(r, t, has);
  if (main.length > 0) {
    lines.push(`${t("dc.main")}:`);
    for (const m of main) lines.push(`  ! ${m.line}`);
  }
  lines.push("");

  if (r.spoofable === true) {
    lines.push(`(!) ${t("dc.spoofTitle")}`);
    lines.push(t("dc.spoofText", { domain: r.domain }));
    lines.push("");
  }

  for (const name of CHECK_NAMES as CheckName[]) {
    const check = r.checks[name];
    lines.push(`${t(`dc.check.${name}.name`)} (${t(`dc.check.${name}.desc`)}): ${t(statusKey(check))}`);
    if (check.record) lines.push(`  ${t("dc.record")}: ${check.record}`);
    if (name === "mx") {
      const hosts = mxHosts(check);
      if (hosts) lines.push(`  ${t("dc.mxRecords")}: ${hosts}`);
    }
    for (const f of sortFindings(check.findings)) {
      const d = describeFinding(f, check, t, has);
      lines.push(`  - ${d.text}`);
      if (d.recommendation) lines.push(`    ${t("dc.recLabel")}: ${d.recommendation}`);
    }
    lines.push("");
  }

  lines.push(t("dc.report.footer", { url: SERVICE_URL }));
  return lines.join("\n");
}
