// Shared types of the check-domain response.
// The server returns finding CODES (+ params); all human-readable text and
// recommendations live in src/locales/*.json on the frontend.

export type Status = "pass" | "warn" | "fail" | "info" | "error";
export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type ParamValue = string | number | boolean | string[];

export interface Finding {
  code: string;
  severity: Severity;
  params?: Record<string, ParamValue>;
}

export interface CheckResult<D> {
  status: Status;
  /** true = the check does not apply (e.g. no website) and is left out of the score */
  skipped?: boolean;
  record?: string | null;
  details: D;
  findings: Finding[];
}

export interface MxRecord {
  priority: number;
  host: string;
}

/**
 * DNS lookups used by the checks. `null` = no such records (NXDOMAIN or no data).
 * Throws DnsError when the lookup itself failed (timeout, SERVFAIL, ...).
 */
export interface DnsLookup {
  txt(name: string): Promise<string[] | null>;
  mx(name: string): Promise<MxRecord[] | null>;
  a(name: string): Promise<string[] | null>;
  aaaa(name: string): Promise<string[] | null>;
  ns(name: string): Promise<string[] | null>;
}

export class DnsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DnsError";
  }
}

/** Worst status first, used to combine findings into a check status. */
export function statusFromFindings(findings: Finding[]): Status {
  if (findings.some((f) => f.severity === "critical" || f.severity === "high")) return "fail";
  if (findings.some((f) => f.severity === "medium" || f.severity === "low")) return "warn";
  return "pass";
}
