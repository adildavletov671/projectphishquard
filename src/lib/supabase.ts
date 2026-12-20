const SUPABASE_URL = import.meta.env.VITE_SUPABASE_URL;
const SUPABASE_ANON_KEY = import.meta.env.VITE_SUPABASE_ANON_KEY;

/** Longest email text the server accepts (MAX_EMAIL_CHARS in analyze-email): keep in sync. */
export const MAX_EMAIL_CHARS = 10_000;

export async function analyzeEmail(
  emailText: string,
  adminKey?: string,
  lang?: string
): Promise<AnalysisResult> {
  const apiUrl = `${SUPABASE_URL}/functions/v1/analyze-email`;
  const payload: Record<string, string> = { emailText };
  if (adminKey) payload.adminKey = adminKey;
  if (lang) payload.lang = lang;
  const response = await fetch(apiUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${SUPABASE_ANON_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  const body = await response.json().catch(() => ({}));

  if (response.status === 429 || body?.error === "rate_limit_exceeded") {
    // Text comes from the frontend translations, never from the server.
    throw new RateLimitError();
  }

  if (!response.ok) {
    if (body?.error === "invalid_json" || body?.error === "text_too_long") {
      throw new Error(body.error);
    }
    throw new Error("request_failed");
  }

  if (!body.verdict || !Array.isArray(body.flags)) {
    throw new Error("invalid_json");
  }

  return {
    verdict: body.verdict,
    confidence: body.confidence,
    flags: body.flags,
    recommendation: body.recommendation,
    remaining: typeof body.remaining === "number" ? body.remaining : undefined,
    limit: typeof body.limit === "number" ? body.limit : undefined,
    admin: body.admin === true,
  };
}

export class RateLimitError extends Error {
  constructor() {
    super("rate_limit_exceeded");
    this.name = "RateLimitError";
  }
}

export type Verdict = "dangerous" | "suspicious" | "safe";

export interface Flag {
  type: string;
  description: string;
}

export interface AnalysisResult {
  verdict: Verdict;
  confidence: number;
  flags: Flag[];
  recommendation: string;
  remaining?: number;
  limit?: number;
  admin?: boolean;
}

// ---------------------------------------------------------------------------
// check-domain: deterministic SPF / DMARC / DKIM / MX / HTTPS check.
// The server returns only codes (+ params); every text lives in src/locales/*.json.

export type CheckStatus = "pass" | "warn" | "fail" | "info" | "error";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Grade = "A" | "B" | "C" | "D" | "F";
export type CheckName = "spf" | "dmarc" | "dkim" | "mx" | "https";
export const CHECK_NAMES: CheckName[] = ["spf", "dmarc", "dkim", "mx", "https"];

export type ParamValue = string | number | boolean | string[];

export interface Finding {
  code: string;
  severity: Severity;
  params?: Record<string, ParamValue>;
}

export interface CheckResult {
  status: CheckStatus;
  skipped?: boolean;
  record?: string | null;
  details: Record<string, unknown>;
  findings: Finding[];
}

export interface DomainCheckResult {
  domain: string;
  checkedAt: string;
  score: number | null;
  grade: Grade | null;
  spoofable: boolean | null;
  checks: Record<CheckName, CheckResult>;
  remaining?: number;
  limit?: number;
  admin?: boolean;
}

/** Error from check-domain; `code` is a server error code or "request_failed". */
export class DomainCheckError extends Error {
  code: string;
  remaining?: number;
  limit?: number;
  admin?: boolean;
  constructor(code: string, extra: { remaining?: number; limit?: number; admin?: boolean } = {}) {
    super(code);
    this.name = "DomainCheckError";
    this.code = code;
    this.remaining = extra.remaining;
    this.limit = extra.limit;
    this.admin = extra.admin;
  }
}

const DOMAIN_ERROR_CODES = new Set([
  "invalid_domain",
  "domain_not_found",
  "dns_unavailable",
  "rate_limit_exceeded",
  "method_not_allowed",
  "internal",
]);

// Same transport as analyzeEmail (plain fetch with the legacy anon JWT), so both
// functions behave identically behind the verify_jwt gateway.
export async function checkDomain(domain: string, adminKey?: string): Promise<DomainCheckResult> {
  const payload: Record<string, string> = { domain };
  if (adminKey) payload.adminKey = adminKey;

  let response: Response;
  try {
    response = await fetch(`${SUPABASE_URL}/functions/v1/check-domain`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${SUPABASE_ANON_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });
  } catch {
    throw new DomainCheckError("request_failed");
  }

  const body = await response.json().catch(() => ({}));
  const extra = {
    remaining: typeof body?.remaining === "number" ? body.remaining : undefined,
    limit: typeof body?.limit === "number" ? body.limit : undefined,
    admin: body?.admin === true,
  };

  if (!response.ok) {
    const code = typeof body?.error === "string" && DOMAIN_ERROR_CODES.has(body.error) ? body.error : "request_failed";
    throw new DomainCheckError(response.status === 429 ? "rate_limit_exceeded" : code, extra);
  }

  if (!body?.checks || CHECK_NAMES.some((n) => !Array.isArray(body.checks[n]?.findings))) {
    throw new DomainCheckError("request_failed");
  }

  return {
    domain: String(body.domain),
    checkedAt: String(body.checkedAt),
    score: typeof body.score === "number" ? body.score : null,
    grade: typeof body.grade === "string" ? body.grade : null,
    spoofable: typeof body.spoofable === "boolean" ? body.spoofable : null,
    checks: body.checks,
    ...extra,
  };
}
