// HTTPS check: is the site reachable over HTTPS, does HTTP redirect to HTTPS, is HSTS set.
//
// SSRF protection here (the domain itself was already validated in validate.ts):
//   - before EVERY request (including each redirect hop) the host is re-validated as a
//     domain name and ALL of its A/AAAA addresses must be public (ip.ts);
//   - redirects are followed only WITHIN the checked organizational domain
//     (example.kz -> www.example.kz); a redirect elsewhere is judged by its Location
//     (is it https?) but never requested;
//   - only ports 80/443 (no explicit port allowed), only http/https, max 5 redirects,
//     GET only, response bodies are never read;
//   - the response exposes only verdicts (reachable / redirects to https / HSTS max-age),
//     not HTTP status codes or URLs.
// Accepted residual risk (CLAUDE.md): our DNS check (DoH) and fetch()'s own lookup are
// separate, and fetch() in the Edge Runtime cannot be pinned to the vetted IP. The owner
// of a domain can make the cloud's resolver return an internal address while DoH sees a
// public one. Then fetch() sends one GET there, but nothing of the answer leaves the
// function except the yes/no verdicts above.
import { type CheckResult, type DnsLookup, type Finding, statusFromFindings } from "./types.ts";
import { isPublicIp } from "./ip.ts";
import { normalizeDomain, organizationalDomain } from "./validate.ts";

const FETCH_TIMEOUT_MS = 6000;
const MAX_REDIRECTS = 5;
const HSTS_MIN_SECONDS = 15552000; // 180 days
const USER_AGENT = "PhishGuard-DomainCheck/1.0 (+https://projectphishquard.vercel.app)";

export interface HttpsDetails {
  httpsReachable: boolean;
  httpRedirectsToHttps: boolean | null;
  /** HSTS max-age in seconds of the HTTPS response, null = no HSTS header */
  hstsMaxAge: number | null;
}

type HopError = "cert_expired" | "cert_untrusted" | "cert_name_mismatch" | "unreachable" | "blocked";

/** Internal only: never returned to the client. */
interface ChainResult {
  ok: boolean;
  /** where the chain ended (last fetched URL, or the off-domain redirect target) */
  endUrl: string | null;
  hsts: string | null;
  error: HopError | null;
}

export type FetchFn = typeof fetch;

export function classifyFetchError(message: string): HopError {
  if (/certificate expired|CertExpired|not valid after/i.test(message)) return "cert_expired";
  if (/NotValidForName|not valid for name|hostname mismatch|CertNotValidForName/i.test(message)) {
    return "cert_name_mismatch";
  }
  if (/UnknownIssuer|self[- ]signed|invalid peer certificate|certificate/i.test(message)) return "cert_untrusted";
  return "unreachable";
}

/**
 * All A/AAAA of the host are public? null = host has no address at all.
 * Throws when DNS did not answer: "unknown" must not be reported as "no website".
 */
async function hostIsPublic(dns: DnsLookup, host: string): Promise<boolean | null> {
  const [a, aaaa] = await Promise.all([dns.a(host), dns.aaaa(host)]);
  const ips = [...(a ?? []), ...(aaaa ?? [])];
  if (ips.length === 0) return null;
  return ips.every(isPublicIp);
}

const fail = (error: HopError, endUrl: string | null = null): ChainResult => ({ ok: false, endUrl, hsts: null, error });

export async function followChain(dns: DnsLookup, startUrl: string, fetchFn: FetchFn = fetch): Promise<ChainResult> {
  let url = new URL(startUrl);
  const org = organizationalDomain(url.hostname);

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if ((url.protocol !== "https:" && url.protocol !== "http:") || url.port !== "" || url.username || url.password) {
      return fail("blocked");
    }
    const host = normalizeDomain(url.hostname);
    if (!host || organizationalDomain(host) !== org) return fail("blocked");
    if ((await hostIsPublic(dns, host).catch(() => false)) !== true) return fail("blocked");

    let res: Response;
    try {
      res = await fetchFn(url.href, {
        method: "GET",
        redirect: "manual",
        headers: { "user-agent": USER_AGENT, accept: "text/html" },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
    } catch (err) {
      return fail(classifyFetchError(String((err as Error)?.message ?? err)));
    }
    await res.body?.cancel().catch(() => {});

    const hsts = url.protocol === "https:" ? res.headers.get("strict-transport-security") : null;
    const location = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && location) {
      let next: URL;
      try {
        next = new URL(location, url);
      } catch {
        return { ok: true, endUrl: url.href, hsts, error: null };
      }
      const nextHost = normalizeDomain(next.hostname);
      if (!nextHost || organizationalDomain(nextHost) !== org) {
        // Off-domain redirect: judge it by its scheme, do not request it.
        return { ok: true, endUrl: next.href, hsts, error: null };
      }
      url = next;
      continue;
    }
    return { ok: true, endUrl: url.href, hsts, error: null };
  }
  return fail("unreachable");
}

export function hstsMaxAge(header: string | null): number | null {
  if (!header) return null;
  const m = /max-age\s*=\s*"?(\d+)"?/i.exec(header);
  return m ? Number(m[1]) : null;
}

export async function checkHttps(
  dns: DnsLookup,
  domain: string,
  fetchFn: FetchFn = fetch,
): Promise<CheckResult<HttpsDetails>> {
  const details: HttpsDetails = { httpsReachable: false, httpRedirectsToHttps: null, hstsMaxAge: null };

  let pub: boolean | null;
  try {
    pub = await hostIsPublic(dns, domain);
  } catch {
    return { status: "error", details, findings: [{ code: "dns_error", severity: "info" }] };
  }
  if (pub === null) {
    // No A/AAAA: there is no website on this name. Not scored.
    return { status: "info", skipped: true, details, findings: [{ code: "https_no_site", severity: "info" }] };
  }
  if (pub === false) {
    return { status: "info", skipped: true, details, findings: [{ code: "https_skipped_private_ip", severity: "info" }] };
  }

  const [https, http] = await Promise.all([
    followChain(dns, `https://${domain}/`, fetchFn),
    followChain(dns, `http://${domain}/`, fetchFn),
  ]);

  const findings: Finding[] = [];

  // Where a visitor ends up over HTTPS: directly, or via the HTTP redirect.
  const httpEndsOnHttps = http.ok && http.endUrl?.startsWith("https://") === true;
  const finalHttps = https.ok && https.endUrl?.startsWith("https://") ? https : httpEndsOnHttps ? http : null;

  details.httpsReachable = finalHttps !== null;
  details.httpRedirectsToHttps = http.ok ? httpEndsOnHttps : null;
  details.hstsMaxAge = hstsMaxAge(finalHttps?.hsts ?? null);

  const certError = https.error?.startsWith("cert_") ? https.error : null;

  if (!https.ok && !http.ok) {
    findings.push(
      certError ? { code: `https_${certError}`, severity: "high" } : { code: "https_unreachable", severity: "medium" },
    );
    return { status: statusFromFindings(findings), details, findings };
  }

  if (certError) {
    findings.push({ code: `https_${certError}`, severity: "high" });
  } else if (!finalHttps) {
    findings.push({ code: "https_unavailable", severity: "high" });
  }

  if (http.ok && !httpEndsOnHttps) findings.push({ code: "http_no_redirect", severity: "medium" });

  if (finalHttps) {
    const maxAge = details.hstsMaxAge;
    if (maxAge === null || maxAge === 0) {
      findings.push({ code: "https_no_hsts", severity: "low" });
    } else if (maxAge < HSTS_MIN_SECONDS) {
      findings.push({ code: "https_hsts_short", severity: "low", params: { maxAge } });
    }
  }

  if (findings.length === 0) findings.push({ code: "https_ok", severity: "info" });
  return { status: statusFromFindings(findings), details, findings };
}
