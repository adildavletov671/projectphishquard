// HTTPS check: is the site reachable over HTTPS, does HTTP redirect to HTTPS, is HSTS set.
//
// SSRF protection here (the domain itself was already validated in validate.ts):
//   - before EVERY request (including each redirect hop) the host is re-validated as a
//     domain name and ALL of its A/AAAA addresses must be public (ip.ts);
//   - only ports 80/443 (no explicit port allowed), only http/https, max 5 redirects;
//   - redirects are followed manually; response bodies are never read.
// Residual risk: DNS rebinding between our lookup and fetch's own lookup cannot be
// fully closed from fetch() in the Edge Runtime (no way to pin the IP). The function
// runs in Supabase's cloud, not in our network, and returns no body, which limits it.
import { type CheckResult, type DnsLookup, type Finding, statusFromFindings } from "./types.ts";
import { isPublicIp } from "./ip.ts";
import { normalizeDomain } from "./validate.ts";

const FETCH_TIMEOUT_MS = 6000;
const MAX_REDIRECTS = 5;
const HSTS_MIN_SECONDS = 15552000; // 180 days
const USER_AGENT = "PhishGuard-DomainCheck/1.0 (+https://projectphishquard.vercel.app)";

export interface HttpsDetails {
  httpsReachable: boolean;
  httpsStatus: number | null;
  httpRedirectsToHttps: boolean | null;
  finalUrl: string | null;
  hsts: string | null;
}

type HopError = "cert_expired" | "cert_untrusted" | "cert_name_mismatch" | "unreachable" | "blocked";

interface ChainResult {
  ok: boolean;
  status: number | null;
  finalUrl: string | null;
  hsts: string | null;
  error: HopError | null;
}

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

async function followChain(dns: DnsLookup, startUrl: string): Promise<ChainResult> {
  let url = new URL(startUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if ((url.protocol !== "https:" && url.protocol !== "http:") || url.port !== "" || url.username || url.password) {
      return { ok: false, status: null, finalUrl: url.href, hsts: null, error: "blocked" };
    }
    const host = normalizeDomain(url.hostname);
    if (!host || (await hostIsPublic(dns, host).catch(() => false)) !== true) {
      return { ok: false, status: null, finalUrl: url.href, hsts: null, error: "blocked" };
    }

    let res: Response;
    try {
      res = await fetch(url.href, {
        method: "GET",
        redirect: "manual",
        headers: { "user-agent": USER_AGENT, accept: "text/html" },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
    } catch (err) {
      return { ok: false, status: null, finalUrl: url.href, hsts: null, error: classifyFetchError(String((err as Error)?.message ?? err)) };
    }
    await res.body?.cancel().catch(() => {});

    const location = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && location) {
      try {
        url = new URL(location, url);
      } catch {
        return { ok: true, status: res.status, finalUrl: url.href, hsts: res.headers.get("strict-transport-security"), error: null };
      }
      continue;
    }
    return {
      ok: true,
      status: res.status,
      finalUrl: url.href,
      hsts: url.protocol === "https:" ? res.headers.get("strict-transport-security") : null,
      error: null,
    };
  }
  return { ok: false, status: null, finalUrl: url.href, hsts: null, error: "unreachable" };
}

export function hstsMaxAge(header: string | null): number | null {
  if (!header) return null;
  const m = /max-age\s*=\s*"?(\d+)"?/i.exec(header);
  return m ? Number(m[1]) : null;
}

export async function checkHttps(dns: DnsLookup, domain: string): Promise<CheckResult<HttpsDetails>> {
  const details: HttpsDetails = {
    httpsReachable: false,
    httpsStatus: null,
    httpRedirectsToHttps: null,
    finalUrl: null,
    hsts: null,
  };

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
    return {
      status: "info",
      skipped: true,
      details,
      findings: [{ code: "https_skipped_private_ip", severity: "info" }],
    };
  }

  const [https, http] = await Promise.all([
    followChain(dns, `https://${domain}/`),
    followChain(dns, `http://${domain}/`),
  ]);

  const findings: Finding[] = [];

  // Where a visitor ends up over HTTPS: directly, or via the HTTP redirect.
  const httpEndsOnHttps = http.ok && http.finalUrl?.startsWith("https://") === true;
  const finalHttps = https.ok && https.finalUrl?.startsWith("https://") ? https : httpEndsOnHttps ? http : null;

  details.httpsReachable = finalHttps !== null;
  details.httpsStatus = finalHttps?.status ?? null;
  details.finalUrl = finalHttps?.finalUrl ?? (http.ok ? http.finalUrl : null);
  details.hsts = finalHttps?.hsts ?? null;
  details.httpRedirectsToHttps = http.ok ? httpEndsOnHttps : null;

  if (!https.ok && !http.ok) {
    if (https.error && https.error.startsWith("cert_")) {
      findings.push({ code: `https_${https.error}`, severity: "high" });
    } else {
      findings.push({ code: "https_unreachable", severity: "medium" });
    }
    return { status: statusFromFindings(findings), details, findings };
  }

  if (https.error && https.error.startsWith("cert_")) {
    findings.push({ code: `https_${https.error}`, severity: "high" });
  } else if (!finalHttps) {
    findings.push({ code: "https_unavailable", severity: "high" });
  }

  if (http.ok && !httpEndsOnHttps) findings.push({ code: "http_no_redirect", severity: "medium" });

  if (finalHttps) {
    const maxAge = hstsMaxAge(finalHttps.hsts);
    if (maxAge === null || maxAge === 0) {
      findings.push({ code: "https_no_hsts", severity: "low" });
    } else if (maxAge < HSTS_MIN_SECONDS) {
      findings.push({ code: "https_hsts_short", severity: "low", params: { maxAge } });
    }
  }

  if (findings.length === 0) findings.push({ code: "https_ok", severity: "info" });
  return { status: statusFromFindings(findings), details, findings };
}
