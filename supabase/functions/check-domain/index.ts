// check-domain: free deterministic e-mail/web security check of a domain
// (SPF, DMARC, DKIM by common selectors, MX, HTTPS). No LLM, no port scanning.
//
// Request:  POST { "domain": "example.kz", "adminKey"?: string }
// Response: see README / the plan; errors are codes, texts live in src/locales/*.json.
import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2.45.4";
import { Resolver } from "./dns.ts";
import { normalizeDomain, organizationalDomain } from "./validate.ts";
import { checkSpf } from "./spf.ts";
import { checkDmarc } from "./dmarc.ts";
import { checkDkim, dkimNotApplicable } from "./dkim.ts";
import { checkMx } from "./mx.ts";
import { checkHttps } from "./https.ts";
import { computeScore } from "./score.ts";
import { rateLimitKey } from "./ip.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

const DAILY_LIMIT = 10;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

// Same rule as analyze-email (see the comment there and CLAUDE.md): Cloudflare in front of
// Supabase overwrites X-Forwarded-For, so its first address is the real client IP.
function getClientIp(req: Request): string {
  const fwd = req.headers.get("x-forwarded-for");
  if (fwd) {
    const first = fwd.split(",")[0].trim();
    if (first) return first;
  }
  const real = req.headers.get("x-real-ip");
  if (real) return real.trim();
  return "0.0.0.0";
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 200, headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);

  try {
    let body: { domain?: unknown; adminKey?: unknown };
    try {
      body = await req.json();
    } catch {
      return json({ error: "invalid_domain" }, 400);
    }

    // 1. Validation first: bad input never costs a check.
    const domain = normalizeDomain(body?.domain);
    if (!domain) return json({ error: "invalid_domain" }, 400);

    // 2. Rate limit (atomic, see migration 20261208120000). Admin bypasses it.
    const configuredAdminKey = Deno.env.get("ADMIN_KEY");
    const isAdmin =
      !!configuredAdminKey &&
      typeof body.adminKey === "string" &&
      body.adminKey.length > 0 &&
      body.adminKey === configuredAdminKey;

    let remaining = DAILY_LIMIT;
    if (!isAdmin) {
      const supabaseUrl = Deno.env.get("SUPABASE_URL");
      const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
      if (!supabaseUrl || !serviceRoleKey) return json({ error: "internal" }, 500); // fail closed

      const supabase = createClient(supabaseUrl, serviceRoleKey, {
        auth: { persistSession: false, autoRefreshToken: false },
      });
      const { data, error } = await supabase.rpc("increment_domain_check", {
        p_ip: rateLimitKey(getClientIp(req)), // IPv6 counted per /64, see ip.ts
        p_limit: DAILY_LIMIT,
      });
      const row = Array.isArray(data) ? data[0] : data;
      if (error || !row) {
        console.error("rate limit rpc failed", error?.message);
        return json({ error: "internal" }, 500);
      }
      if (!row.allowed) return json({ error: "rate_limit_exceeded", remaining: 0, limit: DAILY_LIMIT }, 429);
      remaining = Math.max(DAILY_LIMIT - row.used, 0);
    }

    // 3. Does the (organizational) domain exist at all? Every registered domain has NS records.
    const dns = new Resolver();
    let ns: string[] | null;
    try {
      ns = await dns.ns(organizationalDomain(domain));
    } catch {
      return json({ error: "dns_unavailable", ...(isAdmin ? { admin: true } : { remaining, limit: DAILY_LIMIT }) }, 503);
    }
    if (!ns || ns.length === 0) {
      return json({ error: "domain_not_found", ...(isAdmin ? { admin: true } : { remaining, limit: DAILY_LIMIT }) }, 422);
    }

    // 4. Checks. MX first (fast) because its provider tells DKIM which selectors to try first.
    const started = Date.now();
    const [spf, dmarc, mxAndDkim, https] = await Promise.all([
      checkSpf(dns, domain),
      checkDmarc(dns, domain),
      checkMx(dns, domain).then(async (mx) => ({
        mx,
        // Null MX (RFC 7505) = the domain neither receives nor sends mail: DKIM does not apply.
        // (example.com even publishes a wildcard revoked key; that is correct, not a problem.)
        dkim: mx.details.nullMx ? dkimNotApplicable() : await checkDkim(dns, domain, mx.details.provider),
      })),
      checkHttps(dns, domain),
    ]);
    const { mx, dkim } = mxAndDkim;
    const checks = { spf, dmarc, dkim, mx, https };

    // DMARC lookup error = unknown, so no "spoofable" cap and spoofable: null in the response.
    const spoofable = dmarc.status === "error" ? null : dmarc.details.spoofable;
    const { score, grade } = computeScore(checks, {
      spoofable: spoofable === true,
      spfPlusAll: spf.details.allQualifier === "+all",
    });

    console.log(JSON.stringify({ domain, ms: Date.now() - started, dnsQueries: dns.queries, resolver: dns.backend }));

    return json({
      domain,
      checkedAt: new Date().toISOString(),
      score,
      grade,
      spoofable,
      resolver: dns.backend,
      checks,
      ...(isAdmin ? { admin: true } : { remaining, limit: DAILY_LIMIT }),
    });
  } catch (err) {
    console.error("check-domain failed", (err as Error)?.message);
    return json({ error: "internal" }, 500);
  }
});
