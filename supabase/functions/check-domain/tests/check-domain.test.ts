// Unit tests of the pure check-domain logic. DNS is mocked, no network.
// Run: npm run test:check-domain   (Node >= 23.6: runs .ts natively by stripping types)
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeDomain, organizationalDomain } from "../validate.ts";
import { isPublicIp, rateLimitKey } from "../ip.ts";
import { checkSpf, parseSpf } from "../spf.ts";
import { checkDmarc } from "../dmarc.ts";
import { checkDkim, dkimNotApplicable } from "../dkim.ts";
import { checkMx } from "../mx.ts";
import { computeScore } from "../score.ts";
import { parseDohTxt, Resolver } from "../dns.ts";
import { checkHttps, classifyFetchError, followChain, hstsMaxAge } from "../https.ts";
import type { CheckResult, DnsLookup, MxRecord, Status } from "../types.ts";

// ---------- helpers ----------

type ZoneValue = string[] | MxRecord[] | Error;

/** Fake DNS: keys like "TXT example.kz" or "MX example.kz"; missing key = no records. */
function mockDns(zone: Record<string, ZoneValue>): DnsLookup {
  const get = (key: string) => {
    const v = zone[key];
    if (v instanceof Error) return Promise.reject(v);
    return Promise.resolve((v ?? null) as never);
  };
  return {
    txt: (n) => get(`TXT ${n}`),
    mx: (n) => get(`MX ${n}`),
    a: (n) => get(`A ${n}`),
    aaaa: (n) => get(`AAAA ${n}`),
    ns: (n) => get(`NS ${n}`),
  };
}

const codes = (r: CheckResult<unknown>) => r.findings.map((f) => f.code);
const check = (status: Status, extra: Partial<CheckResult<unknown>> = {}): CheckResult<unknown> => ({
  status,
  details: {},
  findings: [],
  ...extra,
});

// ---------- validate.ts ----------

const VALID: Record<string, string> = {
  "Example.KZ": "example.kz",
  " shop.example.com. ": "shop.example.com",
  "пример.рф": "xn--e1afmkfd.xn--p1ai",
  "a-b.co.uk": "a-b.co.uk",
};
for (const [input, expected] of Object.entries(VALID)) {
  test(`valid domain ${JSON.stringify(input)}`, () => assert.equal(normalizeDomain(input), expected));
}

const INVALID: unknown[] = [
  "http://a.com/x", "a.com/x", "https://a.com", "a.com:443", "user@a.com",
  "127.0.0.1", "0x7f.1", "2130706433", "1.2.3.4.5", "[::1]", "::1",
  "localhost", "foo.localhost", "printer.local", "x.internal",
  "a..b", "-a.com", "a-.com", "com", "a.b1", "a.c",
  "a b.com", "a%2e.com", "a.com?x", "a.com#x", "x.onion", "test", "foo.test", "foo.example", "a_b.com",
  "", 5, null, `${"a".repeat(64)}.com`,
];
for (const input of INVALID) {
  test(`invalid domain ${JSON.stringify(input)}`, () => assert.equal(normalizeDomain(input), null));
}

test("organizational domain", () => {
  assert.equal(organizationalDomain("mail.shop.example.com.kz"), "example.com.kz");
  assert.equal(organizationalDomain("mail.example.kz"), "example.kz");
});

// ---------- ip.ts ----------

for (const ip of ["8.8.8.8", "1.1.1.1", "172.32.0.1", "::ffff:8.8.8.8", "2a00:1450:4001:c15::71", "2606:4700::1111"]) {
  test(`public ip ${ip}`, () => assert.equal(isPublicIp(ip), true));
}
for (const ip of [
  "127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1",
  "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fc00::1", "fd12::1",
  "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2001:db8::1", "2002:7f00:1::", "2001:0::1",
  "garbage", "1.2.3",
]) {
  test(`blocked ip ${ip}`, () => assert.equal(isPublicIp(ip), false));
}

// ---------- spf.ts ----------

test("spf: missing", async () => {
  const r = await checkSpf(mockDns({ "TXT d.kz": ["google-site-verification=x"] }), "d.kz");
  assert.equal(r.status, "fail");
  assert.deepEqual(codes(r), ["spf_missing"]);
});

test("spf: google include, ~all, 3 lookups", async () => {
  const r = await checkSpf(
    mockDns({
      "TXT d.kz": ["v=spf1 include:_spf.google.com ~all"],
      "TXT _spf.google.com": ["v=spf1 include:_netblocks.google.com include:_netblocks2.google.com ~all"],
      "TXT _netblocks.google.com": ["v=spf1 ip4:1.2.3.0/24 ~all"],
      "TXT _netblocks2.google.com": ["v=spf1 ip6:2001:4860::/32 ~all"],
    }),
    "d.kz",
  );
  assert.equal(r.status, "pass");
  assert.equal(r.details.lookupCount, 3);
  assert.equal(r.details.allQualifier, "~all");
  assert.deepEqual(codes(r), ["spf_softfail"]);
});

test("spf: +all is critical", async () => {
  const r = await checkSpf(mockDns({ "TXT d.kz": ["v=spf1 +all"] }), "d.kz");
  assert.equal(r.status, "fail");
  assert.ok(codes(r).includes("spf_plus_all"));
});

test("spf: ?all fails, a+mx = 2 lookups", async () => {
  const r = await checkSpf(mockDns({ "TXT d.kz": ["v=spf1 a mx ?all"] }), "d.kz");
  assert.equal(r.status, "fail");
  assert.equal(r.details.lookupCount, 2);
});

test("spf: no all", async () => {
  const r = await checkSpf(mockDns({ "TXT d.kz": ["v=spf1 mx"] }), "d.kz");
  assert.equal(r.status, "warn");
  assert.deepEqual(codes(r), ["spf_no_all"]);
});

test("spf: two records", async () => {
  const r = await checkSpf(mockDns({ "TXT d.kz": ["v=spf1 -all", "v=spf1 mx -all"] }), "d.kz");
  assert.equal(r.status, "fail");
  assert.ok(codes(r).includes("spf_multiple"));
});

test("spf: syntax error reports the first bad term", async () => {
  const r = await checkSpf(mockDns({ "TXT d.kz": ["v=spf1 include: ip4:999 foo -all"] }), "d.kz");
  assert.equal(r.status, "fail");
  assert.equal(r.findings.find((f) => f.code === "spf_syntax_error")?.params?.term, "include:");
});

test("spf: more than 10 lookups", async () => {
  const zone: Record<string, ZoneValue> = {
    "TXT d.kz": [`v=spf1 ${Array.from({ length: 12 }, (_, i) => `include:i${i}.com`).join(" ")} -all`],
  };
  for (let i = 0; i < 12; i++) zone[`TXT i${i}.com`] = [`v=spf1 ip4:1.1.1.${i} -all`];
  const r = await checkSpf(mockDns(zone), "d.kz");
  assert.equal(r.status, "fail");
  assert.equal(r.details.lookupCount, 12);
  assert.deepEqual(r.findings.find((f) => f.code === "spf_too_many_lookups")?.params, {
    count: 12,
    limit: 10,
    atLeast: false,
  });
});

test("spf: include of a missing record + redirect", async () => {
  const r = await checkSpf(
    mockDns({
      "TXT d.kz": ["v=spf1 include:gone.com redirect=_spf.d.kz"],
      "TXT _spf.d.kz": ["v=spf1 ip4:1.2.3.4 -all"],
    }),
    "d.kz",
  );
  assert.equal(r.details.allQualifier, "-all");
  assert.equal(r.details.lookupCount, 2);
  assert.ok(codes(r).includes("spf_include_missing"));
});

test("spf: include loop does not hang", async () => {
  const r = await checkSpf(
    mockDns({
      "TXT d.kz": ["v=spf1 include:a.com -all"],
      "TXT a.com": ["v=spf1 include:d.kz include:a.com -all"],
    }),
    "d.kz",
  );
  assert.equal(r.status, "pass");
});

test("spf: dns error -> status error", async () => {
  const r = await checkSpf(mockDns({ "TXT d.kz": new Error("timeout") }), "d.kz");
  assert.equal(r.status, "error");
});

test("spf: parse a/cidr, mx:domain/cidr, ptr", () => {
  const { terms, invalid } = parseSpf("v=spf1 a/24 mx:mail.d.kz/24 ptr -all");
  assert.equal(invalid, null);
  assert.equal(terms.length, 4);
});

// ---------- dmarc.ts ----------

test("dmarc: missing", async () => {
  const r = await checkDmarc(mockDns({}), "d.kz");
  assert.equal(r.status, "fail");
  assert.equal(r.details.spoofable, true);
});

test("dmarc: p=none", async () => {
  const r = await checkDmarc(mockDns({ "TXT _dmarc.d.kz": ["v=DMARC1; p=none"] }), "d.kz");
  assert.equal(r.status, "fail");
  assert.deepEqual(codes(r), ["dmarc_policy_none", "dmarc_no_rua"]);
  assert.equal(r.details.spoofable, true);
});

test("dmarc: p=reject with rua", async () => {
  const r = await checkDmarc(mockDns({ "TXT _dmarc.d.kz": ["v=DMARC1; p=reject; rua=mailto:d@d.kz"] }), "d.kz");
  assert.equal(r.status, "pass");
  assert.equal(r.details.spoofable, false);
});

test("dmarc: quarantine, pct=50, no rua", async () => {
  const r = await checkDmarc(mockDns({ "TXT _dmarc.d.kz": ["v=DMARC1; p=quarantine; pct=50"] }), "d.kz");
  assert.equal(r.status, "warn");
  assert.deepEqual(codes(r), ["dmarc_quarantine", "dmarc_pct_partial", "dmarc_no_rua"]);
  assert.equal(r.details.spoofable, false);
});

test("dmarc: inherited from org domain, sp=none applies", async () => {
  const r = await checkDmarc(
    mockDns({ "TXT _dmarc.d.com.kz": ["v=DMARC1; p=reject; sp=none; rua=mailto:x@d.com.kz"] }),
    "shop.d.com.kz",
  );
  assert.equal(r.details.foundAt, "_dmarc.d.com.kz");
  assert.equal(r.details.effectivePolicy, "none");
  assert.equal(r.details.spoofable, true);
  assert.equal(r.status, "fail");
});

test("dmarc: invalid p", async () => {
  const r = await checkDmarc(mockDns({ "TXT _dmarc.d.kz": ["v=DMARC1; p=block"] }), "d.kz");
  assert.deepEqual(codes(r), ["dmarc_invalid"]);
});

// ---------- mx.ts + dkim.ts ----------

test("mx: google provider, sorted; dkim uses provider hint first", async () => {
  const dns = mockDns({
    "MX d.kz": [
      { priority: 5, host: "alt1.aspmx.l.google.com" },
      { priority: 1, host: "aspmx.l.google.com" },
    ],
    "TXT google._domainkey.d.kz": ["v=DKIM1; k=rsa; p=MIIB"],
  });
  const mx = await checkMx(dns, "d.kz");
  assert.equal(mx.details.provider, "google_workspace");
  assert.equal(mx.details.records[0].priority, 1);
  const dkim = await checkDkim(dns, "d.kz", mx.details.provider);
  assert.equal(dkim.status, "pass");
  assert.deepEqual(dkim.details.found, ["google"]);
  assert.equal(dkim.details.checkedSelectors[0], "google");
});

test("mx: null MX and missing MX", async () => {
  assert.equal((await checkMx(mockDns({ "MX d.kz": [{ priority: 0, host: "" }] }), "d.kz")).details.nullMx, true);
  assert.equal((await checkMx(mockDns({}), "d.kz")).status, "warn");
});

test("dkim: not found by common selectors = info, not fail", async () => {
  const r = await checkDkim(mockDns({}), "d.kz", null);
  assert.equal(r.status, "info");
  assert.deepEqual(codes(r), ["dkim_not_found_common"]);
});

test("dkim: revoked key (empty p=)", async () => {
  const r = await checkDkim(mockDns({ "TXT k1._domainkey.d.kz": ["v=DKIM1; p="] }), "d.kz", null);
  assert.equal(r.status, "warn");
});

// ---------- score.ts ----------

test("score: all pass = 100 A", () => {
  assert.deepEqual(
    computeScore(
      { spf: check("pass"), dmarc: check("pass"), dkim: check("pass"), mx: check("pass"), https: check("pass") },
      { spoofable: false, spfPlusAll: false },
    ),
    { score: 100, grade: "A" },
  );
});

test("score: DKIM info counts as half of its weight", () => {
  const r = computeScore(
    { spf: check("pass"), dmarc: check("pass"), dkim: check("info"), mx: check("pass"), https: check("pass") },
    { spoofable: false, spfPlusAll: false },
  );
  assert.equal(r.score, 93); // 100 - 15/2 = 92.5 -> 93
});

test("score: spoofable caps at C (74)", () => {
  assert.deepEqual(
    computeScore(
      { spf: check("pass"), dmarc: check("warn"), dkim: check("pass"), mx: check("pass"), https: check("pass") },
      { spoofable: true, spfPlusAll: false },
    ),
    { score: 74, grade: "C" },
  );
});

test("score: +all caps at D", () => {
  const r = computeScore(
    { spf: check("pass"), dmarc: check("pass"), dkim: check("pass"), mx: check("pass"), https: check("pass") },
    { spoofable: false, spfPlusAll: true },
  );
  assert.equal(r.grade, "D");
});

test("score: error and skipped checks are left out", () => {
  const r = computeScore(
    {
      spf: check("pass"),
      dmarc: check("pass"),
      dkim: check("error"),
      mx: check("pass"),
      https: check("info", { skipped: true }),
    },
    { spoofable: false, spfPlusAll: false },
  );
  assert.equal(r.score, 100);
});

// ---------- dns.ts / https.ts helpers ----------

test("DoH TXT: joins quoted chunks and decodes escapes", () => {
  assert.equal(parseDohTxt('"v=spf1 include:a.com " "-all"'), "v=spf1 include:a.com -all");
  const bs = "\\";
  assert.equal(parseDohTxt(`"a${bs}"b${bs}059c"`), 'a"b;c'); // \" and \DDD (059 = ";")
});

test("fetch errors are classified", () => {
  assert.equal(classifyFetchError("invalid peer certificate: certificate expired: verification time"), "cert_expired");
  assert.equal(classifyFetchError("invalid peer certificate: UnknownIssuer"), "cert_untrusted");
  assert.equal(classifyFetchError("invalid peer certificate: NotValidForName"), "cert_name_mismatch");
  assert.equal(classifyFetchError("connection refused"), "unreachable");
});

test("HSTS max-age parsing", () => {
  assert.equal(hstsMaxAge("max-age=31536000; includeSubDomains"), 31536000);
  assert.equal(hstsMaxAge(null), null);
});

// ---------- dns.ts: response codes and provider fallback (fetch is mocked) ----------

type FakeDoh = (url: string) => { status?: number; json?: unknown; throws?: boolean };

async function withFetch<T>(fake: FakeDoh, fn: (calls: string[]) => Promise<T>): Promise<T> {
  const original = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = String(input);
    calls.push(url);
    const r = fake(url);
    if (r.throws) throw new TypeError("network down");
    return new Response(JSON.stringify(r.json ?? {}), { status: r.status ?? 200 });
  }) as typeof fetch;
  try {
    return await fn(calls);
  } finally {
    globalThis.fetch = original;
  }
}

test("DoH: NOERROR with TXT answers -> joined records", async () => {
  await withFetch(
    () => ({ json: { Status: 0, Answer: [{ type: 16, data: '"v=spf1 " "-all"' }, { type: 5, data: "cname." }] } }),
    async () => assert.deepEqual(await new Resolver().txt("d.kz"), ["v=spf1 -all"]),
  );
});

test("DoH: NXDOMAIN and NODATA -> null (no records)", async () => {
  await withFetch(() => ({ json: { Status: 3 } }), async () => assert.equal(await new Resolver().txt("d.kz"), null));
  await withFetch(() => ({ json: { Status: 0 } }), async () => assert.equal(await new Resolver().mx("d.kz"), null));
});

test("DoH: SERVFAIL/REFUSED -> DnsError, not 'no records', and not retried elsewhere", async () => {
  await withFetch(
    () => ({ json: { Status: 2 } }),
    async (calls) => {
      await assert.rejects(new Resolver().ns("halyk.kz"), (e: Error) => e.name === "DnsError");
      assert.equal(calls.length, 1); // the domain's answer, Google would say the same
    },
  );
});

test("DoH: Cloudflare unreachable -> Google is used", async () => {
  await withFetch(
    (url) => (url.includes("cloudflare") ? { throws: true } : { json: { Status: 0, Answer: [{ type: 1, data: "8.8.8.8" }] } }),
    async (calls) => {
      const r = new Resolver();
      assert.deepEqual(await r.a("d.kz"), ["8.8.8.8"]);
      assert.equal(r.backend, "doh");
      assert.ok(calls[1].startsWith("https://dns.google/resolve?name=d.kz."));
    },
  );
});

test("DoH: MX parsing strips the trailing dot", async () => {
  await withFetch(
    () => ({ json: { Status: 0, Answer: [{ type: 15, data: "10 mx.yandex.net." }] } }),
    async () => assert.deepEqual(await new Resolver().mx("d.kz"), [{ priority: 10, host: "mx.yandex.net" }]),
  );
});

test("dkim: null MX domain -> not applicable, left out of the score", () => {
  const r = dkimNotApplicable();
  assert.equal(r.skipped, true);
  assert.deepEqual(codes(r), ["dkim_not_applicable_null_mx"]);
});

// ---------- ip.ts: rate limit key ----------

test("rate limit key: IPv4 as is, IPv6 per /64, mapped IPv6 as IPv4", () => {
  assert.equal(rateLimitKey("203.0.113.7"), "203.0.113.7");
  assert.equal(rateLimitKey("2a02:1234:5678:9abc:1:2:3:4"), "2a02:1234:5678:9abc::");
  assert.equal(rateLimitKey("2a02:1234:5678:9abc:ffff::1"), "2a02:1234:5678:9abc::"); // same /64 -> same key
  assert.equal(rateLimitKey("2a02:db8::1"), "2a02:db8:0:0::");
  assert.equal(rateLimitKey("::ffff:198.51.100.9"), "198.51.100.9");
});

// ---------- https.ts: redirects, SSRF guards, response shape (fetch mocked) ----------

type FakePage = { status: number; location?: string; hsts?: string } | { throws: string };

function fakeFetch(pages: Record<string, FakePage>, calls: string[]) {
  return (async (input: string | URL | Request) => {
    const url = String(input);
    calls.push(url);
    const p = pages[url];
    if (!p) throw new TypeError(`connection refused ${url}`);
    if ("throws" in p) throw new TypeError(p.throws);
    const headers = new Headers();
    if (p.location) headers.set("location", p.location);
    if (p.hsts) headers.set("strict-transport-security", p.hsts);
    return new Response(null, { status: p.status, headers });
  }) as typeof fetch;
}

const publicDns = (extra: Record<string, ZoneValue> = {}) =>
  mockDns({ "A d.kz": ["93.184.216.34"], "A www.d.kz": ["93.184.216.34"], ...extra });

test("https: http -> https on www, HSTS 1 year -> pass, no status/URL in the response", async () => {
  const calls: string[] = [];
  const r = await checkHttps(
    publicDns(),
    "d.kz",
    fakeFetch(
      {
        "https://d.kz/": { status: 301, location: "https://www.d.kz/" },
        "https://www.d.kz/": { status: 200, hsts: "max-age=31536000" },
        "http://d.kz/": { status: 301, location: "https://d.kz/" },
      },
      calls,
    ),
  );
  assert.equal(r.status, "pass");
  assert.deepEqual(r.details, { httpsReachable: true, httpRedirectsToHttps: true, hstsMaxAge: 31536000 });
  assert.deepEqual(codes(r), ["https_ok"]);
});

test("https: redirect to another domain is judged by Location but never requested", async () => {
  const calls: string[] = [];
  const chain = await followChain(
    publicDns(),
    "http://d.kz/",
    fakeFetch({ "http://d.kz/": { status: 302, location: "https://other-brand.com/landing" } }, calls),
  );
  assert.equal(chain.ok, true);
  assert.equal(chain.endUrl, "https://other-brand.com/landing");
  assert.deepEqual(calls, ["http://d.kz/"]);
});

test("https: same-domain redirect to a private IP is blocked before fetch", async () => {
  const calls: string[] = [];
  const chain = await followChain(
    publicDns({ "A in.d.kz": ["10.0.0.5"] }),
    "http://d.kz/",
    fakeFetch({ "http://d.kz/": { status: 301, location: "http://in.d.kz/" } }, calls),
  );
  assert.equal(chain.ok, false);
  assert.equal(chain.error, "blocked");
  assert.deepEqual(calls, ["http://d.kz/"]);
});

test("https: redirect to a non-standard port, IP literal or other scheme is never requested", async () => {
  for (const location of ["http://d.kz:8080/", "https://www.d.kz:8443/", "http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest/", "file:///etc/passwd"]) {
    const calls: string[] = [];
    const chain = await followChain(publicDns(), "http://d.kz/", fakeFetch({ "http://d.kz/": { status: 301, location } }, calls));
    assert.deepEqual(calls, ["http://d.kz/"], location); // only the first request was made
    assert.notEqual(chain.endUrl?.startsWith("https://"), true, location); // never counts as "redirects to HTTPS"
  }
});

test("https: expired certificate, plain HTTP without redirect", async () => {
  const r = await checkHttps(
    publicDns(),
    "d.kz",
    fakeFetch(
      {
        "https://d.kz/": { throws: "invalid peer certificate: certificate expired: verification time" },
        "http://d.kz/": { status: 200 },
      },
      [],
    ),
  );
  assert.equal(r.status, "fail");
  assert.deepEqual(codes(r), ["https_cert_expired", "http_no_redirect"]);
  assert.equal(r.details.httpsReachable, false);
});

test("https: domain resolving to a private IP is skipped without any request", async () => {
  const calls: string[] = [];
  const r = await checkHttps(mockDns({ "A d.kz": ["127.0.0.1"] }), "d.kz", fakeFetch({}, calls));
  assert.equal(r.skipped, true);
  assert.deepEqual(codes(r), ["https_skipped_private_ip"]);
  assert.equal(calls.length, 0);
});

test("https: DNS error is 'error', not 'no website'", async () => {
  const r = await checkHttps(mockDns({ "A d.kz": new Error("SERVFAIL") }), "d.kz", fakeFetch({}, []));
  assert.equal(r.status, "error");
});
