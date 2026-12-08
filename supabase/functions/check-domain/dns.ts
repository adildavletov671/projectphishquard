// DNS resolver for check-domain.
//
// Primary: DNS-over-HTTPS (Cloudflare, then Google on a NETWORK failure).
//   DoH returns the DNS response code, so we can tell three cases apart:
//     NOERROR with records -> records;  NXDOMAIN / NODATA -> null ("no records");
//     SERVFAIL / REFUSED  -> DnsError ("the domain's DNS did not answer").
//   This matters: the first live test (2026-12-08) checked halyk.kz, whose name
//   servers REFUSE queries from outside Kazakhstan. Deno.resolveDns reports that
//   SERVFAIL as NotFound, i.e. "no records", which made us claim "domain not found"
//   (and would have claimed "no SPF" / "no DMARC") - a false accusation in a report.
//   A SERVFAIL rcode is the domain's answer, so it is NOT retried with another provider.
// Last resort: Deno.resolveDns with an EXPLICIT public name server and a trailing dot,
//   only when both DoH providers are unreachable. The explicit server + FQDN matter:
//   the probe showed the runtime's default resolver appends the cloud's internal search
//   domain (".eu-central-1.compute.internal"), i.e. user input would reach internal DNS.
//   In this mode a SERVFAIL looks like "no records" again; the `resolver` field shows it.
import { DnsError, type DnsLookup, type MxRecord } from "./types.ts";

type RRType = "A" | "AAAA" | "TXT" | "MX" | "NS";

const DOH_PROVIDERS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/resolve",
];
const NAME_SERVERS = [
  { ipAddr: "1.1.1.1", port: 53 },
  { ipAddr: "8.8.8.8", port: 53 },
];
const DNS_TIMEOUT_MS = 4000;
/** Upper bound of DNS queries per domain check (SPF recursion + ~25 DKIM selectors + rest). */
const MAX_QUERIES = 120;

const DOH_TYPE: Record<RRType, number> = { A: 1, NS: 2, MX: 15, TXT: 16, AAAA: 28 };

type Raw = string[] | MxRecord[];

/** The DoH provider itself could not be reached / returned garbage: try the next one. */
class DohTransportError extends Error {}

export class Resolver implements DnsLookup {
  queries = 0;
  usedDeno = false;
  usedDoh = false;
  private cache = new Map<string, Promise<Raw | null>>();

  /** Which backend answered, for the `resolver` field of the response. */
  get backend(): "deno" | "doh" | "doh+deno" | "none" {
    if (this.usedDeno && this.usedDoh) return "doh+deno";
    if (this.usedDeno) return "deno";
    if (this.usedDoh) return "doh";
    return "none";
  }

  txt(name: string) {
    return this.lookup(name, "TXT") as Promise<string[] | null>;
  }
  mx(name: string) {
    return this.lookup(name, "MX") as Promise<MxRecord[] | null>;
  }
  a(name: string) {
    return this.lookup(name, "A") as Promise<string[] | null>;
  }
  aaaa(name: string) {
    return this.lookup(name, "AAAA") as Promise<string[] | null>;
  }
  ns(name: string) {
    return this.lookup(name, "NS") as Promise<string[] | null>;
  }

  private lookup(name: string, type: RRType): Promise<Raw | null> {
    const key = `${type} ${name.toLowerCase()}`;
    let p = this.cache.get(key);
    if (!p) {
      if (this.queries >= MAX_QUERIES) {
        return Promise.reject(new DnsError("dns query budget exceeded"));
      }
      this.queries++;
      p = this.resolve(name, type);
      this.cache.set(key, p);
    }
    return p;
  }

  private async resolve(name: string, type: RRType): Promise<Raw | null> {
    const fqdn = name.endsWith(".") ? name : `${name}.`;

    for (const provider of DOH_PROVIDERS) {
      try {
        const result = await viaDoh(provider, fqdn, type); // DnsError (SERVFAIL...) propagates
        this.usedDoh = true;
        return result;
      } catch (err) {
        if (!(err instanceof DohTransportError)) throw err;
      }
    }

    for (const nameServer of NAME_SERVERS) {
      try {
        const result = await viaDeno(fqdn, type, nameServer);
        this.usedDeno = true;
        return result;
      } catch {
        // next name server
      }
    }
    throw new DnsError("all resolvers failed");
  }
}

export async function viaDoh(provider: string, fqdn: string, type: RRType): Promise<Raw | null> {
  const url = `${provider}?name=${encodeURIComponent(fqdn)}&type=${type}`;
  let body: { Status?: number; Answer?: Array<{ type: number; data: string }> };
  try {
    const res = await fetch(url, {
      headers: { accept: "application/dns-json" },
      signal: AbortSignal.timeout(DNS_TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    body = await res.json();
  } catch (err) {
    throw new DohTransportError(`DoH ${provider}: ${(err as Error)?.message ?? err}`);
  }
  if (typeof body?.Status !== "number") throw new DohTransportError(`DoH ${provider}: bad response`);
  if (body.Status === 3) return null; // NXDOMAIN
  if (body.Status !== 0) throw new DnsError(`DNS rcode ${body.Status}`); // SERVFAIL, REFUSED, ...

  const answers = (body.Answer ?? []).filter((a) => a.type === DOH_TYPE[type]);
  if (answers.length === 0) return null; // NODATA

  switch (type) {
    case "TXT":
      return answers.map((a) => parseDohTxt(a.data));
    case "MX":
      return answers.map((a) => {
        const [prio, host = ""] = a.data.trim().split(/\s+/);
        return { priority: Number(prio), host: stripDot(host) };
      });
    case "NS":
      return answers.map((a) => stripDot(a.data.trim()));
    default:
      return answers.map((a) => a.data.trim());
  }
}

async function viaDeno(
  fqdn: string,
  type: RRType,
  nameServer: { ipAddr: string; port: number },
): Promise<Raw | null> {
  const options = { nameServer, signal: AbortSignal.timeout(DNS_TIMEOUT_MS) };
  try {
    switch (type) {
      case "TXT": {
        const recs = await Deno.resolveDns(fqdn, "TXT", options);
        return recs.map((chunks) => chunks.join("")); // long TXT comes in 255-byte chunks
      }
      case "MX": {
        const recs = await Deno.resolveDns(fqdn, "MX", options);
        return recs.map((r) => ({ priority: r.preference, host: stripDot(r.exchange) }));
      }
      case "NS": {
        const recs = await Deno.resolveDns(fqdn, "NS", options);
        return recs.map(stripDot);
      }
      default:
        return await Deno.resolveDns(fqdn, type, options);
    }
  } catch (err) {
    // NXDOMAIN, "no records of this type" (and, unfortunately, SERVFAIL) all surface as NotFound.
    if ((err as Error)?.name === "NotFound") return null;
    throw err;
  }
}

function stripDot(host: string): string {
  return host.endsWith(".") ? host.slice(0, -1) : host;
}

/**
 * DoH returns TXT as one or more quoted strings: "v=spf1 ... " "-all". Join them.
 * (Google's JSON API may return the text unquoted: then it is used as is.)
 */
export function parseDohTxt(data: string): string {
  const parts = [...data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
  if (parts.length === 0) return data;
  return parts
    .join("")
    .replace(/\\(\d{3})/g, (_, d) => String.fromCharCode(Number(d)))
    .replace(/\\(.)/g, "$1");
}
