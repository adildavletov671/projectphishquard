// DMARC check (RFC 7489).
import { type CheckResult, type DnsLookup, type Finding, statusFromFindings } from "./types.ts";
import { organizationalDomain } from "./validate.ts";

export type DmarcPolicy = "none" | "quarantine" | "reject";

export interface DmarcDetails {
  foundAt: string | null;
  policy: DmarcPolicy | null;
  /** policy that applies to THIS domain: sp= when the record was inherited from the org domain */
  effectivePolicy: DmarcPolicy | null;
  subdomainPolicy: DmarcPolicy | null;
  pct: number;
  hasRua: boolean;
  /** true = receivers will NOT reject/quarantine mail that fakes this domain */
  spoofable: boolean;
}

const POLICIES = new Set(["none", "quarantine", "reject"]);

export function isDmarcRecord(txt: string): boolean {
  return /^v=DMARC1\s*(;|$)/i.test(txt.trim());
}

export function parseDmarcTags(record: string): Map<string, string> {
  const tags = new Map<string, string>();
  for (const part of record.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    if (key && !tags.has(key)) tags.set(key, part.slice(eq + 1).trim());
  }
  return tags;
}

async function fetchDmarc(dns: DnsLookup, name: string): Promise<string[]> {
  const txt = await dns.txt(`_dmarc.${name}`);
  return (txt ?? []).filter(isDmarcRecord);
}

export async function checkDmarc(dns: DnsLookup, domain: string): Promise<CheckResult<DmarcDetails>> {
  const details: DmarcDetails = {
    foundAt: null,
    policy: null,
    effectivePolicy: null,
    subdomainPolicy: null,
    pct: 100,
    hasRua: false,
    spoofable: true,
  };
  const findings: Finding[] = [];

  let records: string[];
  let inherited = false;
  try {
    records = await fetchDmarc(dns, domain);
    const org = organizationalDomain(domain);
    if (records.length === 0 && org !== domain) {
      records = await fetchDmarc(dns, org);
      if (records.length > 0) {
        inherited = true;
        details.foundAt = `_dmarc.${org}`;
      }
    } else if (records.length > 0) {
      details.foundAt = `_dmarc.${domain}`;
    }
  } catch {
    return { status: "error", record: null, details, findings: [{ code: "dns_error", severity: "info" }] };
  }

  if (records.length === 0) {
    findings.push({ code: "dmarc_missing", severity: "high" });
    return { status: "fail", record: null, details, findings };
  }
  if (records.length > 1) {
    // Receivers must ignore DMARC when there is more than one record.
    findings.push({ code: "dmarc_multiple", severity: "high", params: { count: records.length } });
    return { status: "fail", record: records[0], details, findings };
  }

  const record = records[0];
  const tags = parseDmarcTags(record);
  const p = tags.get("p")?.toLowerCase();
  if (!p || !POLICIES.has(p)) {
    findings.push({ code: "dmarc_invalid", severity: "high", params: { tag: "p" } });
    return { status: "fail", record, details, findings };
  }
  details.policy = p as DmarcPolicy;

  const sp = tags.get("sp")?.toLowerCase();
  details.subdomainPolicy = sp && POLICIES.has(sp) ? (sp as DmarcPolicy) : null;
  details.effectivePolicy = inherited ? (details.subdomainPolicy ?? details.policy) : details.policy;

  const pctRaw = tags.get("pct");
  if (pctRaw !== undefined && /^\d{1,3}$/.test(pctRaw)) details.pct = Math.min(Number(pctRaw), 100);

  details.hasRua = /mailto:/i.test(tags.get("rua") ?? "");
  details.spoofable = details.effectivePolicy === "none" || details.pct === 0;

  if (inherited) findings.push({ code: "dmarc_inherited", severity: "info", params: { from: details.foundAt! } });

  switch (details.effectivePolicy) {
    case "none":
      findings.push({ code: "dmarc_policy_none", severity: "high" });
      break;
    case "quarantine":
      findings.push({ code: "dmarc_quarantine", severity: "info" });
      break;
    case "reject":
      findings.push({ code: "dmarc_reject", severity: "info" });
      break;
  }

  if (details.effectivePolicy !== "none" && details.pct < 100) {
    findings.push({ code: "dmarc_pct_partial", severity: details.pct === 0 ? "high" : "medium", params: { pct: details.pct } });
  }
  if (!inherited && details.policy !== "none" && details.subdomainPolicy === "none") {
    findings.push({ code: "dmarc_subdomain_none", severity: "medium" });
  }
  if (!details.hasRua) findings.push({ code: "dmarc_no_rua", severity: "medium" });

  return { status: statusFromFindings(findings), record, details, findings };
}
