// SPF check (RFC 7208).
import { type CheckResult, type DnsLookup, type Finding, statusFromFindings } from "./types.ts";

export const SPF_LOOKUP_LIMIT = 10;
/** Stop following includes past this many lookups: the verdict (> 10) is already known. */
const LOOKUP_HARD_STOP = 20;
const MAX_DEPTH = 10;

export type AllQualifier = "+all" | "-all" | "~all" | "?all";

export interface SpfDetails {
  recordCount: number;
  allQualifier: AllQualifier | null;
  redirect: string | null;
  lookupCount: number;
  lookupLimit: number;
  includes: string[];
}

const MECHANISMS = new Set(["all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"]);

interface Term {
  qualifier: "+" | "-" | "~" | "?";
  name: string; // mechanism or modifier name, lowercase
  value: string | null; // after ":" / "=" (or "/cidr" for a, mx)
  isModifier: boolean;
  raw: string;
}

export function isSpfRecord(txt: string): boolean {
  return /^v=spf1(\s|$)/i.test(txt.trim());
}

/** Parses terms after "v=spf1". Returns the term list and the first invalid term, if any. */
export function parseSpf(record: string): { terms: Term[]; invalid: string | null } {
  const tokens = record.trim().split(/\s+/).slice(1); // drop v=spf1
  const terms: Term[] = [];
  let invalid: string | null = null;

  for (const raw of tokens) {
    const mod = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(raw);
    if (mod) {
      terms.push({ qualifier: "+", name: mod[1].toLowerCase(), value: mod[2], isModifier: true, raw });
      continue;
    }
    const mech = /^([+\-~?]?)([a-z0-9]+)([:/].*)?$/i.exec(raw);
    const name = mech?.[2]?.toLowerCase();
    if (!mech || !name || !MECHANISMS.has(name)) {
      invalid ??= raw;
      continue;
    }
    const rest = mech[3] ?? null;
    let value: string | null = rest;
    if (rest?.startsWith(":")) value = rest.slice(1);
    const needsValue = name === "include" || name === "ip4" || name === "ip6" || name === "exists";
    if ((needsValue && !value) || (name === "all" && rest)) {
      invalid ??= raw;
      continue;
    }
    if (name === "ip4" && value && !/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(value)) {
      invalid ??= raw;
      continue;
    }
    if (name === "ip6" && value && !/^[0-9a-f:.]+(\/\d{1,3})?$/i.test(value)) {
      invalid ??= raw;
      continue;
    }
    terms.push({
      qualifier: (mech[1] || "+") as Term["qualifier"],
      name,
      value,
      isModifier: false,
      raw,
    });
  }
  return { terms, invalid };
}

/** Strips a "/cidr" suffix from an a/mx domain-spec ("a:mail.example.com/24"). */
function targetDomain(value: string | null): string | null {
  if (!value) return null;
  const domain = value.split("/")[0];
  return domain || null;
}

interface WalkState {
  lookups: number;
  includes: string[];
  missingIncludes: string[];
  usesPtr: boolean;
  hasMacros: boolean;
  incomplete: boolean; // a nested lookup failed or the hard stop was hit
  visited: Set<string>;
}

/**
 * Counts DNS-querying terms (include, a, mx, ptr, exists, redirect) recursively,
 * as receivers do when they evaluate the record. Returns the effective "all" of
 * this record (following redirect=) for the top-level call.
 */
async function walk(
  dns: DnsLookup,
  terms: Term[],
  state: WalkState,
  depth: number,
): Promise<AllQualifier | null> {
  let all: AllQualifier | null = null;
  let redirect: string | null = null;

  for (const t of terms) {
    if (t.isModifier) {
      if (t.name === "redirect") redirect = t.value;
      continue;
    }
    switch (t.name) {
      case "all":
        all ??= `${t.qualifier}all` as AllQualifier;
        break;
      case "a":
      case "mx":
      case "exists":
        state.lookups++;
        break;
      case "ptr":
        state.lookups++;
        state.usesPtr = true;
        break;
      case "include": {
        state.lookups++;
        const target = targetDomain(t.value);
        if (target) {
          if (depth === 0) state.includes.push(target);
          await follow(dns, target, state, depth + 1);
        }
        break;
      }
    }
  }

  // redirect= is ignored when the record has an "all" mechanism (RFC 7208 6.1)
  if (redirect && all === null) {
    state.lookups++;
    const target = targetDomain(redirect);
    if (target) {
      const redirectedAll = await follow(dns, target, state, depth + 1);
      return redirectedAll;
    }
  }
  return all;
}

async function follow(dns: DnsLookup, target: string, state: WalkState, depth: number) {
  if (target.includes("%")) {
    state.hasMacros = true; // macros depend on the sender, cannot be expanded here
    return null;
  }
  if (depth > MAX_DEPTH || state.lookups > LOOKUP_HARD_STOP || state.visited.has(target)) {
    state.incomplete = true;
    return null;
  }
  state.visited.add(target);
  let txt: string[] | null;
  try {
    txt = await dns.txt(target);
  } catch {
    state.incomplete = true;
    return null;
  }
  const spf = (txt ?? []).filter(isSpfRecord);
  if (spf.length !== 1) {
    // 0 records: permerror for include/redirect; >1: permerror too
    state.missingIncludes.push(target);
    return null;
  }
  return await walk(dns, parseSpf(spf[0]).terms, state, depth);
}

export async function checkSpf(dns: DnsLookup, domain: string): Promise<CheckResult<SpfDetails>> {
  const details: SpfDetails = {
    recordCount: 0,
    allQualifier: null,
    redirect: null,
    lookupCount: 0,
    lookupLimit: SPF_LOOKUP_LIMIT,
    includes: [],
  };

  let txt: string[] | null;
  try {
    txt = await dns.txt(domain);
  } catch {
    return { status: "error", record: null, details, findings: [{ code: "dns_error", severity: "info" }] };
  }

  const records = (txt ?? []).filter(isSpfRecord);
  details.recordCount = records.length;
  if (records.length === 0) {
    return { status: "fail", record: null, details, findings: [{ code: "spf_missing", severity: "high" }] };
  }

  const findings: Finding[] = [];
  if (records.length > 1) {
    findings.push({ code: "spf_multiple", severity: "high", params: { count: records.length } });
  }

  const record = records[0];
  const { terms, invalid } = parseSpf(record);
  if (invalid) findings.push({ code: "spf_syntax_error", severity: "high", params: { term: invalid } });

  details.redirect = terms.find((t) => t.isModifier && t.name === "redirect")?.value ?? null;

  const state: WalkState = {
    lookups: 0,
    includes: [],
    missingIncludes: [],
    usesPtr: false,
    hasMacros: false,
    incomplete: false,
    visited: new Set([domain]),
  };
  const effectiveAll = await walk(dns, terms, state, 0);
  details.allQualifier = effectiveAll;
  details.lookupCount = state.lookups;
  details.includes = state.includes;

  switch (effectiveAll) {
    case "+all":
      findings.push({ code: "spf_plus_all", severity: "critical" });
      break;
    case "?all":
      findings.push({ code: "spf_neutral_all", severity: "high" });
      break;
    case "~all":
      findings.push({ code: "spf_softfail", severity: "info" });
      break;
    case "-all":
      findings.push({ code: "spf_hardfail", severity: "info" });
      break;
    default:
      findings.push({ code: "spf_no_all", severity: "medium" });
  }

  if (state.lookups > SPF_LOOKUP_LIMIT) {
    findings.push({
      code: "spf_too_many_lookups",
      severity: "high",
      params: { count: state.lookups, limit: SPF_LOOKUP_LIMIT, atLeast: state.incomplete },
    });
  } else if (state.lookups >= SPF_LOOKUP_LIMIT - 1) {
    findings.push({
      code: "spf_lookups_near_limit",
      severity: "low",
      params: { count: state.lookups, limit: SPF_LOOKUP_LIMIT },
    });
  }
  if (state.missingIncludes.length > 0) {
    findings.push({ code: "spf_include_missing", severity: "high", params: { domains: state.missingIncludes } });
  }
  if (state.usesPtr) findings.push({ code: "spf_ptr_used", severity: "low" });
  if (state.hasMacros) findings.push({ code: "spf_macros", severity: "info" });
  if (state.incomplete && state.lookups <= SPF_LOOKUP_LIMIT) {
    findings.push({ code: "spf_lookup_incomplete", severity: "info" });
  }

  return { status: statusFromFindings(findings), record, details, findings };
}
