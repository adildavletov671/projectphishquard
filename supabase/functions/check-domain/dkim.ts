// DKIM check by common selectors.
// A selector can be any string and DNS cannot list them, so "nothing found" only
// means "not found among the common selectors" (status info, half the weight),
// never "DKIM is missing".
import { type CheckResult, type DnsLookup, type Finding } from "./types.ts";
import { PROVIDER_SELECTORS } from "./mx.ts";

export const COMMON_SELECTORS = [
  "google",
  "selector1",
  "selector2",
  "default",
  "mail",
  "dkim",
  "k1",
  "k2",
  "k3",
  "s1",
  "s2",
  "yandex",
  "mailru",
  "zmail",
  "zoho",
  "protonmail",
  "protonmail2",
  "protonmail3",
  "sig1",
  "fm1",
  "fm2",
  "fm3",
  "mx",
  "smtp",
];

export interface DkimDetails {
  found: string[];
  revoked: string[];
  checkedSelectors: string[];
}

/** Result for a domain with null MX: no mail, so DKIM is not scored. */
export function dkimNotApplicable(): CheckResult<DkimDetails> {
  return {
    status: "info",
    skipped: true,
    details: { found: [], revoked: [], checkedSelectors: [] },
    findings: [{ code: "dkim_not_applicable_null_mx", severity: "info" }],
  };
}

export function parseDkimKey(txt: string): { isDkim: boolean; hasKey: boolean } {
  const tags = new Map<string, string>();
  for (const part of txt.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    tags.set(part.slice(0, eq).trim().toLowerCase(), part.slice(eq + 1).replace(/\s+/g, ""));
  }
  const isDkim = tags.has("p") || /^v=DKIM1/i.test(txt.trim());
  return { isDkim, hasKey: (tags.get("p") ?? "").length > 0 };
}

export async function checkDkim(
  dns: DnsLookup,
  domain: string,
  provider: string | null,
): Promise<CheckResult<DkimDetails>> {
  const hinted = provider ? (PROVIDER_SELECTORS[provider] ?? []) : [];
  const selectors = [...new Set([...hinted, ...COMMON_SELECTORS])];
  const details: DkimDetails = { found: [], revoked: [], checkedSelectors: selectors };

  let errors = 0;
  await Promise.all(
    selectors.map(async (sel) => {
      try {
        const txt = await dns.txt(`${sel}._domainkey.${domain}`);
        for (const rec of txt ?? []) {
          const { isDkim, hasKey } = parseDkimKey(rec);
          if (!isDkim) continue;
          if (hasKey) details.found.push(sel);
          else details.revoked.push(sel);
          break;
        }
      } catch {
        errors++;
      }
    }),
  );
  // keep the response stable regardless of which lookup finished first
  details.found.sort((a, b) => selectors.indexOf(a) - selectors.indexOf(b));
  details.revoked.sort((a, b) => selectors.indexOf(a) - selectors.indexOf(b));

  const findings: Finding[] = [];
  if (details.found.length > 0) {
    findings.push({ code: "dkim_found", severity: "info", params: { selectors: details.found } });
    return { status: "pass", details, findings };
  }
  if (errors === selectors.length) {
    return { status: "error", details, findings: [{ code: "dns_error", severity: "info" }] };
  }
  if (details.revoked.length > 0) {
    findings.push({ code: "dkim_revoked", severity: "medium", params: { selectors: details.revoked } });
    return { status: "warn", details, findings };
  }
  findings.push({ code: "dkim_not_found_common", severity: "info", params: { count: selectors.length } });
  return { status: "info", details, findings };
}
