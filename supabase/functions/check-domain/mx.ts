// MX check: are there mail servers and whose are they.
import { type CheckResult, type DnsLookup, type MxRecord } from "./types.ts";

export interface MxDetails {
  records: MxRecord[];
  provider: string | null;
  /** RFC 7505 "null MX": the domain explicitly does not accept mail */
  nullMx: boolean;
}

// MX host suffix -> provider id (provider names are translated on the frontend).
const PROVIDERS: Array<[string, string]> = [
  ["google.com", "google_workspace"],
  ["googlemail.com", "google_workspace"],
  ["outlook.com", "microsoft_365"],
  ["outlook.cn", "microsoft_365"],
  ["yandex.net", "yandex_360"],
  ["yandex.ru", "yandex_360"],
  ["mail.ru", "vk_workspace"],
  ["zoho.com", "zoho"],
  ["zoho.eu", "zoho"],
  ["zoho.in", "zoho"],
  ["protonmail.ch", "proton"],
  ["icloud.com", "icloud"],
  ["messagingengine.com", "fastmail"],
  ["mimecast.com", "mimecast"],
  ["pphosted.com", "proofpoint"],
  ["ppe-hosted.com", "proofpoint"],
  ["hoster.kz", "hoster_kz"],
  ["ps.kz", "ps_kz"],
  ["beget.com", "beget"],
  ["timeweb.ru", "timeweb"],
  ["reg.ru", "regru"],
  ["secureserver.net", "godaddy"],
  ["zone.eu", "zone"],
];

/** DKIM selectors each provider uses by default: checked first. */
export const PROVIDER_SELECTORS: Record<string, string[]> = {
  google_workspace: ["google"],
  microsoft_365: ["selector1", "selector2"],
  yandex_360: ["mail"],
  vk_workspace: ["mailru"],
  zoho: ["zmail", "zoho"],
  proton: ["protonmail", "protonmail2", "protonmail3"],
  icloud: ["sig1"],
  fastmail: ["fm1", "fm2", "fm3"],
};

export function detectProvider(host: string, domain: string): string {
  const h = host.toLowerCase();
  for (const [suffix, id] of PROVIDERS) {
    if (h === suffix || h.endsWith(`.${suffix}`)) return id;
  }
  if (h === domain || h.endsWith(`.${domain}`)) return "self_hosted";
  return "other";
}

export async function checkMx(dns: DnsLookup, domain: string): Promise<CheckResult<MxDetails>> {
  const details: MxDetails = { records: [], provider: null, nullMx: false };
  let recs: MxRecord[] | null;
  try {
    recs = await dns.mx(domain);
  } catch {
    return { status: "error", details, findings: [{ code: "dns_error", severity: "info" }] };
  }
  if (!recs || recs.length === 0) {
    return { status: "warn", details, findings: [{ code: "mx_missing", severity: "medium" }] };
  }

  details.records = [...recs].sort((a, b) => a.priority - b.priority).slice(0, 10);

  if (recs.length === 1 && (recs[0].host === "" || recs[0].host === ".")) {
    details.nullMx = true;
    return { status: "pass", details, findings: [{ code: "mx_null", severity: "info" }] };
  }

  details.provider = detectProvider(details.records[0].host, domain);
  return {
    status: "pass",
    details,
    findings: [{ code: "mx_provider", severity: "info", params: { provider: details.provider } }],
  };
}
