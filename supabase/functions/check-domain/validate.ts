// Input validation: accept ONLY a bare domain name.
// This is the first SSRF barrier: no URLs, paths, ports, credentials, IP literals
// or internal/special-use names. The second barrier (resolved IPs must be public)
// is in ip.ts and is applied before every HTTP request.

// Special-use and commonly internal names (RFC 6761, 6762, 7686, 8375 and de-facto ones).
const BLOCKED_SUFFIXES = [
  "localhost",
  "localdomain",
  "local",
  "internal",
  "intranet",
  "lan",
  "home",
  "corp",
  "private",
  "home.arpa",
  "arpa",
  "test",
  "example",
  "invalid",
  "onion",
];

const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/**
 * Returns the normalized domain (lowercase, punycode, no trailing dot) or null if
 * the input is not an acceptable public domain name.
 */
export function normalizeDomain(input: unknown): string | null {
  if (typeof input !== "string") return null;
  let s = input.trim().toLowerCase();
  if (s.length === 0 || s.length > 300) return null;
  if (s.endsWith(".")) s = s.slice(0, -1);

  // Anything URL-like is rejected outright: scheme/port/IPv6 (:), path (/ \),
  // credentials (@), query/fragment (? #), percent-encoding (%), brackets, spaces.
  if (/[/\\:@?#%[\]\s]/.test(s)) return null;

  // Let the WHATWG URL parser convert IDN to punycode. It also turns numeric
  // forms like "0x7f.1" or "2130706433" into dotted IPv4, which the TLD check rejects.
  let host: string;
  try {
    host = new URL(`http://${s}`).hostname;
  } catch {
    return null;
  }
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host.length === 0 || host.length > 253) return null;

  const labels = host.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((l) => LABEL_RE.test(l))) return null;
  if (!TLD_RE.test(labels[labels.length - 1])) return null; // also rejects IPv4 literals

  for (const suffix of BLOCKED_SUFFIXES) {
    if (host === suffix || host.endsWith(`.${suffix}`)) return null;
  }
  return host;
}

// Public suffixes with two labels that matter for our audience. Not a full PSL:
// used only to find the organizational domain for the DMARC fallback.
const TWO_LABEL_SUFFIXES = new Set([
  "com.kz", "org.kz", "net.kz", "edu.kz", "gov.kz", "mil.kz",
  "com.ru", "org.ru", "net.ru", "msk.ru", "spb.ru",
  "com.ua", "org.ua", "net.ua", "kiev.ua",
  "com.uz", "org.uz", "co.uz",
  "com.kg", "org.kg", "net.kg",
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "com.tr", "com.au", "net.au", "org.au", "co.jp", "co.kr", "com.cn", "com.br", "co.in",
]);

/** Organizational domain (example.kz for mail.example.kz, example.com.kz for a.example.com.kz). */
export function organizationalDomain(domain: string): string {
  const labels = domain.split(".");
  const lastTwo = labels.slice(-2).join(".");
  const keep = TWO_LABEL_SUFFIXES.has(lastTwo) ? 3 : 2;
  return labels.slice(-keep).join(".");
}
