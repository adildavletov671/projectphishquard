// IP helpers shared by the edge functions (analyze-email, check-domain).
// Folders starting with "_" are not deployed as functions; the CLI bundles this file
// into every function that imports it.

export function parseV4(ip: string): number[] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  return nums.every((n) => n >= 0 && n <= 255) ? nums : null;
}

/** Expands an IPv6 address to 8 16-bit groups, or null if malformed. */
export function parseV6(ip: string): number[] | null {
  let s = ip.toLowerCase();
  const zone = s.indexOf("%");
  if (zone !== -1) return null; // zone ids only make sense for link-local
  // Embedded IPv4 at the end (::ffff:1.2.3.4)
  const lastColon = s.lastIndexOf(":");
  const tail = s.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseV4(tail);
    if (!v4) return null;
    s = `${s.slice(0, lastColon + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;
  const groups = [...head, ...Array(Math.max(missing, 0)).fill("0"), ...rest];
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}

/**
 * Key for the per-IP rate limit. An IPv6 user usually gets a whole /64 from the ISP
 * (2^64 addresses), so counting exact addresses would let them rotate freely:
 * count the /64 network instead ("2001:db8:1:2::"). IPv4 and IPv4-mapped IPv6 are
 * counted per address. Anything unparsable is returned as is (the DB rejects non-inet).
 */
export function rateLimitKey(ip: string): string {
  const trimmed = ip.trim();
  if (parseV4(trimmed)) return trimmed;
  const g = parseV6(trimmed);
  if (!g) return trimmed;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
  }
  return `${g.slice(0, 4).map((x) => x.toString(16)).join(":")}::`;
}
