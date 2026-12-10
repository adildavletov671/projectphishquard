// Second SSRF barrier: an HTTP request is made only if EVERY address the host
// resolves to is a public unicast address.

function parseV4(ip: string): number[] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  return nums.every((n) => n >= 0 && n <= 255) ? nums : null;
}

// Non-public IPv4 ranges as [network, prefix length].
const BLOCKED_V4: Array<[string, number]> = [
  ["0.0.0.0", 8], // "this network"
  ["10.0.0.0", 8], // private
  ["100.64.0.0", 10], // carrier-grade NAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, cloud metadata (169.254.169.254)
  ["172.16.0.0", 12], // private
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // TEST-NET-1
  ["192.88.99.0", 24], // 6to4 relay anycast
  ["192.168.0.0", 16], // private
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // TEST-NET-2
  ["203.0.113.0", 24], // TEST-NET-3
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved + broadcast
];

function v4ToInt(o: number[]): number {
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
}

function isPublicV4(o: number[]): boolean {
  const ip = v4ToInt(o);
  for (const [net, bits] of BLOCKED_V4) {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    if (((ip & mask) >>> 0) === ((v4ToInt(parseV4(net)!) & mask) >>> 0)) return false;
  }
  return true;
}

/** Expands an IPv6 address to 8 16-bit groups, or null if malformed. */
function parseV6(ip: string): number[] | null {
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

function isPublicV6(g: number[]): boolean {
  // IPv4-mapped ::ffff:a.b.c.d -> judge the IPv4 part
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return isPublicV4([g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff]);
  }
  // Allow-list: only global unicast 2000::/3 ...
  if ((g[0] & 0xe000) !== 0x2000) return false;
  // ... minus documentation, 6to4 and Teredo (can tunnel to arbitrary IPv4)
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false; // 2001:db8::/32
  if (g[0] === 0x2002) return false; // 2002::/16 6to4
  if (g[0] === 0x2001 && g[1] === 0x0000) return false; // 2001::/32 Teredo
  return true;
}

/** true only for a syntactically valid, public, unicast IPv4/IPv6 address. */
export function isPublicIp(ip: string): boolean {
  const v4 = parseV4(ip);
  if (v4) return isPublicV4(v4);
  const v6 = parseV6(ip);
  if (v6) return isPublicV6(v6);
  return false;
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
