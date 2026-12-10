// Second SSRF barrier: an HTTP request is made only if EVERY address the host
// resolves to is a public unicast address.
import { parseV4, parseV6 } from "../_shared/ip.ts";

// Shared with analyze-email; re-exported so existing imports from "./ip.ts" keep working.
export { rateLimitKey } from "../_shared/ip.ts";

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
