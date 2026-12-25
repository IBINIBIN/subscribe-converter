const BLOCKED_HOSTNAMES = new Set(["localhost", "metadata.google.internal"]);

function isPrivateIpv4(host: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

function isPrivateIpv6(host: string): boolean {
  const h = host.toLowerCase();
  if (h === "::1" || h === "::") return true;

  // IPv4-mapped forms: "::ffff:a.b.c.d" (already normalized) or "::ffff:7f00:1" (hex hextets).
  const mappedDotted = /^::ffff:([0-9.]+)$/.exec(h);
  if (mappedDotted?.[1]) return isPrivateIpv4(mappedDotted[1]);
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
  if (mappedHex?.[1] && mappedHex[2]) {
    const hi = Number.parseInt(mappedHex[1], 16);
    const lo = Number.parseInt(mappedHex[2], 16);
    const v4 = `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
    return isPrivateIpv4(v4);
  }

  const first = h.split(":")[0] ?? "";
  const hextet = Number.parseInt(first, 16);
  if (Number.isNaN(hextet)) return false;
  // fc00::/7 -> first byte 0xfc or 0xfd; fe80::/10 -> first hextet 0xfe80..0xfebf.
  return (hextet & 0xfe00) === 0xfc00 || (hextet & 0xffc0) === 0xfe80;
}

/** True if the URL is not https or targets a private/loopback/link-local/metadata host (blocked literals only). */
export function isBlockedUrl(rawUrl: string): boolean {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return true;
  }
  if (url.protocol !== "https:") return true;

  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname) return true;
  if (BLOCKED_HOSTNAMES.has(hostname)) return true;

  const bare = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  if (bare.includes(":")) return isPrivateIpv6(bare);
  return isPrivateIpv4(bare);
}
