import type { Proxy, ProtocolId } from "../model/proxy";
import { getCodec } from "../codecs";

/** sing-box outbound `type` → internal protocol id. Only the v1 protocols are mapped. */
const SINGBOX_TYPE_TO_PROTOCOL: Record<string, ProtocolId> = {
  shadowsocks: "ss",
  vmess: "vmess",
  vless: "vless",
  trojan: "trojan",
  hysteria2: "hysteria2",
  tuic: "tuic",
};

/** Server-only outbound types: never carry a proxy node, always skipped on parse. */
const SERVER_ONLY_TYPES = new Set(["direct", "block", "dns", "selector", "urltest"]);

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

/**
 * Parse a sing-box JSON config body into domain proxies.
 * Reads the top-level `outbounds` array, skips server-only types, and dispatches
 * each remaining entry to the codec matching its sing-box `type`.
 * Unknown/invalid entries are skipped. Never throws.
 */
export function parseSingboxJson(body: string): Proxy[] {
  if (typeof body !== "string") return [];

  let doc: unknown;
  try {
    doc = JSON.parse(body);
  } catch {
    return [];
  }

  const root = asRecord(doc);
  if (!root || !Array.isArray(root.outbounds)) return [];

  const out: Proxy[] = [];
  for (const entry of root.outbounds) {
    const obj = asRecord(entry);
    if (!obj) continue;
    const type = typeof obj.type === "string" ? obj.type.toLowerCase() : "";
    if (SERVER_ONLY_TYPES.has(type)) continue;
    const protocol = SINGBOX_TYPE_TO_PROTOCOL[type];
    if (!protocol) continue;
    const proxy = getCodec(protocol)?.parseSingbox(obj) ?? null;
    if (proxy) out.push(proxy);
  }
  return out;
}

/**
 * Minimal hardcoded sing-box skeleton. Replaced by `src/formats/skeleton.ts` templates
 * in Task 12 — keep this as the single seam for that swap.
 */
function minimalSingboxSkeleton(proxies: Record<string, unknown>[], _templateName?: string) {
  const tags = proxies.map((p) => p.tag).filter((t): t is string => typeof t === "string");
  return {
    outbounds: [
      ...proxies,
      { type: "selector", tag: "proxy", outbounds: [...tags, "direct"] },
      { type: "direct", tag: "direct" },
    ],
    route: {
      rules: [{ ip_is_private: true, outbound: "direct" }],
      final: "proxy",
    },
  };
}

/**
 * Emit a sing-box JSON config from domain proxies: each proxy is serialized
 * by its protocol codec's `emitSingbox`, wrapped in the hardcoded skeleton,
 * and stringified with 2-space indentation.
 */
export function emitSingboxJson(proxies: Proxy[], templateName?: string): string {
  const emitted: Record<string, unknown>[] = [];
  for (const p of proxies) {
    const record = getCodec(p.protocol)?.emitSingbox(p) ?? null;
    if (record) emitted.push(record);
  }
  const doc = minimalSingboxSkeleton(emitted, templateName);
  return JSON.stringify(doc, null, 2);
}
