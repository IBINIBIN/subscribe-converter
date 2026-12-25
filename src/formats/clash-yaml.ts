import yaml from "js-yaml";
import type { Proxy, ProtocolId } from "../model/proxy";
import { getCodec } from "../codecs";

/** Clash `type` → internal protocol id. Only the v1 protocols are mapped. */
const CLASH_TYPE_TO_PROTOCOL: Record<string, ProtocolId> = {
  ss: "ss",
  vmess: "vmess",
  vless: "vless",
  trojan: "trojan",
  hysteria2: "hysteria2",
  tuic: "tuic",
};

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

/**
 * Parse a Clash/Mihomo YAML config body into domain proxies.
 * Reads the top-level `proxies` array and dispatches each entry to the codec
 * matching its clash `type`. Unknown/invalid entries are skipped. Never throws.
 */
export function parseClashYaml(body: string): Proxy[] {
  if (typeof body !== "string") return [];

  let doc: unknown;
  try {
    // js-yaml 4 `load` uses the safe DEFAULT_SCHEMA (no custom-type execution).
    doc = yaml.load(body);
  } catch {
    return [];
  }

  const root = asRecord(doc);
  if (!root || !Array.isArray(root.proxies)) return [];

  const out: Proxy[] = [];
  for (const entry of root.proxies) {
    const obj = asRecord(entry);
    if (!obj) continue;
    const type = typeof obj.type === "string" ? obj.type.toLowerCase() : "";
    const protocol = CLASH_TYPE_TO_PROTOCOL[type];
    if (!protocol) continue;
    const proxy = getCodec(protocol)?.parseClash(obj) ?? null;
    if (proxy) out.push(proxy);
  }
  return out;
}

/**
 * Minimal hardcoded clash skeleton. Replaced by `src/formats/skeleton.ts` templates
 * in Task 12 — keep this as the single seam for that swap.
 */
function minimalClashSkeleton(proxies: Record<string, unknown>[], _templateName?: string) {
  const names = proxies.map((p) => p.name).filter((n): n is string => typeof n === "string");
  return {
    proxies,
    "proxy-groups": [
      {
        name: "PROXY",
        type: "select",
        proxies: [...names, "DIRECT", "REJECT"],
      },
    ],
    rules: ["MATCH,PROXY"],
  };
}

/**
 * Emit a Clash/Mihomo YAML config from domain proxies: each proxy is serialized
 * by its protocol codec's `emitClash`, wrapped in the hardcoded skeleton, and
 * dumped with full line width and no anchors/aliases.
 */
export function emitClashYaml(proxies: Proxy[], templateName?: string): string {
  const emitted: Record<string, unknown>[] = [];
  for (const p of proxies) {
    const record = getCodec(p.protocol)?.emitClash(p) ?? null;
    if (record) emitted.push(record);
  }
  const doc = minimalClashSkeleton(emitted, templateName);
  return yaml.dump(doc, { lineWidth: -1, noRefs: true });
}
