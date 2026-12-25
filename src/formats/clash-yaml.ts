import yaml from "js-yaml";
import type { Proxy, ProtocolId } from "../model/proxy";
import { getCodec } from "../codecs";
import type { Warnings } from "../lib/warn";
import { getClashSkeleton } from "./skeleton";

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
 * matching its clash `type`. Unsupported/invalid entries are skipped and, when a
 * `warnings` sink is supplied, recorded as `unsupported-node`. Never throws.
 */
export function parseClashYaml(body: string, warnings?: Warnings): Proxy[] {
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
    if (!protocol) {
      warnings?.add("unsupported-node", `skipped ${type || "unknown"} entry`);
      continue;
    }
    const proxy = getCodec(protocol)?.parseClash(obj) ?? null;
    if (proxy) out.push(proxy);
    else warnings?.add("unsupported-node", `skipped ${type} entry (invalid fields)`);
  }
  return out;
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
  const names = emitted.map((p) => p.name).filter((n): n is string => typeof n === "string");
  const skeleton = getClashSkeleton(names, templateName);
  const doc = { proxies: emitted, ...skeleton };
  return yaml.dump(doc, { lineWidth: -1, noRefs: true });
}
