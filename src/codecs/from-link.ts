import "./index";
import type { ProtocolId, Proxy } from "../model/proxy";
import { getCodec } from "./index";

const SCHEME_CODEC: Record<string, ProtocolId> = {
  "ss://": "ss",
  "vmess://": "vmess",
  "vless://": "vless",
  "trojan://": "trojan",
  "hy2://": "hysteria2",
  "hysteria2://": "hysteria2",
  "tuic://": "tuic",
};

export function parseShareLink(line: string): Proxy | null {
  const trimmed = line.trim();
  if (!trimmed) return null;
  const lower = trimmed.toLowerCase();
  for (const [scheme, protocol] of Object.entries(SCHEME_CODEC)) {
    if (lower.startsWith(scheme)) {
      return getCodec(protocol)?.parseLink(trimmed) ?? null;
    }
  }
  return null;
}
