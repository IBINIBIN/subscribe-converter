import { decodeBase64Flexible } from "../lib/util";

export type FormatKind = "clash-yaml" | "singbox-json" | "base64-list" | "link-list";

const SCHEMES = ["ss://", "vmess://", "vless://", "trojan://", "hy2://", "hysteria2://", "tuic://"];

function nonEmptyLines(body: string): string[] {
  return body
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

function startsWithScheme(line: string): boolean {
  const lower = line.toLowerCase();
  return SCHEMES.some((s) => lower.startsWith(s));
}

function isAllSchemeLines(lines: string[]): boolean {
  return lines.length > 0 && lines.every(startsWithScheme);
}

function isSingboxJson(trimmed: string): boolean {
  if (!trimmed.startsWith("{")) return false;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return typeof parsed === "object" && parsed !== null && "outbounds" in parsed;
  } catch {
    return false;
  }
}

function isYamlConfigKey(trimmed: string): boolean {
  return /^(proxy|proxies|rules)\s*:/.test(trimmed);
}

/**
 * Sniff the container format of a subscription body. Never throws.
 * Order: sing-box JSON → clash YAML → link-list → base64-list → link-list (default).
 */
export function sniffFormat(body: string): FormatKind {
  const trimmed = body.replace(/^\uFEFF/, "").trim();
  if (isSingboxJson(trimmed)) return "singbox-json";
  if (isYamlConfigKey(trimmed) || /\n\s*(proxies|proxy|rules)\s*:/.test(trimmed)) return "clash-yaml";
  if (isAllSchemeLines(nonEmptyLines(trimmed))) return "link-list";
  const decoded = decodeBase64Flexible(trimmed);
  if (decoded !== null && isAllSchemeLines(nonEmptyLines(decoded))) return "base64-list";
  return "link-list";
}
