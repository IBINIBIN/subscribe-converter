import type { Hysteria2Proxy, TlsOptions } from "../model/proxy";
import type { Codec } from "./types";

function parsePort(v: unknown): number | null {
  const n = typeof v === "string" ? Number(v) : v;
  if (typeof n !== "number" || !Number.isInteger(n) || n <= 0 || n > 65535) return null;
  return n;
}

/** Non-empty string or undefined. */
function str(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

/** Parse a non-negative integer (e.g. `upmbps`); `undefined` when absent/invalid. */
function parseNonNegInt(v: unknown): number | undefined {
  const n = typeof v === "string" ? Number(v) : v;
  return typeof n === "number" && Number.isInteger(n) && n >= 0 ? n : undefined;
}

/** Decode a URL fragment into a node name, tolerating malformed escapes. */
function decodeName(hash: string): string {
  if (hash.length <= 1) return "";
  const raw = hash.slice(1);
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function parseAlpn(v: unknown): string[] | undefined {
  if (Array.isArray(v)) {
    const list = v.filter((x): x is string => typeof x === "string" && x.length > 0);
    return list.length > 0 ? list : undefined;
  }
  const s = str(v);
  if (!s) return undefined;
  const list = s.split(",").map((a) => a.trim()).filter(Boolean);
  return list.length > 0 ? list : undefined;
}

/** Hysteria2 link query → TlsOptions (`sni`, `alpn`, `insecure`, `fp`). */
function buildTlsFromLink(params: URLSearchParams): TlsOptions | undefined {
  const tls: TlsOptions = {};
  const sni = str(params.get("sni") ?? undefined);
  if (sni) tls.sni = sni;
  const alpn = parseAlpn(params.get("alpn") ?? undefined);
  if (alpn) tls.alpn = alpn;
  const insecure = params.get("insecure");
  if (insecure === "1" || insecure === "true") tls.insecure = true;
  const fp = str(params.get("fp") ?? undefined);
  if (fp) tls.fingerprint = fp;
  return Object.keys(tls).length > 0 ? tls : undefined;
}

function buildTlsFromClash(o: Record<string, unknown>): TlsOptions | undefined {
  const tls: TlsOptions = {};
  const sni = str(o.sni) ?? str(o.servername);
  if (sni) tls.sni = sni;
  if (o["skip-cert-verify"] === true) tls.insecure = true;
  const alpn = parseAlpn(o.alpn);
  if (alpn) tls.alpn = alpn;
  const fp = str(o["client-fingerprint"]);
  if (fp) tls.fingerprint = fp;
  return Object.keys(tls).length > 0 ? tls : undefined;
}

function buildTlsFromSingbox(o: Record<string, unknown>): TlsOptions | undefined {
  if (typeof o.tls !== "object" || o.tls === null) return undefined;
  const s = o.tls as Record<string, unknown>;
  if (s.enabled !== true) return undefined;
  const tls: TlsOptions = {};
  const sni = str(s.server_name);
  if (sni) tls.sni = sni;
  const alpn = parseAlpn(s.alpn);
  if (alpn) tls.alpn = alpn;
  if (s.insecure === true) tls.insecure = true;
  const utls = s.utls;
  if (typeof utls === "object" && utls !== null) {
    const fp = str((utls as Record<string, unknown>).fingerprint);
    if (fp) tls.fingerprint = fp;
  }
  return Object.keys(tls).length > 0 ? tls : undefined;
}

export const hysteria2Codec: Codec = {
  protocol: "hysteria2",

  parseLink(text: string): Hysteria2Proxy | null {
    if (typeof text !== "string") return null;
    const trimmed = text.trim();
    const lower = trimmed.toLowerCase();
    if (!lower.startsWith("hy2://") && !lower.startsWith("hysteria2://")) return null;

    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      return null;
    }

    let password: string | undefined;
    try {
      password = str(decodeURIComponent(url.username));
    } catch {
      password = str(url.username);
    }
    const server = str(url.hostname);
    const port = parsePort(url.port);
    if (!password || !server || port === null) return null;

    const p: Hysteria2Proxy = {
      protocol: "hysteria2",
      name: decodeName(url.hash),
      server,
      port,
      password,
    };
    const obfs = str(url.searchParams.get("obfs") ?? undefined);
    if (obfs && obfs !== "none") p.obfs = obfs;
    const up = parseNonNegInt(url.searchParams.get("upmbps") ?? undefined);
    if (up !== undefined) p.upMbps = up;
    const down = parseNonNegInt(url.searchParams.get("downmbps") ?? undefined);
    if (down !== undefined) p.downMbps = down;
    const tls = buildTlsFromLink(url.searchParams);
    if (tls) p.tls = tls;
    return p;
  },

  emitLink(p): string | null {
    if (p.protocol !== "hysteria2") return null;
    const params = new URLSearchParams();
    if (p.tls?.insecure) params.set("insecure", "1");
    if (p.obfs) params.set("obfs", p.obfs);
    if (p.tls?.sni) params.set("sni", p.tls.sni);
    if (p.tls?.alpn && p.tls.alpn.length > 0) params.set("alpn", p.tls.alpn.join(","));
    if (p.tls?.fingerprint) params.set("fp", p.tls.fingerprint);
    if (p.upMbps !== undefined) params.set("upmbps", String(p.upMbps));
    if (p.downMbps !== undefined) params.set("downmbps", String(p.downMbps));
    const host = p.server.includes(":") ? `[${p.server}]` : p.server;
    const query = params.toString();
    const fragment = p.name ? `#${encodeURIComponent(p.name)}` : "";
    return `hy2://${encodeURIComponent(p.password)}@${host}:${p.port}${query ? `?${query}` : ""}${fragment}`;
  },

  parseClash(obj: unknown): Hysteria2Proxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "hysteria2") return null;
    if (typeof o.server !== "string" || typeof o.password !== "string") return null;
    const port = parsePort(o.port);
    if (port === null) return null;
    const p: Hysteria2Proxy = {
      protocol: "hysteria2",
      name: typeof o.name === "string" ? o.name : "",
      server: o.server,
      port,
      password: o.password,
    };
    const obfs = str(o.obfs);
    if (obfs && obfs !== "none") p.obfs = obfs;
    const up = parseNonNegInt(o.up);
    if (up !== undefined) p.upMbps = up;
    const down = parseNonNegInt(o.down);
    if (down !== undefined) p.downMbps = down;
    const tls = buildTlsFromClash(o);
    if (tls) p.tls = tls;
    return p;
  },

  emitClash(p) {
    if (p.protocol !== "hysteria2") return null;
    const out: Record<string, unknown> = {
      name: p.name,
      type: "hysteria2",
      server: p.server,
      port: p.port,
      password: p.password,
    };
    if (p.obfs) out.obfs = p.obfs;
    if (p.upMbps !== undefined) out.up = p.upMbps;
    if (p.downMbps !== undefined) out.down = p.downMbps;
    if (p.tls?.sni) out.sni = p.tls.sni;
    if (p.tls?.insecure) out["skip-cert-verify"] = true;
    if (p.tls?.alpn && p.tls.alpn.length > 0) out.alpn = p.tls.alpn;
    if (p.tls?.fingerprint) out["client-fingerprint"] = p.tls.fingerprint;
    return out;
  },

  parseSingbox(obj: unknown): Hysteria2Proxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "hysteria2") return null;
    if (typeof o.server !== "string" || typeof o.password !== "string") return null;
    const port = parsePort(o.server_port);
    if (port === null) return null;
    const p: Hysteria2Proxy = {
      protocol: "hysteria2",
      name: typeof o.tag === "string" ? o.tag : "",
      server: o.server,
      port,
      password: o.password,
    };
    const obfsRaw = o.obfs;
    let obfs: string | undefined;
    if (typeof obfsRaw === "string") obfs = str(obfsRaw);
    else if (typeof obfsRaw === "object" && obfsRaw !== null) obfs = str((obfsRaw as Record<string, unknown>).type);
    if (obfs && obfs !== "none") p.obfs = obfs;
    const up = parseNonNegInt(o.up_mbps);
    if (up !== undefined) p.upMbps = up;
    const down = parseNonNegInt(o.down_mbps);
    if (down !== undefined) p.downMbps = down;
    const tls = buildTlsFromSingbox(o);
    if (tls) p.tls = tls;
    return p;
  },

  emitSingbox(p) {
    if (p.protocol !== "hysteria2") return null;
    const out: Record<string, unknown> = {
      type: "hysteria2",
      tag: p.name,
      server: p.server,
      server_port: p.port,
      password: p.password,
    };
    if (p.obfs) out.obfs = p.obfs;
    if (p.upMbps !== undefined) out.up_mbps = p.upMbps;
    if (p.downMbps !== undefined) out.down_mbps = p.downMbps;
    const tls: Record<string, unknown> = { enabled: true };
    if (p.tls?.sni) tls.server_name = p.tls.sni;
    if (p.tls?.alpn && p.tls.alpn.length > 0) tls.alpn = p.tls.alpn;
    if (p.tls?.insecure) tls.insecure = true;
    if (p.tls?.fingerprint) tls.utls = { enabled: true, fingerprint: p.tls.fingerprint };
    out.tls = tls;
    return out;
  },

  credentialKey(p): string {
    if (p.protocol !== "hysteria2") return "";
    return `${p.password}`;
  },
};
