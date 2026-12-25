import type { TlsOptions, TuicProxy } from "../model/proxy";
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

function buildTlsFromLink(params: URLSearchParams): TlsOptions | undefined {
  const tls: TlsOptions = {};
  const sni = str(params.get("sni") ?? undefined);
  if (sni) tls.sni = sni;
  const alpn = parseAlpn(params.get("alpn") ?? undefined);
  if (alpn) tls.alpn = alpn;
  const insecure = params.get("allowInsecure") ?? params.get("insecure");
  if (insecure === "1" || insecure === "true") tls.insecure = true;
  const fp = str(params.get("fp") ?? undefined);
  if (fp) tls.fingerprint = fp;
  return Object.keys(tls).length > 0 ? tls : undefined;
}

function buildTlsFromClash(o: Record<string, unknown>): TlsOptions | undefined {
  const tls: TlsOptions = {};
  const sni = str(o.sni) ?? str(o.servername);
  if (sni) tls.sni = sni;
  const alpn = parseAlpn(o.alpn);
  if (alpn) tls.alpn = alpn;
  if (o["skip-cert-verify"] === true) tls.insecure = true;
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

export const tuicCodec: Codec = {
  protocol: "tuic",

  parseLink(text: string): TuicProxy | null {
    if (typeof text !== "string") return null;
    const trimmed = text.trim();
    if (!trimmed.toLowerCase().startsWith("tuic://")) return null;

    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      return null;
    }

    let userinfo: string;
    try {
      userinfo = decodeURIComponent(url.username) + (url.password ? `:${decodeURIComponent(url.password)}` : "");
    } catch {
      return null;
    }
    const colon = userinfo.indexOf(":");
    if (colon <= 0) return null;
    const uuid = str(userinfo.slice(0, colon));
    const password = str(userinfo.slice(colon + 1));
    const server = str(url.hostname);
    const port = parsePort(url.port);
    if (!uuid || !password || !server || port === null) return null;

    const p: TuicProxy = {
      protocol: "tuic",
      name: decodeName(url.hash),
      server,
      port,
      uuid,
      password,
    };
    const cc = str(url.searchParams.get("congestion_control") ?? undefined) ?? str(url.searchParams.get("congestion_controller") ?? undefined);
    if (cc) p.congestionControl = cc;
    const udp = str(url.searchParams.get("udp_relay_mode") ?? undefined);
    if (udp) p.udpRelayMode = udp;
    const tls = buildTlsFromLink(url.searchParams);
    if (tls) p.tls = tls;
    return p;
  },

  emitLink(p): string | null {
    if (p.protocol !== "tuic") return null;
    const params = new URLSearchParams();
    if (p.congestionControl) params.set("congestion_control", p.congestionControl);
    if (p.udpRelayMode) params.set("udp_relay_mode", p.udpRelayMode);
    if (p.tls?.sni) params.set("sni", p.tls.sni);
    if (p.tls?.alpn && p.tls.alpn.length > 0) params.set("alpn", p.tls.alpn.join(","));
    if (p.tls?.insecure) params.set("allowInsecure", "1");
    if (p.tls?.fingerprint) params.set("fp", p.tls.fingerprint);
    const host = p.server.includes(":") ? `[${p.server}]` : p.server;
    const query = params.toString();
    const fragment = p.name ? `#${encodeURIComponent(p.name)}` : "";
    return `tuic://${encodeURIComponent(p.uuid)}:${encodeURIComponent(p.password)}@${host}:${p.port}${query ? `?${query}` : ""}${fragment}`;
  },

  parseClash(obj: unknown): TuicProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "tuic") return null;
    if (typeof o.server !== "string" || typeof o.uuid !== "string" || typeof o.password !== "string") return null;
    const port = parsePort(o.port);
    if (port === null) return null;
    const p: TuicProxy = {
      protocol: "tuic",
      name: typeof o.name === "string" ? o.name : "",
      server: o.server,
      port,
      uuid: o.uuid,
      password: o.password,
    };
    const cc = str(o["congestion-controller"]);
    if (cc) p.congestionControl = cc;
    const udp = str(o["udp-relay-mode"]);
    if (udp) p.udpRelayMode = udp;
    const tls = buildTlsFromClash(o);
    if (tls) p.tls = tls;
    return p;
  },

  emitClash(p) {
    if (p.protocol !== "tuic") return null;
    const out: Record<string, unknown> = {
      name: p.name,
      type: "tuic",
      server: p.server,
      port: p.port,
      uuid: p.uuid,
      password: p.password,
    };
    if (p.congestionControl) out["congestion-controller"] = p.congestionControl;
    if (p.udpRelayMode) out["udp-relay-mode"] = p.udpRelayMode;
    if (p.tls?.sni) out.sni = p.tls.sni;
    if (p.tls?.alpn && p.tls.alpn.length > 0) out.alpn = p.tls.alpn;
    if (p.tls?.insecure) out["skip-cert-verify"] = true;
    if (p.tls?.fingerprint) out["client-fingerprint"] = p.tls.fingerprint;
    return out;
  },

  parseSingbox(obj: unknown): TuicProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "tuic") return null;
    if (typeof o.server !== "string" || typeof o.uuid !== "string" || typeof o.password !== "string") return null;
    const port = parsePort(o.server_port);
    if (port === null) return null;
    const p: TuicProxy = {
      protocol: "tuic",
      name: typeof o.tag === "string" ? o.tag : "",
      server: o.server,
      port,
      uuid: o.uuid,
      password: o.password,
    };
    const cc = str(o.congestion_control);
    if (cc) p.congestionControl = cc;
    const udp = str(o.udp_relay_mode);
    if (udp) p.udpRelayMode = udp;
    const tls = buildTlsFromSingbox(o);
    if (tls) p.tls = tls;
    return p;
  },

  emitSingbox(p) {
    if (p.protocol !== "tuic") return null;
    const out: Record<string, unknown> = {
      type: "tuic",
      tag: p.name,
      server: p.server,
      server_port: p.port,
      uuid: p.uuid,
      password: p.password,
    };
    if (p.congestionControl) out.congestion_control = p.congestionControl;
    if (p.udpRelayMode) out.udp_relay_mode = p.udpRelayMode;
    const tls: Record<string, unknown> = { enabled: true };
    if (p.tls?.sni) tls.server_name = p.tls.sni;
    if (p.tls?.alpn && p.tls.alpn.length > 0) tls.alpn = p.tls.alpn;
    if (p.tls?.insecure) tls.insecure = true;
    if (p.tls?.fingerprint) tls.utls = { enabled: true, fingerprint: p.tls.fingerprint };
    out.tls = tls;
    return out;
  },

  credentialKey(p): string {
    if (p.protocol !== "tuic") return "";
    return `${p.uuid}:${p.password}`;
  },
};
