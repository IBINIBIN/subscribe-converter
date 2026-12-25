import type { TlsOptions, TransportOptions, TrojanProxy } from "../model/proxy";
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

/** Normalize a transport value; `tcp` (or absent/unrecognized) → undefined. */
function normalizeNet(v: unknown): TransportOptions["type"] | undefined {
  switch (v) {
    case "ws":
      return "ws";
    case "grpc":
      return "grpc";
    case "h2":
      return "h2";
    case "http":
      return "http";
    default:
      return undefined;
  }
}

function buildTransportFromLink(params: URLSearchParams): TransportOptions | undefined {
  const type = normalizeNet(params.get("type") ?? undefined);
  if (!type) return undefined;
  const transport: TransportOptions = { type };
  if (type === "grpc") {
    const serviceName = str(params.get("serviceName") ?? undefined) ?? str(params.get("path") ?? undefined);
    if (serviceName) transport.serviceName = serviceName;
  } else {
    const path = str(params.get("path") ?? undefined);
    if (path) transport.path = path;
  }
  const host = str(params.get("host") ?? undefined);
  if (host) transport.host = host;
  return transport;
}

function buildTransportFromClash(o: Record<string, unknown>): TransportOptions | undefined {
  const type = normalizeNet(o.network);
  if (!type) return undefined;
  const transport: TransportOptions = { type };
  if (type === "ws") {
    const ws = o["ws-opts"];
    if (typeof ws === "object" && ws !== null) {
      const w = ws as Record<string, unknown>;
      const path = str(w.path);
      if (path) transport.path = path;
      const headers = w.headers;
      if (typeof headers === "object" && headers !== null) {
        const host = str((headers as Record<string, unknown>).Host) ?? str((headers as Record<string, unknown>).host);
        if (host) transport.host = host;
      }
    }
  } else if (type === "grpc") {
    const grpc = o["grpc-opts"];
    if (typeof grpc === "object" && grpc !== null) {
      const serviceName = str((grpc as Record<string, unknown>)["grpc-service-name"]);
      if (serviceName) transport.serviceName = serviceName;
    }
  } else {
    const http = o["http-opts"];
    if (typeof http === "object" && http !== null) {
      const h = http as Record<string, unknown>;
      const path = Array.isArray(h.path) ? h.path.find((x) => typeof x === "string") : h.path;
      if (typeof path === "string" && path.length > 0) transport.path = path;
      const headers = h.headers;
      if (typeof headers === "object" && headers !== null) {
        const hostRaw = (headers as Record<string, unknown>).Host ?? (headers as Record<string, unknown>).host;
        const host = Array.isArray(hostRaw) ? hostRaw.find((x) => typeof x === "string") : hostRaw;
        if (typeof host === "string" && host.length > 0) transport.host = host;
      }
    }
  }
  return transport;
}

function buildTransportFromSingbox(o: Record<string, unknown>): TransportOptions | undefined {
  if (typeof o.transport !== "object" || o.transport === null) return undefined;
  const t = o.transport as Record<string, unknown>;
  const type = normalizeNet(t.type);
  if (!type) return undefined;
  const transport: TransportOptions = { type };
  if (type === "grpc") {
    const serviceName = str(t.service_name);
    if (serviceName) transport.serviceName = serviceName;
  } else {
    const path = str(t.path);
    if (path) transport.path = path;
  }
  const host = str(t.host);
  if (host) transport.host = host;
  return transport;
}

function buildClashTransport(t: TransportOptions | undefined): Record<string, unknown> {
  if (!t) return {};
  const out: Record<string, unknown> = { network: t.type };
  if (t.type === "ws") {
    const ws: Record<string, unknown> = {};
    if (t.path) ws.path = t.path;
    if (t.host) ws.headers = { Host: t.host };
    if (Object.keys(ws).length > 0) out["ws-opts"] = ws;
  } else if (t.type === "grpc") {
    if (t.serviceName) out["grpc-opts"] = { "grpc-service-name": t.serviceName };
  } else if (t.type === "h2" || t.type === "http") {
    const http: Record<string, unknown> = {};
    if (t.path) http.path = [t.path];
    if (t.host) http.headers = { Host: [t.host] };
    if (Object.keys(http).length > 0) out["http-opts"] = http;
  }
  return out;
}

function buildSingboxTransport(t: TransportOptions): Record<string, unknown> {
  const transport: Record<string, unknown> = { type: t.type };
  if (t.type === "grpc") {
    if (t.serviceName) transport.service_name = t.serviceName;
  } else if (t.path) {
    transport.path = t.path;
  }
  if (t.host) transport.host = t.host;
  return transport;
}

function buildTlsFromLink(params: URLSearchParams): TlsOptions | undefined {
  const tls: TlsOptions = {};
  const sni = str(params.get("sni") ?? undefined);
  if (sni) tls.sni = sni;
  const alpnRaw = str(params.get("alpn") ?? undefined);
  if (alpnRaw) {
    const alpn = alpnRaw.split(",").map((a) => a.trim()).filter(Boolean);
    if (alpn.length > 0) tls.alpn = alpn;
  }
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
  if (o["skip-cert-verify"] === true) tls.insecure = true;
  const alpn = o.alpn;
  if (Array.isArray(alpn)) {
    const list = alpn.filter((x): x is string => typeof x === "string" && x.length > 0);
    if (list.length > 0) tls.alpn = list;
  }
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
  const alpn = s.alpn;
  if (Array.isArray(alpn)) {
    const list = alpn.filter((x): x is string => typeof x === "string" && x.length > 0);
    if (list.length > 0) tls.alpn = list;
  }
  if (s.insecure === true) tls.insecure = true;
  const utls = s.utls;
  if (typeof utls === "object" && utls !== null) {
    const fp = str((utls as Record<string, unknown>).fingerprint);
    if (fp) tls.fingerprint = fp;
  }
  return Object.keys(tls).length > 0 ? tls : undefined;
}

export const trojanCodec: Codec = {
  protocol: "trojan",

  parseLink(text: string): TrojanProxy | null {
    if (typeof text !== "string") return null;
    const trimmed = text.trim();
    if (!trimmed.toLowerCase().startsWith("trojan://")) return null;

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

    const p: TrojanProxy = {
      protocol: "trojan",
      name: decodeName(url.hash),
      server,
      port,
      password,
    };
    const tls = buildTlsFromLink(url.searchParams);
    if (tls) p.tls = tls;
    const transport = buildTransportFromLink(url.searchParams);
    if (transport) p.transport = transport;
    return p;
  },

  emitLink(p): string | null {
    if (p.protocol !== "trojan") return null;
    const params = new URLSearchParams();
    if (p.tls?.sni) params.set("sni", p.tls.sni);
    if (p.tls?.alpn && p.tls.alpn.length > 0) params.set("alpn", p.tls.alpn.join(","));
    if (p.tls?.insecure) params.set("allowInsecure", "1");
    if (p.tls?.fingerprint) params.set("fp", p.tls.fingerprint);
    const t = p.transport;
    if (t) {
      params.set("type", t.type);
      if (t.type === "grpc") {
        if (t.serviceName) params.set("serviceName", t.serviceName);
      } else if (t.path) {
        params.set("path", t.path);
      }
      if (t.host) params.set("host", t.host);
    }
    const host = p.server.includes(":") ? `[${p.server}]` : p.server;
    const query = params.toString();
    const fragment = p.name ? `#${encodeURIComponent(p.name)}` : "";
    return `trojan://${encodeURIComponent(p.password)}@${host}:${p.port}${query ? `?${query}` : ""}${fragment}`;
  },

  parseClash(obj: unknown): TrojanProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "trojan") return null;
    if (typeof o.server !== "string" || typeof o.password !== "string") return null;
    const port = parsePort(o.port);
    if (port === null) return null;
    const p: TrojanProxy = {
      protocol: "trojan",
      name: typeof o.name === "string" ? o.name : "",
      server: o.server,
      port,
      password: o.password,
    };
    const tls = buildTlsFromClash(o);
    if (tls) p.tls = tls;
    const transport = buildTransportFromClash(o);
    if (transport) p.transport = transport;
    return p;
  },

  emitClash(p) {
    if (p.protocol !== "trojan") return null;
    const out: Record<string, unknown> = {
      name: p.name,
      type: "trojan",
      server: p.server,
      port: p.port,
      password: p.password,
    };
    if (p.tls?.sni) out.sni = p.tls.sni;
    if (p.tls?.insecure) out["skip-cert-verify"] = true;
    if (p.tls?.alpn && p.tls.alpn.length > 0) out.alpn = p.tls.alpn;
    if (p.tls?.fingerprint) out["client-fingerprint"] = p.tls.fingerprint;
    return Object.assign(out, buildClashTransport(p.transport));
  },

  parseSingbox(obj: unknown): TrojanProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "trojan") return null;
    if (typeof o.server !== "string" || typeof o.password !== "string") return null;
    const port = parsePort(o.server_port);
    if (port === null) return null;
    const p: TrojanProxy = {
      protocol: "trojan",
      name: typeof o.tag === "string" ? o.tag : "",
      server: o.server,
      port,
      password: o.password,
    };
    const tls = buildTlsFromSingbox(o);
    if (tls) p.tls = tls;
    const transport = buildTransportFromSingbox(o);
    if (transport) p.transport = transport;
    return p;
  },

  emitSingbox(p) {
    if (p.protocol !== "trojan") return null;
    const out: Record<string, unknown> = {
      type: "trojan",
      tag: p.name,
      server: p.server,
      server_port: p.port,
      password: p.password,
    };
    const tls: Record<string, unknown> = { enabled: true };
    if (p.tls?.sni) tls.server_name = p.tls.sni;
    if (p.tls?.alpn && p.tls.alpn.length > 0) tls.alpn = p.tls.alpn;
    if (p.tls?.insecure) tls.insecure = true;
    if (p.tls?.fingerprint) tls.utls = { enabled: true, fingerprint: p.tls.fingerprint };
    out.tls = tls;
    if (p.transport) out.transport = buildSingboxTransport(p.transport);
    return out;
  },

  credentialKey(p): string {
    if (p.protocol !== "trojan") return "";
    return `${p.password}`;
  },
};
