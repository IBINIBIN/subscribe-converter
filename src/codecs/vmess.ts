import type { TlsOptions, TransportOptions, VmessProxy } from "../model/proxy";
import type { Codec } from "./types";

/** Padding- and whitespace-tolerant base64 decoder (URL-safe alphabet accepted). */
function decodeBase64Flexible(input: string): string | null {
  const cleaned = input.replace(/[\s\r\n]+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (cleaned.length === 0) return null;
  const padded = cleaned.padEnd(cleaned.length + ((4 - (cleaned.length % 4)) % 4), "=");
  try {
    const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

function encodeBase64(input: string): string {
  return btoa(String.fromCharCode(...new TextEncoder().encode(input)));
}

function parsePort(v: unknown): number | null {
  const n = typeof v === "string" ? Number(v) : v;
  if (typeof n !== "number" || !Number.isInteger(n) || n <= 0 || n > 65535) return null;
  return n;
}

/** Non-empty string or undefined. */
function str(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

/** Parse an alterId-like value (`aid`, `alterId`, `alter_id`); defaults to 0. */
function parseAlterId(v: unknown): number {
  const n = typeof v === "string" ? Number(v) : v;
  return typeof n === "number" && Number.isInteger(n) && n >= 0 ? n : 0;
}

/** Normalize a vmess `net` value to a transport type; `tcp` → undefined (no transport field). */
function normalizeNet(net: unknown): TransportOptions["type"] | undefined {
  switch (net) {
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

/** Map an already-normalized transport type back to a vmess `net` value. */
function netOf(transport: TransportOptions | undefined): string {
  return transport?.type ?? "tcp";
}

function buildTransport(link: Record<string, unknown>): TransportOptions | undefined {
  const type = normalizeNet(link.net);
  if (!type) return undefined;
  const host = str(link.host);
  const path = str(link.path);
  const transport: TransportOptions = { type };
  if (type === "grpc") {
    const serviceName = str(link.path) ?? str(link.serviceName);
    if (serviceName) transport.serviceName = serviceName;
  } else if (path) {
    transport.path = path;
  }
  if (host) transport.host = host;
  return transport;
}

function buildTlsLink(link: Record<string, unknown>): TlsOptions | undefined {
  if (link.tls !== "tls") return undefined;
  const tls: TlsOptions = {};
  const sni = str(link.sni);
  if (sni) tls.sni = sni;
  const alpn = str(link.alpn);
  if (alpn) tls.alpn = alpn.split(",").map((a) => a.trim()).filter(Boolean);
  if (link.allowInsecure === true || link.allowInsecure === "1") tls.insecure = true;
  return tls;
}

function buildTransportFromClash(o: Record<string, unknown>): TransportOptions | undefined {
  const network = str(o.network);
  const type = normalizeNet(network);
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

function buildClashTransport(p: VmessProxy): Record<string, unknown> {
  const t = p.transport;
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

function buildTlsFromClash(o: Record<string, unknown>): TlsOptions | undefined {
  if (o.tls !== true) return undefined;
  const tls: TlsOptions = {};
  const sni = str(o.servername) ?? str(o.sni);
  if (sni) tls.sni = sni;
  const alpn = o.alpn;
  if (Array.isArray(alpn)) {
    const list = alpn.filter((x): x is string => typeof x === "string" && x.length > 0);
    if (list.length > 0) tls.alpn = list;
  }
  if (o["skip-cert-verify"] === true) tls.insecure = true;
  if (typeof o["client-fingerprint"] === "string" && o["client-fingerprint"].length > 0) {
    tls.fingerprint = o["client-fingerprint"];
  }
  return tls;
}

function buildTlsFromSingbox(o: Record<string, unknown>): TlsOptions | undefined {
  if (typeof o.tls !== "object" || o.tls === null) return undefined;
  const s = o.tls as Record<string, unknown>;
  if (s.enabled !== true) return undefined;
  const tls: TlsOptions = {};
  const sni = str(s.server_name);
  if (sni) tls.sni = sni;
  if (Array.isArray(s.alpn)) {
    const list = s.alpn.filter((x): x is string => typeof x === "string" && x.length > 0);
    if (list.length > 0) tls.alpn = list;
  }
  if (s.insecure === true) tls.insecure = true;
  const utls = s.utls;
  if (typeof utls === "object" && utls !== null) {
    const fp = str((utls as Record<string, unknown>).fingerprint);
    if (fp) tls.fingerprint = fp;
  }
  return tls;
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

export const vmessCodec: Codec = {
  protocol: "vmess",

  parseLink(text: string): VmessProxy | null {
    if (typeof text !== "string") return null;
    const trimmed = text.trim();
    if (!trimmed.toLowerCase().startsWith("vmess://")) return null;

    const rest = trimmed.slice("vmess://".length).trim();
    if (rest.length === 0) return null;

    // Accept the base64 payload with any trailing whitespace/newlines.
    let decoded = decodeBase64Flexible(rest);
    if (!decoded) return null;

    let link: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(decoded.trim());
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
      link = parsed as Record<string, unknown>;
    } catch {
      return null;
    }

    const server = str(link.add);
    const uuid = str(link.id);
    const port = parsePort(link.port);
    if (!server || !uuid || port === null) return null;

    const p: VmessProxy = {
      protocol: "vmess",
      name: typeof link.ps === "string" ? link.ps : "",
      server,
      port,
      uuid,
      alterId: parseAlterId(link.aid),
    };
    const cipher = str(link.scy);
    if (cipher) p.cipher = cipher;
    const transport = buildTransport(link);
    if (transport) p.transport = transport;
    const tls = buildTlsLink(link);
    if (tls) p.tls = tls;
    return p;
  },

  emitLink(p): string | null {
    if (p.protocol !== "vmess") return null;
    const transport = p.transport;
    const net = netOf(transport);
    const json: Record<string, unknown> = {
      v: "2",
      ps: p.name,
      add: p.server,
      port: String(p.port),
      id: p.uuid,
      aid: String(p.alterId ?? 0),
      scy: p.cipher ?? "auto",
      net,
      type: "none",
      host: transport?.host ?? "",
      path: net === "grpc" ? (transport?.serviceName ?? "") : (transport?.path ?? ""),
      tls: p.tls ? "tls" : "",
      sni: p.tls?.sni ?? "",
    };
    if (p.tls?.alpn && p.tls.alpn.length > 0) json.alpn = p.tls.alpn.join(",");
    return `vmess://${encodeBase64(JSON.stringify(json))}`;
  },

  parseClash(obj: unknown): VmessProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "vmess") return null;
    if (typeof o.server !== "string" || typeof o.uuid !== "string") return null;
    const port = parsePort(o.port);
    if (port === null) return null;
    const p: VmessProxy = {
      protocol: "vmess",
      name: typeof o.name === "string" ? o.name : "",
      server: o.server,
      port,
      uuid: o.uuid,
      alterId: parseAlterId(o.alterId),
      cipher: typeof o.cipher === "string" && o.cipher.length > 0 ? o.cipher : "auto",
    };
    const transport = buildTransportFromClash(o);
    if (transport) p.transport = transport;
    const tls = buildTlsFromClash(o);
    if (tls) p.tls = tls;
    return p;
  },

  emitClash(p) {
    if (p.protocol !== "vmess") return null;
    const out: Record<string, unknown> = {
      name: p.name,
      type: "vmess",
      server: p.server,
      port: p.port,
      uuid: p.uuid,
      alterId: p.alterId ?? 0,
      cipher: p.cipher ?? "auto",
    };
    if (p.tls) {
      out.tls = true;
      if (p.tls.sni) out.servername = p.tls.sni;
    }
    return Object.assign(out, buildClashTransport(p));
  },

  parseSingbox(obj: unknown): VmessProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "vmess") return null;
    if (typeof o.server !== "string" || typeof o.uuid !== "string") return null;
    const port = parsePort(o.server_port);
    if (port === null) return null;
    const p: VmessProxy = {
      protocol: "vmess",
      name: typeof o.tag === "string" ? o.tag : "",
      server: o.server,
      port,
      uuid: o.uuid,
      alterId: parseAlterId(o.alter_id),
      cipher: typeof o.security === "string" && o.security.length > 0 ? o.security : "auto",
    };
    const transport = buildTransportFromSingbox(o);
    if (transport) p.transport = transport;
    const tls = buildTlsFromSingbox(o);
    if (tls) p.tls = tls;
    return p;
  },

  emitSingbox(p) {
    if (p.protocol !== "vmess") return null;
    const out: Record<string, unknown> = {
      type: "vmess",
      tag: p.name,
      server: p.server,
      server_port: p.port,
      uuid: p.uuid,
      alter_id: p.alterId ?? 0,
      security: p.cipher ?? "auto",
    };
    if (p.tls) {
      const tls: Record<string, unknown> = { enabled: true };
      if (p.tls.sni) tls.server_name = p.tls.sni;
      if (p.tls.alpn && p.tls.alpn.length > 0) tls.alpn = p.tls.alpn;
      if (p.tls.insecure) tls.insecure = true;
      if (p.tls.fingerprint) tls.utls = { enabled: true, fingerprint: p.tls.fingerprint };
      out.tls = tls;
    }
    if (p.transport) {
      const t = p.transport;
      const transport: Record<string, unknown> = { type: t.type };
      if (t.type === "grpc") {
        if (t.serviceName) transport.service_name = t.serviceName;
      } else if (t.path) {
        transport.path = t.path;
      }
      if (t.host) transport.host = t.host;
      out.transport = transport;
    }
    return out;
  },

  credentialKey(p): string {
    if (p.protocol !== "vmess") return "";
    return `${p.uuid}`;
  },
};
