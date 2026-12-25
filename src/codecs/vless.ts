import type { TlsOptions, TransportOptions, VlessProxy } from "../model/proxy";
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

/** Normalize a vless transport value to a transport type; `tcp` (or absent) → undefined. */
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

function buildTransportFromLink(params: URLSearchParams): TransportOptions | undefined {
  const type = normalizeNet(params.get("type") ?? undefined);
  if (!type) return undefined;
  const transport: TransportOptions = { type };
  const host = str(params.get("host") ?? undefined);
  if (type === "grpc") {
    const serviceName = str(params.get("serviceName") ?? undefined) ?? str(params.get("path") ?? undefined);
    if (serviceName) transport.serviceName = serviceName;
  } else {
    const path = str(params.get("path") ?? undefined);
    if (path) transport.path = path;
  }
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

/** Assemble `TlsOptions` from a link's query params (`security`, `sni`, `fp`, `pbk`, `sid`, `alpn`). */
function buildTlsFromLink(params: URLSearchParams): TlsOptions | undefined {
  const security = params.get("security");
  const pbk = str(params.get("pbk") ?? undefined);
  const isReality = security === "reality";
  const isTls = security === "tls";
  if (!isReality && !isTls && !pbk) return undefined;
  const tls: TlsOptions = {};
  const sni = str(params.get("sni") ?? undefined);
  if (sni) tls.sni = sni;
  const alpn = parseAlpn(params.get("alpn") ?? undefined);
  if (alpn) tls.alpn = alpn;
  const fp = str(params.get("fp") ?? undefined);
  if (fp) tls.fingerprint = fp;
  if (isReality && pbk) {
    const sid = str(params.get("sid") ?? undefined);
    tls.reality = sid ? { publicKey: pbk, shortId: sid } : { publicKey: pbk };
  }
  return Object.keys(tls).length > 0 ? tls : undefined;
}

function buildTlsFromClash(o: Record<string, unknown>): TlsOptions | undefined {
  if (o.tls !== true) return undefined;
  const tls: TlsOptions = {};
  const sni = str(o.servername) ?? str(o.sni);
  if (sni) tls.sni = sni;
  const alpn = parseAlpn(o.alpn);
  if (alpn) tls.alpn = alpn;
  if (o["skip-cert-verify"] === true) tls.insecure = true;
  if (typeof o["client-fingerprint"] === "string" && o["client-fingerprint"].length > 0) {
    tls.fingerprint = o["client-fingerprint"];
  }
  const r = o["reality-opts"];
  if (typeof r === "object" && r !== null) {
    const pub = str((r as Record<string, unknown>)["public-key"]);
    if (pub) {
      const sid = str((r as Record<string, unknown>)["short-id"]);
      tls.reality = sid ? { publicKey: pub, shortId: sid } : { publicKey: pub };
    }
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
  const alpn = parseAlpn(s.alpn);
  if (alpn) tls.alpn = alpn;
  if (s.insecure === true) tls.insecure = true;
  const utls = s.utls;
  if (typeof utls === "object" && utls !== null) {
    const fp = str((utls as Record<string, unknown>).fingerprint);
    if (fp) tls.fingerprint = fp;
  }
  const reality = s.reality;
  if (typeof reality === "object" && reality !== null) {
    const r = reality as Record<string, unknown>;
    const pub = str(r.public_key);
    if (pub) {
      const sid = str(r.short_id);
      tls.reality = sid ? { publicKey: pub, shortId: sid } : { publicKey: pub };
    }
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

function buildSingboxTls(tls: TlsOptions): Record<string, unknown> {
  const out: Record<string, unknown> = { enabled: true };
  if (tls.sni) out.server_name = tls.sni;
  if (tls.alpn && tls.alpn.length > 0) out.alpn = tls.alpn;
  if (tls.insecure) out.insecure = true;
  if (tls.fingerprint) out.utls = { enabled: true, fingerprint: tls.fingerprint };
  if (tls.reality) {
    const reality: Record<string, unknown> = { enabled: true, public_key: tls.reality.publicKey };
    if (tls.reality.shortId) reality.short_id = tls.reality.shortId;
    out.reality = reality;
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

export const vlessCodec: Codec = {
  protocol: "vless",

  parseLink(text: string): VlessProxy | null {
    if (typeof text !== "string") return null;
    const trimmed = text.trim();
    if (!trimmed.toLowerCase().startsWith("vless://")) return null;

    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      return null;
    }

    const uuid = str(decodeURIComponent(url.username));
    const server = str(url.hostname);
    const port = parsePort(url.port);
    if (!uuid || !server || port === null) return null;

    let name = "";
    if (url.hash.length > 1) {
      const rawName = url.hash.slice(1);
      try {
        name = decodeURIComponent(rawName);
      } catch {
        name = rawName;
      }
    }

    const p: VlessProxy = {
      protocol: "vless",
      name,
      server,
      port,
      uuid,
    };
    const flow = str(url.searchParams.get("flow") ?? undefined);
    if (flow) p.flow = flow;
    const tls = buildTlsFromLink(url.searchParams);
    if (tls) p.tls = tls;
    const transport = buildTransportFromLink(url.searchParams);
    if (transport) p.transport = transport;
    return p;
  },

  emitLink(p): string | null {
    if (p.protocol !== "vless") return null;
    const params = new URLSearchParams();
    if (p.flow) params.set("flow", p.flow);
    const tls = p.tls;
    if (tls?.reality) {
      params.set("security", "reality");
      params.set("pbk", tls.reality.publicKey);
      if (tls.reality.shortId) params.set("sid", tls.reality.shortId);
    } else if (tls) {
      params.set("security", "tls");
    }
    if (tls?.sni) params.set("sni", tls.sni);
    if (tls?.fingerprint) params.set("fp", tls.fingerprint);
    if (tls?.alpn && tls.alpn.length > 0) params.set("alpn", tls.alpn.join(","));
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
    return `vless://${encodeURIComponent(p.uuid)}@${host}:${p.port}${query ? `?${query}` : ""}${fragment}`;
  },

  parseClash(obj: unknown): VlessProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "vless") return null;
    if (typeof o.server !== "string" || typeof o.uuid !== "string") return null;
    const port = parsePort(o.port);
    if (port === null) return null;
    const p: VlessProxy = {
      protocol: "vless",
      name: typeof o.name === "string" ? o.name : "",
      server: o.server,
      port,
      uuid: o.uuid,
    };
    const flow = str(o.flow);
    if (flow) p.flow = flow;
    const tls = buildTlsFromClash(o);
    if (tls) p.tls = tls;
    const transport = buildTransportFromClash(o);
    if (transport) p.transport = transport;
    return p;
  },

  emitClash(p) {
    if (p.protocol !== "vless") return null;
    const out: Record<string, unknown> = {
      name: p.name,
      type: "vless",
      server: p.server,
      port: p.port,
      uuid: p.uuid,
    };
    if (p.flow) out.flow = p.flow;
    if (p.tls) {
      out.tls = true;
      if (p.tls.sni) out.servername = p.tls.sni;
      if (p.tls.alpn && p.tls.alpn.length > 0) out.alpn = p.tls.alpn;
      if (p.tls.insecure) out["skip-cert-verify"] = true;
      if (p.tls.fingerprint) out["client-fingerprint"] = p.tls.fingerprint;
      if (p.tls.reality) {
        const reality: Record<string, unknown> = { "public-key": p.tls.reality.publicKey };
        if (p.tls.reality.shortId) reality["short-id"] = p.tls.reality.shortId;
        out["reality-opts"] = reality;
      }
    }
    return Object.assign(out, buildClashTransport(p.transport));
  },

  parseSingbox(obj: unknown): VlessProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "vless") return null;
    if (typeof o.server !== "string" || typeof o.uuid !== "string") return null;
    const port = parsePort(o.server_port);
    if (port === null) return null;
    const p: VlessProxy = {
      protocol: "vless",
      name: typeof o.tag === "string" ? o.tag : "",
      server: o.server,
      port,
      uuid: o.uuid,
    };
    const flow = str(o.flow);
    if (flow) p.flow = flow;
    const tls = buildTlsFromSingbox(o);
    if (tls) p.tls = tls;
    const transport = buildTransportFromSingbox(o);
    if (transport) p.transport = transport;
    return p;
  },

  emitSingbox(p) {
    if (p.protocol !== "vless") return null;
    const out: Record<string, unknown> = {
      type: "vless",
      tag: p.name,
      server: p.server,
      server_port: p.port,
      uuid: p.uuid,
    };
    if (p.flow) out.flow = p.flow;
    if (p.tls) out.tls = buildSingboxTls(p.tls);
    if (p.transport) out.transport = buildSingboxTransport(p.transport);
    return out;
  },

  credentialKey(p): string {
    if (p.protocol !== "vless") return "";
    return `${p.uuid}`;
  },
};
