import type { SsProxy } from "../model/proxy";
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

/** Decode the `method:password` userinfo (base64 by default, plain-text tolerated). */
function decodeUserinfo(raw: string): { method: string; password: string } | null {
  const trySplit = (s: string) => {
    const i = s.indexOf(":");
    if (i <= 0) return null;
    return { method: s.slice(0, i), password: s.slice(i + 1) };
  };

  let decoded: string | null = null;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    decoded = raw;
  }
  if (decoded && decoded.includes(":")) return trySplit(decoded);

  const b64 = decodeBase64Flexible(raw);
  if (b64 && b64.includes(":")) return trySplit(b64);
  return null;
}

function parsePort(v: unknown): number | null {
  const n = typeof v === "string" ? Number(v) : v;
  if (typeof n !== "number" || !Number.isInteger(n) || n <= 0 || n > 65535) return null;
  return n;
}

export const ssCodec: Codec = {
  protocol: "ss",

  parseLink(text: string): SsProxy | null {
    if (typeof text !== "string") return null;
    const trimmed = text.trim();
    if (!trimmed.toLowerCase().startsWith("ss://")) return null;

    const rest = trimmed.slice("ss://".length);
    if (rest.length === 0) return null;

    let name = "";
    const hashIdx = rest.indexOf("#");
    let body = rest;
    if (hashIdx >= 0) {
      body = rest.slice(0, hashIdx);
      const rawName = rest.slice(hashIdx + 1);
      try {
        name = decodeURIComponent(rawName);
      } catch {
        name = rawName;
      }
    }

    // Strip any query string.
    const qIdx = body.indexOf("?");
    if (qIdx >= 0) body = body.slice(0, qIdx);
    if (body.length === 0) return null;

    let userinfo: string;
    let hostport: string;
    const atIdx = body.lastIndexOf("@");
    if (atIdx >= 0) {
      // SIP002: BASE64(method:password)@host:port
      userinfo = body.slice(0, atIdx);
      hostport = body.slice(atIdx + 1);
    } else {
      // Legacy: BASE64(method:password@host:port)
      const entire = decodeBase64Flexible(body);
      if (!entire) return null;
      const innerAt = entire.lastIndexOf("@");
      if (innerAt < 0) return null;
      userinfo = entire.slice(0, innerAt);
      hostport = entire.slice(innerAt + 1);
    }

    const creds = decodeUserinfo(userinfo);
    if (!creds) return null;

    let server: string;
    let portStr: string;
    if (hostport.startsWith("[")) {
      // IPv6 literal: [::1]:8388
      const close = hostport.indexOf("]");
      if (close < 0) return null;
      server = hostport.slice(1, close);
      const tail = hostport.slice(close + 1);
      if (!tail.startsWith(":")) return null;
      portStr = tail.slice(1);
    } else {
      const colon = hostport.lastIndexOf(":");
      if (colon <= 0) return null;
      server = hostport.slice(0, colon);
      portStr = hostport.slice(colon + 1);
    }
    if (!server) return null;

    const port = parsePort(portStr);
    if (port === null) return null;

    return {
      protocol: "ss",
      name,
      server,
      port,
      method: creds.method,
      password: creds.password,
    };
  },

  emitLink(p): string | null {
    if (p.protocol !== "ss") return null;
    const userinfo = encodeBase64(`${p.method}:${p.password}`);
    const host = p.server.includes(":") ? `[${p.server}]` : p.server;
    const fragment = p.name ? `#${encodeURIComponent(p.name)}` : "";
    return `ss://${userinfo}@${host}:${p.port}${fragment}`;
  },

  parseClash(obj: unknown): SsProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "ss") return null;
    if (typeof o.server !== "string" || typeof o.cipher !== "string" || typeof o.password !== "string") return null;
    const port = parsePort(o.port);
    if (port === null) return null;
    return {
      protocol: "ss",
      name: typeof o.name === "string" ? o.name : "",
      server: o.server,
      port,
      method: o.cipher,
      password: o.password,
    };
  },

  emitClash(p) {
    if (p.protocol !== "ss") return null;
    return {
      name: p.name,
      type: "ss",
      server: p.server,
      port: p.port,
      cipher: p.method,
      password: p.password,
    };
  },

  parseSingbox(obj: unknown): SsProxy | null {
    if (typeof obj !== "object" || obj === null) return null;
    const o = obj as Record<string, unknown>;
    if (o.type !== "shadowsocks") return null;
    if (typeof o.server !== "string" || typeof o.method !== "string" || typeof o.password !== "string") return null;
    const port = parsePort(o.server_port);
    if (port === null) return null;
    return {
      protocol: "ss",
      name: typeof o.tag === "string" ? o.tag : "",
      server: o.server,
      port,
      method: o.method,
      password: o.password,
    };
  },

  emitSingbox(p) {
    if (p.protocol !== "ss") return null;
    return {
      type: "shadowsocks",
      tag: p.name,
      server: p.server,
      server_port: p.port,
      method: p.method,
      password: p.password,
    };
  },

  credentialKey(p): string {
    if (p.protocol !== "ss") return "";
    return `${p.method}:${p.password}`;
  },
};
