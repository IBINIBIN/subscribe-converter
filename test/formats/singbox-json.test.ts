import { describe, it, expect } from "vitest";
import "../../src/codecs"; // ensure registrations loaded
import type { Proxy } from "../../src/model/proxy";
import { HttpError } from "../../src/lib/errors";
import { Warnings } from "../../src/lib/warn";
import { parseSingboxJson, emitSingboxJson } from "../../src/formats/singbox-json";

const TWO_OUTBOUND_SINGBOX_JSON = JSON.stringify({
  outbounds: [
    {
      type: "selector",
      tag: "proxy",
      outbounds: ["HK-SS", "US-VMess"],
    },
    {
      type: "shadowsocks",
      tag: "HK-SS",
      server: "1.2.3.4",
      server_port: 8388,
      method: "aes-256-gcm",
      password: "pw",
    },
    {
      type: "vmess",
      tag: "US-VMess",
      server: "5.6.7.8",
      server_port: 443,
      uuid: "11111111-1111-1111-1111-111111111111",
      alter_id: 0,
      security: "auto",
      tls: { enabled: true, server_name: "example.com" },
      transport: { type: "ws", path: "/ws", host: "example.com" },
    },
    { type: "direct", tag: "direct" },
  ],
});

const PROXIES: Proxy[] = [
  {
    protocol: "ss",
    name: "HK-SS",
    server: "1.2.3.4",
    port: 8388,
    method: "aes-256-gcm",
    password: "pw",
  },
  {
    protocol: "vmess",
    name: "US-VMess",
    server: "5.6.7.8",
    port: 443,
    uuid: "11111111-1111-1111-1111-111111111111",
    alterId: 0,
    cipher: "auto",
    tls: { sni: "example.com" },
    transport: { type: "ws", path: "/ws", host: "example.com" },
  },
];

interface SingboxDoc {
  outbounds: Array<Record<string, unknown>>;
  route: { rules: Array<Record<string, unknown>>; final: string };
}

describe("parseSingboxJson", () => {
  it("parses a 2-outbound sing-box json (ss + vmess) into Proxy[], skipping server-only types", () => {
    const out = parseSingboxJson(TWO_OUTBOUND_SINGBOX_JSON);
    expect(out).toHaveLength(2);
    expect(out[0]).toMatchObject({
      protocol: "ss",
      name: "HK-SS",
      server: "1.2.3.4",
      port: 8388,
      method: "aes-256-gcm",
      password: "pw",
    });
    expect(out[1]).toMatchObject({
      protocol: "vmess",
      name: "US-VMess",
      server: "5.6.7.8",
      port: 443,
      uuid: "11111111-1111-1111-1111-111111111111",
    });
  });

  it("skips unknown types, server-only types, and null codec results", () => {
    const body = JSON.stringify({
      outbounds: [
        { type: "shadowsocks", tag: "HK-SS", server: "1.2.3.4", server_port: 8388, method: "aes-256-gcm", password: "pw" },
        { type: "wireguard", tag: "WG", server: "9.9.9.9", server_port: 51820 },
        { type: "shadowsocks", tag: "BROKEN" },
        { type: "block", tag: "block" },
        { type: "dns", tag: "dns-out" },
        { type: "urltest", tag: "auto", outbounds: ["HK-SS"] },
        { type: "vmess", tag: "VM", server: "5.6.7.8", server_port: 443, uuid: "11111111-1111-1111-1111-111111111111" },
      ],
    });
    const out = parseSingboxJson(body);
    expect(out.map((p) => p.name)).toEqual(["HK-SS", "VM"]);
  });

  it("records unsupported-node warnings for unsupported/unknown outbound types but not for server-only types", () => {
    const body = JSON.stringify({
      outbounds: [
        { type: "shadowsocks", tag: "HK-SS", server: "1.2.3.4", server_port: 8388, method: "aes-256-gcm", password: "pw" },
        { type: "wireguard", tag: "WG", server: "9.9.9.9", server_port: 51820 },
        { type: "shadowsocks", tag: "BROKEN" },
        { type: "selector", tag: "proxy", outbounds: ["HK-SS"] },
        { type: "direct", tag: "direct" },
        { type: "block", tag: "block" },
        { type: "dns", tag: "dns-out" },
        { type: "urltest", tag: "auto", outbounds: ["HK-SS"] },
      ],
    });
    const w = new Warnings();
    const out = parseSingboxJson(body, w);
    expect(out.map((p) => p.name)).toEqual(["HK-SS"]);
    // wireguard (unsupported) + broken shadowsocks (codec null) → 2; server-only types silent.
    expect(w.list.filter((x) => x.code === "unsupported-node")).toHaveLength(2);
    expect(w.headerValue()).toBe("unsupported-node=2");
  });

  it("does not record warnings for a fully supported singbox json (server-only types silent)", () => {
    const w = new Warnings();
    parseSingboxJson(TWO_OUTBOUND_SINGBOX_JSON, w);
    expect(w.count()).toBe(0);
  });

  it("returns [] without throwing on garbage, non-object roots, and missing outbounds", () => {
    expect(() => parseSingboxJson("{not json")).not.toThrow();
    expect(parseSingboxJson("{not json")).toEqual([]);
    expect(parseSingboxJson("")).toEqual([]);
    expect(parseSingboxJson("null")).toEqual([]);
    expect(parseSingboxJson("[]")).toEqual([]);
    expect(parseSingboxJson('{"outbounds": 5}')).toEqual([]);
    expect(parseSingboxJson('{"outbounds": [1, null, "x"]}')).toEqual([]);
  });
});

describe("emitSingboxJson", () => {
  it("emits proxy outbounds plus a proxy selector listing all tags, direct, and route", () => {
    const out = emitSingboxJson(PROXIES);
    expect(typeof out).toBe("string");
    const doc = JSON.parse(out) as SingboxDoc;
    expect(doc.outbounds.filter((o) => o.type === "shadowsocks" || o.type === "vmess")).toHaveLength(2);
    const selector = doc.outbounds.find((o) => o.type === "selector");
    expect(selector).toBeDefined();
    expect(selector?.tag).toBe("proxy");
    expect(selector?.outbounds).toEqual(["HK-SS", "US-VMess", "direct"]);
    expect(doc.outbounds.some((o) => o.type === "direct" && o.tag === "direct")).toBe(true);
    expect(doc.route.final).toBe("proxy");
    expect(Array.isArray(doc.route.rules)).toBe(true);
    expect(doc.route.rules).toContainEqual({ ip_is_private: true, outbound: "direct" });
  });

  it("round-trips: emit then re-parse yields the same count and node data", () => {
    const reparsed = parseSingboxJson(emitSingboxJson(PROXIES));
    expect(reparsed).toHaveLength(PROXIES.length);
    expect(reparsed).toEqual(PROXIES);
  });

  it("drops proxies whose codec returns null from emitSingbox", () => {
    const out = emitSingboxJson([PROXIES[0] as Proxy, { protocol: "bogus" } as unknown as Proxy]);
    const doc = JSON.parse(out) as SingboxDoc;
    expect(doc.outbounds.filter((o) => o.type === "shadowsocks")).toHaveLength(1);
    const selector = doc.outbounds.find((o) => o.type === "selector");
    expect(selector?.outbounds).toEqual(["HK-SS", "direct"]);
  });

  it("accepts the minimal template name and rejects unknown template names with HttpError(400)", () => {
    const doc = JSON.parse(emitSingboxJson(PROXIES, "minimal")) as SingboxDoc;
    expect(doc.outbounds.filter((o) => o.type === "shadowsocks" || o.type === "vmess")).toHaveLength(2);
    expect(doc.route.final).toBe("proxy");
    expect(() => emitSingboxJson(PROXIES, "singbox-minimal")).toThrow(HttpError);
  });

  it("works for an empty proxy list", () => {
    const doc = JSON.parse(emitSingboxJson([])) as SingboxDoc;
    expect(doc.outbounds.filter((o) => o.type !== "selector" && o.type !== "direct")).toEqual([]);
    const selector = doc.outbounds.find((o) => o.type === "selector");
    expect(selector?.outbounds).toEqual(["direct"]);
    expect(parseSingboxJson(emitSingboxJson([]))).toEqual([]);
  });
});
