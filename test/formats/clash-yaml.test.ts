import { describe, it, expect } from "vitest";
import yaml from "js-yaml";
import "../../src/codecs"; // ensure registrations loaded
import type { Proxy } from "../../src/model/proxy";
import { HttpError } from "../../src/lib/errors";
import { Warnings } from "../../src/lib/warn";
import { parseClashYaml, emitClashYaml } from "../../src/formats/clash-yaml";

const TWO_PROXY_CLASH_YAML = `proxies:
  - name: HK-SS
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: US-VMess
    type: vmess
    server: 5.6.7.8
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: example.com

proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - HK-SS
      - US-VMess

rules:
  - MATCH,PROXY
`;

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

describe("parseClashYaml", () => {
  it("parses a 2-proxy clash yaml (ss + vmess) into Proxy[]", () => {
    const out = parseClashYaml(TWO_PROXY_CLASH_YAML);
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

  it("skips entries with unknown types and null results from codecs", () => {
    const body = `proxies:
  - name: HK-SS
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: WIREGUARD
    type: wireguard
    server: 9.9.9.9
    port: 51820
  - name: BROKEN-SS
    type: ss
    server: 9.9.9.9
    port: 8388
  - name: VM
    type: vmess
    server: 5.6.7.8
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
`;
    const out = parseClashYaml(body);
    expect(out.map((p) => p.name)).toEqual(["HK-SS", "VM"]);
  });

  it("records an unsupported-node warning for an unsupported type (wireguard) alongside a supported node", () => {
    const body = `proxies:
  - name: HK-SS
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: WG
    type: wireguard
    server: 9.9.9.9
    port: 51820
`;
    const w = new Warnings();
    const out = parseClashYaml(body, w);
    expect(out.map((p) => p.name)).toEqual(["HK-SS"]);
    expect(w.headerValue()).toBe("unsupported-node=1");
    expect(w.list[0]).toMatchObject({ code: "unsupported-node" });
    expect(w.list[0]?.message).toContain("wireguard");
  });

  it("records an unsupported-node warning when a known type fails to parse (codec returns null)", () => {
    const body = `proxies:
  - name: BROKEN-SS
    type: ss
    server: 9.9.9.9
    port: 8388
  - name: HK-SS
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
`;
    const w = new Warnings();
    const out = parseClashYaml(body, w);
    expect(out.map((p) => p.name)).toEqual(["HK-SS"]);
    expect(w.list.filter((x) => x.code === "unsupported-node")).toHaveLength(1);
  });

  it("does not record warnings for a fully supported yaml", () => {
    const w = new Warnings();
    parseClashYaml(TWO_PROXY_CLASH_YAML, w);
    expect(w.count()).toBe(0);
  });

  it("still accepts parseClashYaml(body) without a warnings argument", () => {
    expect(parseClashYaml(TWO_PROXY_CLASH_YAML)).toHaveLength(2);
  });

  it("returns [] without throwing on garbage, non-object roots, and missing proxies", () => {
    expect(() => parseClashYaml("!!!not: [valid: yaml")).not.toThrow();
    expect(parseClashYaml("!!!not: [valid: yaml")).toEqual([]);
    expect(parseClashYaml("")).toEqual([]);
    expect(parseClashYaml("proxies: 5")).toEqual([]);
    expect(parseClashYaml("- 1\n- 2\n")).toEqual([]);
    expect(parseClashYaml("just some text")).toEqual([]);
  });
});

describe("emitClashYaml", () => {
  it("emits proxies plus a PROXY group with all names and rules", () => {
    const out = emitClashYaml(PROXIES);
    expect(typeof out).toBe("string");
    const doc = yaml.load(out) as Record<string, unknown>;
    expect(Array.isArray(doc.proxies)).toBe(true);
    expect((doc.proxies as unknown[]).length).toBe(2);
    const groups = doc["proxy-groups"] as Array<{ name: string; type: string; proxies: string[] }>;
    expect(groups).toHaveLength(1);
    expect(groups[0]?.name).toBe("PROXY");
    expect(groups[0]?.type).toBe("select");
    expect(groups[0]?.proxies).toEqual(["HK-SS", "US-VMess", "DIRECT", "REJECT"]);
    expect(doc.rules).toEqual(["MATCH,PROXY"]);
  });

  it("uses clash type names in emitted proxies", () => {
    const doc = yaml.load(emitClashYaml(PROXIES)) as { proxies: Array<Record<string, unknown>> };
    expect(doc.proxies[0]?.type).toBe("ss");
    expect(doc.proxies[1]?.type).toBe("vmess");
  });

  it("round-trips: emit then re-parse yields the same count and node data", () => {
    const emitted = emitClashYaml(PROXIES);
    const reparsed = parseClashYaml(emitted);
    expect(reparsed).toHaveLength(PROXIES.length);
    expect(reparsed).toEqual(PROXIES);
  });

  it("drops proxies whose codec returns null from emitClash", () => {
    const out = emitClashYaml([PROXIES[0] as Proxy, { protocol: "bogus" } as unknown as Proxy]);
    const doc = yaml.load(out) as { proxies: Array<Record<string, unknown>> };
    expect(doc.proxies).toHaveLength(1);
    expect(doc.proxies[0]?.name).toBe("HK-SS");
  });

  it("accepts the minimal template name and rejects unknown template names with HttpError(400)", () => {
    const out = emitClashYaml(PROXIES, "minimal");
    const doc = yaml.load(out) as { proxies: unknown[]; rules: unknown };
    expect(doc.proxies).toHaveLength(2);
    expect(doc.rules).toEqual(["MATCH,PROXY"]);
    expect(() => emitClashYaml(PROXIES, "clash-minimal")).toThrow(HttpError);
  });

  it("works for an empty proxy list", () => {
    const doc = yaml.load(emitClashYaml([])) as {
      proxies: unknown[];
      "proxy-groups": Array<{ proxies: string[] }>;
    };
    expect(doc.proxies).toEqual([]);
    expect(doc["proxy-groups"][0]?.proxies).toEqual(["DIRECT", "REJECT"]);
    expect(parseClashYaml(emitClashYaml([]))).toEqual([]);
  });

  it("does not emit YAML anchors/aliases for duplicate objects", () => {
    expect(emitClashYaml(PROXIES)).not.toMatch(/&\w|\*\w/);
  });
});
