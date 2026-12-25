import { describe, it, expect, vi, afterEach } from "vitest";
import yaml from "js-yaml";
import "../../src/codecs"; // ensure registrations loaded
import type { Proxy } from "../../src/model/proxy";
import { HttpError } from "../../src/lib/errors";
import { Warnings } from "../../src/lib/warn";
import { encodeBase64 } from "../../src/lib/util";
import { dedupeProxies, buildProfile, convert } from "../../src/pipeline/convert";

afterEach(() => {
  vi.unstubAllGlobals();
});

const TROJAN_A = "trojan://pw@1.2.3.4:443#HK";
const TROJAN_B = "trojan://pw@5.6.7.8:443#US";
const VLESS_SAME_NAME_X = "vless://11111111-1111-1111-1111-111111111111@9.9.9.9:443?security=tls#SAME";
const VLESS_SAME_NAME_Y = "vless://22222222-2222-2222-2222-222222222222@9.9.9.9:443?security=tls#SAME";

function trojan(name: string, password: string, server = "1.2.3.4", port = 443): Proxy {
  return { protocol: "trojan", name, server, port, password };
}

function stubFetchWith(map: Record<string, () => Response>): void {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const make = map[url];
      if (!make) return new Response("not found", { status: 404 });
      return make();
    }),
  );
}

describe("dedupeProxies", () => {
  it("collapses identical (protocol, server, port, credential) to one, first occurrence wins, and warns duplicate", () => {
    const w = new Warnings();
    const out = dedupeProxies(
      [trojan("HK-1", "pw"), trojan("HK-1", "pw"), trojan("HK-2", "pw", "5.6.7.8", 443)],
      w,
    );
    expect(out).toHaveLength(2);
    expect(out.map((p) => p.name)).toEqual(["HK-1", "HK-2"]);
    expect(w.list.filter((x) => x.code === "duplicate")).toHaveLength(1);
  });

  it("keeps nodes with the same name but different credentials and disambiguates the later name", () => {
    const w = new Warnings();
    const out = dedupeProxies(
      [trojan("SAME", "pw1"), trojan("SAME", "pw2"), trojan("SAME", "pw3")],
      w,
    );
    expect(out.map((p) => p.name)).toEqual(["SAME", "SAME (2)", "SAME (3)"]);
    expect(w.list.filter((x) => x.code === "name-collision")).toHaveLength(2);
  });

  it("keeps order stable across a mixed duplicate/collision stream", () => {
    const w = new Warnings();
    const out = dedupeProxies(
      [trojan("A", "pw1"), trojan("B", "pw2"), trojan("A", "pw1"), trojan("A", "pw3"), trojan("C", "pw4")],
      w,
    );
    expect(out.map((p) => p.name)).toEqual(["A", "B", "A (2)", "C"]);
  });
});

describe("buildProfile", () => {
  it("dedupes two link sources that share one identical node into 1 proxy with a duplicate warning", async () => {
    const w = new Warnings();
    const out = await buildProfile(
      [
        { kind: "link", value: TROJAN_A },
        { kind: "link", value: TROJAN_B },
        { kind: "link", value: TROJAN_A },
      ],
      w,
    );
    expect(out).toHaveLength(2);
    expect(out.map((p) => p.name)).toEqual(["HK", "US"]);
    expect(w.list.filter((x) => x.code === "duplicate")).toHaveLength(1);
  });

  it("tolerates one failing URL alongside a good link: keeps the good node and records source-failed", async () => {
    stubFetchWith({}); // every URL returns 404
    const w = new Warnings();
    const out = await buildProfile(
      [
        { kind: "url", value: "https://bad.example.com/sub" },
        { kind: "link", value: TROJAN_A },
      ],
      w,
    );
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ protocol: "trojan", server: "1.2.3.4" });
    expect(w.list.filter((x) => x.code === "source-failed")).toHaveLength(1);
  });

  it("throws HttpError(502) when every source fails", async () => {
    stubFetchWith({});
    const w = new Warnings();
    await expect(
      buildProfile(
        [
          { kind: "link", value: "not-a-link" },
          { kind: "url", value: "https://bad.example.com/sub" },
        ],
        w,
      ),
    ).rejects.toBeInstanceOf(HttpError);
  });

  it("disambiguates same-name different-credential nodes across two sources", async () => {
    const w = new Warnings();
    const out = await buildProfile(
      [
        { kind: "link", value: VLESS_SAME_NAME_X },
        { kind: "link", value: VLESS_SAME_NAME_Y },
      ],
      w,
    );
    expect(out.map((p) => p.name)).toEqual(["SAME", "SAME (2)"]);
    expect(w.list.filter((x) => x.code === "name-collision")).toHaveLength(1);
  });

  it("parses a base64 URL source", async () => {
    const body = encodeBase64(`${TROJAN_A}\n${TROJAN_B}\n`);
    stubFetchWith({ "https://b64.example.com/sub": () => new Response(body, { status: 200 }) });
    const out = await buildProfile([{ kind: "url", value: "https://b64.example.com/sub" }], new Warnings());
    expect(out).toHaveLength(2);
  });

  it("parses a clash-yaml URL source", async () => {
    const clash = `proxies:
  - name: HK-CLASH
    type: trojan
    server: 4.4.4.4
    port: 443
    password: pw
`;
    stubFetchWith({ "https://clash.example.com/sub": () => new Response(clash, { status: 200 }) });
    const out = await buildProfile([{ kind: "url", value: "https://clash.example.com/sub" }], new Warnings());
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ protocol: "trojan", name: "HK-CLASH", server: "4.4.4.4" });
  });

  it("surfaces an unsupported-node warning through buildProfile when a clash-yaml source has an unsupported node", async () => {
    const clash = `proxies:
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
    stubFetchWith({ "https://clash2.example.com/sub": () => new Response(clash, { status: 200 }) });
    const w = new Warnings();
    const out = await buildProfile([{ kind: "url", value: "https://clash2.example.com/sub" }], w);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ protocol: "ss", name: "HK-SS" });
    expect(w.list.filter((x) => x.code === "unsupported-node")).toHaveLength(1);
  });

  it("surfaces an unsupported-node warning through buildProfile when a singbox-json source has an unsupported node", async () => {
    const singbox = JSON.stringify({
      outbounds: [
        { type: "trojan", tag: "HK-SB", server: "7.7.7.7", server_port: 443, password: "pw" },
        { type: "wireguard", tag: "WG", server: "9.9.9.9", server_port: 51820 },
        { type: "direct", tag: "direct" },
      ],
    });
    stubFetchWith({ "https://sb2.example.com/sub": () => new Response(singbox, { status: 200 }) });
    const w = new Warnings();
    const out = await buildProfile([{ kind: "url", value: "https://sb2.example.com/sub" }], w);
    expect(out).toHaveLength(1);
    expect(w.list.filter((x) => x.code === "unsupported-node")).toHaveLength(1);
  });

  it("parses a singbox-json URL source", async () => {
    const singbox = JSON.stringify({
      outbounds: [
        { type: "trojan", tag: "HK-SB", server: "7.7.7.7", server_port: 443, password: "pw" },
        { type: "direct", tag: "direct" },
      ],
    });
    stubFetchWith({ "https://sb.example.com/sub": () => new Response(singbox, { status: 200 }) });
    const out = await buildProfile([{ kind: "url", value: "https://sb.example.com/sub" }], new Warnings());
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ protocol: "trojan", name: "HK-SB", server: "7.7.7.7" });
  });

  it("rejects an SSRF-blocked URL as a per-source failure without fetching it", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const w = new Warnings();
    const out = await buildProfile(
      [
        { kind: "url", value: "https://127.0.0.1/sub" },
        { kind: "link", value: TROJAN_A },
      ],
      w,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(out).toHaveLength(1);
    expect(w.list.filter((x) => x.code === "source-failed")).toHaveLength(1);
  });
});

describe("convert", () => {
  it("emits clash yaml with Content-Type text/yaml", async () => {
    stubFetchWith({ "https://ok.example.com/sub": () => new Response(`${TROJAN_A}\n${TROJAN_B}\n`, { status: 200 }) });
    const res = await convert(
      { sources: [{ kind: "url", value: "https://ok.example.com/sub" }], target: "clash" },
      new Warnings(),
    );
    expect(res.contentType).toBe("text/yaml");
    const doc = yaml.load(res.body) as { proxies: Array<{ name: string }> };
    expect(doc.proxies.map((p) => p.name)).toEqual(["HK", "US"]);
  });

  it("emits singbox json with Content-Type application/json", async () => {
    stubFetchWith({ "https://ok.example.com/sub": () => new Response(TROJAN_A, { status: 200 }) });
    const res = await convert(
      { sources: [{ kind: "url", value: "https://ok.example.com/sub" }], target: "singbox" },
      new Warnings(),
    );
    expect(res.contentType).toBe("application/json");
    const doc = JSON.parse(res.body) as { outbounds: Array<{ tag?: string }> };
    expect(doc.outbounds.some((o) => o.tag === "HK")).toBe(true);
  });
});
