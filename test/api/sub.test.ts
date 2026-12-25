import { describe, it, expect, vi, afterEach } from "vitest";
import yaml from "js-yaml";
import app from "../../src/index";
import { parseSources } from "../../src/api/sub";
import { HttpError } from "../../src/lib/errors";

afterEach(() => {
  vi.unstubAllGlobals();
});

const SS_LINK = "ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK";
const SS_LINK_2 = "ss://YWVzLTI1Ni1nY206cGFzcw==@5.6.7.8:8388#US";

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

describe("parseSources", () => {
  it("collects all url params then link params into SourceInput", () => {
    const q = new URLSearchParams("url=https://a.example.com/s&link=ss://x&url=https://b.example.com/s");
    expect(parseSources(q)).toEqual([
      { kind: "url", value: "https://a.example.com/s" },
      { kind: "url", value: "https://b.example.com/s" },
      { kind: "link", value: "ss://x" },
    ]);
  });

  it("throws HttpError(400) when neither url nor link is present", () => {
    expect(() => parseSources(new URLSearchParams("target=clash"))).toThrow(HttpError);
  });
});

describe("GET /sub", () => {
  it("returns 200 clash yaml with one proxy for a share link and sets X-Convert-Warnings", async () => {
    const res = await app.request(`http://x/sub?target=clash&link=${encodeURIComponent(SS_LINK)}`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/yaml");
    const doc = yaml.load(await res.text()) as { proxies: Array<{ name: string; type: string }> };
    expect(doc.proxies).toHaveLength(1);
    expect(doc.proxies[0]).toMatchObject({ name: "HK", type: "ss" });
    expect(res.headers.get("X-Convert-Warnings")).toBe("");
  });

  it("returns 400 JSON when no sources are provided", async () => {
    const res = await app.request("http://x/sub?target=clash");
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBeTruthy();
    expect(body.error.message).toBeTruthy();
  });

  it("returns 400 JSON when target=auto with an unknown User-Agent", async () => {
    const res = await app.request(
      `http://x/sub?target=auto&link=${encodeURIComponent(SS_LINK)}`,
      { headers: { "user-agent": "curl/8.0" } },
    );
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { message: string } };
    expect(body.error.message).toMatch(/User-Agent/i);
  });

  it("maps target=auto from a Clash User-Agent", async () => {
    const res = await app.request(
      `http://x/sub?target=auto&link=${encodeURIComponent(SS_LINK)}`,
      { headers: { "user-agent": "Clash/1.18" } },
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/yaml");
    expect(res.headers.get("X-Convert-Warnings")).not.toBeNull();
  });

  it("merges nodes from two url params hitting mocked fetch returning clash yaml", async () => {
    const clashA = `proxies:
  - name: URL-HK
    type: ss
    server: 4.4.4.4
    port: 443
    cipher: aes-256-gcm
    password: pw
`;
    const clashB = `proxies:
  - name: URL-US
    type: ss
    server: 8.8.8.8
    port: 443
    cipher: aes-256-gcm
    password: pw
`;
    stubFetchWith({
      "https://a.example.com/sub": () => new Response(clashA, { status: 200 }),
      "https://b.example.com/sub": () => new Response(clashB, { status: 200 }),
    });
    const res = await app.request(
      "http://x/sub?target=clash&url=https://a.example.com/sub&url=https://b.example.com/sub",
    );
    expect(res.status).toBe(200);
    const doc = yaml.load(await res.text()) as { proxies: Array<{ name: string }> };
    expect(doc.proxies.map((p) => p.name)).toEqual(["URL-HK", "URL-US"]);
  });

  it("reports partial failure via X-Convert-Warnings when one url source fails and another link succeeds", async () => {
    stubFetchWith({});
    const res = await app.request(
      `http://x/sub?target=clash&url=${encodeURIComponent("https://dead.example.com/sub")}&link=${encodeURIComponent(SS_LINK_2)}`,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("X-Convert-Warnings")).toContain("source-failed=1");
  });

  it("returns 400 JSON for an unknown target value", async () => {
    const res = await app.request(`http://x/sub?target=bogus&link=${encodeURIComponent(SS_LINK)}`);
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { message: string } };
    expect(body.error.message).toMatch(/unknown target/);
  });

  it("returns 400 JSON for an unknown template", async () => {
    const res = await app.request(
      `http://x/sub?target=clash&template=nope&link=${encodeURIComponent(SS_LINK)}`,
    );
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { message: string } };
    expect(body.error.message).toMatch(/unknown template/);
  });

  it("returns 502 JSON when every source fails", async () => {
    stubFetchWith({});
    const res = await app.request("http://x/sub?target=clash&url=https://dead.example.com/sub");
    expect(res.status).toBe(502);
    expect(res.headers.get("content-type")).toContain("application/json");
    const body = (await res.json()) as { error: { code: string; message: string } };
    expect(body.error.message).toMatch(/all sources failed/);
  });

  it("emits singbox json for target=singbox", async () => {
    const res = await app.request(`http://x/sub?target=singbox&link=${encodeURIComponent(SS_LINK)}`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("application/json");
    const doc = JSON.parse(await res.text()) as { outbounds: Array<{ tag?: string; type: string }> };
    expect(doc.outbounds.some((o) => o.tag === "HK")).toBe(true);
  });

  it("adds an empty-profile warning when a healthy url source yields zero proxies", async () => {
    stubFetchWith({
      "https://empty.example.com/sub": () => new Response("garbage not a subscription", { status: 200 }),
    });
    const res = await app.request("http://x/sub?target=clash&url=https://empty.example.com/sub");
    expect(res.status).toBe(200);
    expect(res.headers.get("X-Convert-Warnings")).toContain("empty-profile=1");
  });
});
