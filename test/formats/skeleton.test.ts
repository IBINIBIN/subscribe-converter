import { describe, it, expect } from "vitest";
import { getClashSkeleton, getSingboxSkeleton } from "../../src/formats/skeleton";
import { HttpError } from "../../src/lib/errors";

describe("getClashSkeleton", () => {
  it("builds the minimal skeleton: one select group PROXY with all names + DIRECT/REJECT and rules", () => {
    const sk = getClashSkeleton(["HK-SS", "US-VMess"]);
    expect(sk["proxy-groups"]).toEqual([
      { name: "PROXY", type: "select", proxies: ["HK-SS", "US-VMess", "DIRECT", "REJECT"] },
    ]);
    expect(sk.rules).toEqual(["MATCH,PROXY"]);
  });

  it("accepts the minimal template explicitly and emits the same skeleton", () => {
    expect(getClashSkeleton(["A"], "minimal")).toEqual(getClashSkeleton(["A"]));
  });

  it("works with an empty name list", () => {
    const sk = getClashSkeleton([]);
    expect(sk["proxy-groups"]).toEqual([
      { name: "PROXY", type: "select", proxies: ["DIRECT", "REJECT"] },
    ]);
  });

  it("throws HttpError(400) on an unknown template name", () => {
    let caught: unknown;
    try {
      getClashSkeleton(["A"], "nope");
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(400);
  });
});

describe("getSingboxSkeleton", () => {
  it("builds selector proxy with all tags + direct, a direct outbound, and route", () => {
    const sk = getSingboxSkeleton(["HK-SS", "US-VMess"]);
    expect(sk.outbounds).toEqual([
      { type: "selector", tag: "proxy", outbounds: ["HK-SS", "US-VMess", "direct"] },
      { type: "direct", tag: "direct" },
    ]);
    expect(sk.route).toEqual({
      rules: [{ ip_is_private: true, outbound: "direct" }],
      final: "proxy",
    });
  });

  it("accepts the minimal template explicitly and emits the same skeleton", () => {
    expect(getSingboxSkeleton(["A"], "minimal")).toEqual(getSingboxSkeleton(["A"]));
  });

  it("works with an empty tag list", () => {
    const sk = getSingboxSkeleton([]);
    expect(sk.outbounds).toEqual([
      { type: "selector", tag: "proxy", outbounds: ["direct"] },
      { type: "direct", tag: "direct" },
    ]);
  });

  it("throws HttpError(400) on an unknown template name", () => {
    let caught: unknown;
    try {
      getSingboxSkeleton(["A"], "nope");
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(400);
  });
});
