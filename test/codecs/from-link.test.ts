import { describe, it, expect } from "vitest";
import "../../src/codecs"; // ensure registrations loaded
import { parseShareLink } from "../../src/codecs/from-link";

describe("parseShareLink dispatch", () => {
  it("routes a trojan link to the trojan codec", () => {
    const p = parseShareLink("trojan://pw@1.2.3.4:443?sni=x.com#T");
    expect(p).toMatchObject({ protocol: "trojan", server: "1.2.3.4", password: "pw" });
  });
  it("returns null for unknown scheme", () => {
    expect(parseShareLink("foo://bar")).toBeNull();
  });
  it("returns null for blank", () => {
    expect(parseShareLink("   ")).toBeNull();
  });
  it("trims surrounding whitespace before dispatching", () => {
    const p = parseShareLink("  trojan://pw@1.2.3.4:443#T\n");
    expect(p).toMatchObject({ protocol: "trojan", server: "1.2.3.4" });
  });
  it("matches scheme case-insensitively", () => {
    const p = parseShareLink("TROJAN://pw@1.2.3.4:443#T");
    expect(p).toMatchObject({ protocol: "trojan", server: "1.2.3.4" });
  });
  it("routes hy2:// to hysteria2", () => {
    const p = parseShareLink("hy2://pass@3.3.3.3:8443#HY");
    expect(p).toMatchObject({ protocol: "hysteria2", server: "3.3.3.3" });
  });
  it("routes hysteria2:// to hysteria2", () => {
    const p = parseShareLink("hysteria2://pass@3.3.3.3:8443#HY");
    expect(p).toMatchObject({ protocol: "hysteria2", server: "3.3.3.3" });
  });
});
