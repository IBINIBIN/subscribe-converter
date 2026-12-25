import { describe, it, expect } from "vitest";
import { hysteria2Codec } from "../../src/codecs/hysteria2";
import { getCodec } from "../../src/codecs";

const link = "hy2://pass@3.3.3.3:8443?insecure=1&obfs=salamander&obfs-password=obfspw&sni=example.com#HY%2001";

describe("hysteria2 codec", () => {
  it("parses hy2 link with core fields", () => {
    const p = hysteria2Codec.parseLink(link);
    expect(p).toMatchObject({ protocol: "hysteria2", server: "3.3.3.3", port: 8443, password: "pass", name: "HY 01" });
  });

  it("parses insecure, obfs and sni", () => {
    const p = hysteria2Codec.parseLink(link)! as any;
    expect(p.tls).toMatchObject({ sni: "example.com", insecure: true });
    expect(p.obfs).toBe("salamander");
  });

  it("accepts the hysteria2:// scheme", () => {
    const p = hysteria2Codec.parseLink("hysteria2://pass@3.3.3.3:8443?sni=example.com#HY")!;
    expect(p).toMatchObject({ protocol: "hysteria2", server: "3.3.3.3", port: 8443, password: "pass", name: "HY" });
  });

  it("emits clash with mapped keys", () => {
    const p = hysteria2Codec.parseLink(link)!;
    expect(hysteria2Codec.emitClash(p)).toMatchObject({
      name: "HY 01",
      type: "hysteria2",
      server: "3.3.3.3",
      port: 8443,
      password: "pass",
      obfs: "salamander",
      sni: "example.com",
      "skip-cert-verify": true,
    });
  });

  it("emits singbox with mapped keys", () => {
    const p = hysteria2Codec.parseLink(link)!;
    expect(hysteria2Codec.emitSingbox(p)).toMatchObject({
      type: "hysteria2",
      tag: "HY 01",
      server: "3.3.3.3",
      server_port: 8443,
      password: "pass",
      obfs: "salamander",
      tls: { enabled: true, server_name: "example.com", insecure: true },
    });
  });

  it("round-trips through link", () => {
    const p = hysteria2Codec.parseLink(link)!;
    const back = hysteria2Codec.parseLink(hysteria2Codec.emitLink(p)!)! as any;
    expect(back).toMatchObject({ protocol: "hysteria2", server: "3.3.3.3", port: 8443, password: "pass", name: "HY 01", obfs: "salamander" });
    expect(back.tls).toMatchObject({ sni: "example.com", insecure: true });
  });

  it("returns null on malformed or foreign links", () => {
    expect(hysteria2Codec.parseLink("trojan://secret@2.2.2.2:443#T")).toBeNull();
    expect(hysteria2Codec.parseLink("hy2://@3.3.3.3:8443")).toBeNull();
    expect(hysteria2Codec.parseLink("hy2://pass@3.3.3.3")).toBeNull();
    expect(hysteria2Codec.parseLink("not a url")).toBeNull();
  });

  it("emitters return null for other protocols", () => {
    const ss: any = { protocol: "ss", name: "x", server: "1.1.1.1", port: 8388, method: "aes-256-gcm", password: "p" };
    expect(hysteria2Codec.emitLink(ss)).toBeNull();
    expect(hysteria2Codec.emitClash(ss)).toBeNull();
    expect(hysteria2Codec.emitSingbox(ss)).toBeNull();
  });

  it("credentialKey is the password", () => {
    const p = hysteria2Codec.parseLink(link)!;
    expect(hysteria2Codec.credentialKey(p)).toBe("pass");
  });

  it("is registered under its protocol", () => {
    expect(getCodec("hysteria2")).toBe(hysteria2Codec);
  });

  it("parses clash and singbox shapes", () => {
    const c = hysteria2Codec.parseClash({ name: "H", type: "hysteria2", server: "3.3.3.3", port: 8443, password: "pw", obfs: "salamander", sni: "example.com", "skip-cert-verify": true });
    expect(c).toMatchObject({ protocol: "hysteria2", server: "3.3.3.3", port: 8443, password: "pw", name: "H", obfs: "salamander" });
    expect((c as any).tls).toMatchObject({ sni: "example.com", insecure: true });

    const s = hysteria2Codec.parseSingbox({ type: "hysteria2", tag: "H", server: "3.3.3.3", server_port: 8443, password: "pw", obfs: "salamander", tls: { enabled: true, server_name: "example.com", insecure: true } });
    expect(s).toMatchObject({ protocol: "hysteria2", server: "3.3.3.3", port: 8443, password: "pw", name: "H", obfs: "salamander" });
    expect((s as any).tls).toMatchObject({ sni: "example.com", insecure: true });
  });
});
