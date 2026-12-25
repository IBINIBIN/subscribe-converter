import { describe, it, expect } from "vitest";
import { trojanCodec } from "../../src/codecs/trojan";
import { getCodec } from "../../src/codecs";

const link = "trojan://secret@2.2.2.2:443?sni=example.com&type=ws&path=%2Fws&host=cdn.example.com#US%2001";

describe("trojan codec", () => {
  it("parses link with core fields", () => {
    const p = trojanCodec.parseLink(link);
    expect(p).toMatchObject({ protocol: "trojan", server: "2.2.2.2", port: 443, password: "secret", name: "US 01" });
  });

  it("parses link sni and transport", () => {
    const p = trojanCodec.parseLink(link)!;
    expect((p as any).tls).toMatchObject({ sni: "example.com" });
    expect((p as any).transport).toMatchObject({ type: "ws", path: "/ws", host: "cdn.example.com" });
  });

  it("emits clash with mapped keys", () => {
    const p = trojanCodec.parseLink(link)!;
    expect(trojanCodec.emitClash(p)).toMatchObject({
      name: "US 01",
      type: "trojan",
      server: "2.2.2.2",
      port: 443,
      password: "secret",
      sni: "example.com",
    });
  });

  it("maps insecure to skip-cert-verify in clash", () => {
    const p = trojanCodec.parseLink("trojan://secret@2.2.2.2:443?sni=example.com&allowInsecure=1#US")!;
    expect((p as any).tls).toMatchObject({ insecure: true });
    expect(trojanCodec.emitClash(p)).toMatchObject({ "skip-cert-verify": true });
  });

  it("emits singbox with mapped keys", () => {
    const p = trojanCodec.parseLink(link)!;
    expect(trojanCodec.emitSingbox(p)).toMatchObject({
      type: "trojan",
      tag: "US 01",
      server: "2.2.2.2",
      server_port: 443,
      password: "secret",
      tls: { enabled: true, server_name: "example.com" },
    });
  });

  it("renders insecure in singbox tls", () => {
    const p = trojanCodec.parseLink("trojan://secret@2.2.2.2:443?sni=example.com&allowInsecure=1#US")!;
    expect(trojanCodec.emitSingbox(p)).toMatchObject({ tls: { enabled: true, server_name: "example.com", insecure: true } });
  });

  it("round-trips through link", () => {
    const p = trojanCodec.parseLink(link)!;
    const back = trojanCodec.parseLink(trojanCodec.emitLink(p)!)!;
    expect(back).toMatchObject({ protocol: "trojan", server: "2.2.2.2", port: 443, password: "secret", name: "US 01" });
    expect((back as any).tls).toMatchObject({ sni: "example.com" });
    expect((back as any).transport).toMatchObject({ type: "ws", path: "/ws", host: "cdn.example.com" });
  });

  it("returns null on malformed or foreign links", () => {
    expect(trojanCodec.parseLink("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388")).toBeNull();
    expect(trojanCodec.parseLink("trojan://@2.2.2.2:443")).toBeNull();
    expect(trojanCodec.parseLink("trojan://secret@2.2.2.2")).toBeNull();
    expect(trojanCodec.parseLink("not a url")).toBeNull();
  });

  it("emitters return null for other protocols", () => {
    const ss: any = { protocol: "ss", name: "x", server: "1.1.1.1", port: 8388, method: "aes-256-gcm", password: "p" };
    expect(trojanCodec.emitLink(ss)).toBeNull();
    expect(trojanCodec.emitClash(ss)).toBeNull();
    expect(trojanCodec.emitSingbox(ss)).toBeNull();
  });

  it("credentialKey is the password", () => {
    const p = trojanCodec.parseLink(link)!;
    expect(trojanCodec.credentialKey(p)).toBe("secret");
  });

  it("is registered under its protocol", () => {
    expect(getCodec("trojan")).toBe(trojanCodec);
  });

  it("parses clash and singbox shapes", () => {
    const c = trojanCodec.parseClash({ name: "T", type: "trojan", server: "2.2.2.2", port: 443, password: "pw", sni: "example.com", "skip-cert-verify": true });
    expect(c).toMatchObject({ protocol: "trojan", server: "2.2.2.2", port: 443, password: "pw", name: "T" });
    expect((c as any).tls).toMatchObject({ sni: "example.com", insecure: true });

    const s = trojanCodec.parseSingbox({ type: "trojan", tag: "T", server: "2.2.2.2", server_port: 443, password: "pw", tls: { enabled: true, server_name: "example.com", insecure: true } });
    expect(s).toMatchObject({ protocol: "trojan", server: "2.2.2.2", port: 443, password: "pw", name: "T" });
    expect((s as any).tls).toMatchObject({ sni: "example.com", insecure: true });
  });
});
