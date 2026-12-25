import { describe, it, expect } from "vitest";
import { tuicCodec } from "../../src/codecs/tuic";
import { getCodec } from "../../src/codecs";

const link = "tuic://uuid-1:secret@4.4.4.4:443?congestion_control=bbr&udp_relay_mode=native&sni=example.com&alpn=h3%2Ch2#TUIC%2001";

describe("tuic codec", () => {
  it("parses link with core fields", () => {
    const p = tuicCodec.parseLink(link);
    expect(p).toMatchObject({
      protocol: "tuic",
      server: "4.4.4.4",
      port: 443,
      uuid: "uuid-1",
      password: "secret",
      name: "TUIC 01",
      congestionControl: "bbr",
      udpRelayMode: "native",
    });
  });

  it("parses sni and alpn", () => {
    const p = tuicCodec.parseLink(link)! as any;
    expect(p.tls).toMatchObject({ sni: "example.com", alpn: ["h3", "h2"] });
  });

  it("emits clash with mapped keys", () => {
    const p = tuicCodec.parseLink(link)!;
    expect(tuicCodec.emitClash(p)).toMatchObject({
      name: "TUIC 01",
      type: "tuic",
      server: "4.4.4.4",
      port: 443,
      uuid: "uuid-1",
      password: "secret",
      "congestion-controller": "bbr",
      "udp-relay-mode": "native",
      sni: "example.com",
      alpn: ["h3", "h2"],
    });
  });

  it("emits singbox with mapped keys", () => {
    const p = tuicCodec.parseLink(link)!;
    expect(tuicCodec.emitSingbox(p)).toMatchObject({
      type: "tuic",
      tag: "TUIC 01",
      server: "4.4.4.4",
      server_port: 443,
      uuid: "uuid-1",
      password: "secret",
      congestion_control: "bbr",
      udp_relay_mode: "native",
      tls: { enabled: true, server_name: "example.com", alpn: ["h3", "h2"] },
    });
  });

  it("round-trips through link", () => {
    const p = tuicCodec.parseLink(link)!;
    const back = tuicCodec.parseLink(tuicCodec.emitLink(p)!)! as any;
    expect(back).toMatchObject({ protocol: "tuic", server: "4.4.4.4", port: 443, uuid: "uuid-1", password: "secret", name: "TUIC 01", congestionControl: "bbr", udpRelayMode: "native" });
    expect(back.tls).toMatchObject({ sni: "example.com", alpn: ["h3", "h2"] });
  });

  it("returns null on malformed or foreign links", () => {
    expect(tuicCodec.parseLink("trojan://secret@2.2.2.2:443#T")).toBeNull();
    expect(tuicCodec.parseLink("tuic://uuid-1@4.4.4.4:443")).toBeNull();
    expect(tuicCodec.parseLink("tuic://:secret@4.4.4.4:443")).toBeNull();
    expect(tuicCodec.parseLink("tuic://uuid-1:secret@4.4.4.4")).toBeNull();
    expect(tuicCodec.parseLink("not a url")).toBeNull();
  });

  it("emitters return null for other protocols", () => {
    const ss: any = { protocol: "ss", name: "x", server: "1.1.1.1", port: 8388, method: "aes-256-gcm", password: "p" };
    expect(tuicCodec.emitLink(ss)).toBeNull();
    expect(tuicCodec.emitClash(ss)).toBeNull();
    expect(tuicCodec.emitSingbox(ss)).toBeNull();
  });

  it("credentialKey is uuid:password", () => {
    const p = tuicCodec.parseLink(link)!;
    expect(tuicCodec.credentialKey(p)).toBe("uuid-1:secret");
  });

  it("is registered under its protocol", () => {
    expect(getCodec("tuic")).toBe(tuicCodec);
  });

  it("parses clash and singbox shapes", () => {
    const c = tuicCodec.parseClash({ name: "U", type: "tuic", server: "4.4.4.4", port: 443, uuid: "u", password: "pw", "congestion-controller": "bbr", "udp-relay-mode": "native", sni: "example.com", alpn: ["h3"] });
    expect(c).toMatchObject({ protocol: "tuic", server: "4.4.4.4", port: 443, uuid: "u", password: "pw", name: "U", congestionControl: "bbr", udpRelayMode: "native" });
    expect((c as any).tls).toMatchObject({ sni: "example.com", alpn: ["h3"] });

    const s = tuicCodec.parseSingbox({ type: "tuic", tag: "U", server: "4.4.4.4", server_port: 443, uuid: "u", password: "pw", congestion_control: "bbr", udp_relay_mode: "native", tls: { enabled: true, server_name: "example.com", alpn: ["h3"] } });
    expect(s).toMatchObject({ protocol: "tuic", server: "4.4.4.4", port: 443, uuid: "u", password: "pw", name: "U", congestionControl: "bbr", udpRelayMode: "native" });
    expect((s as any).tls).toMatchObject({ sni: "example.com", alpn: ["h3"] });
  });
});
