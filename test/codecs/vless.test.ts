import { describe, it, expect } from "vitest";
import { vlessCodec } from "../../src/codecs/vless";

const realityLink = "vless://uuid-x@1.1.1.1:443?flow=xtls-rprx-vision&security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&sid=abcd&type=tcp#JP";

describe("vless codec", () => {
  it("parses reality link with flow", () => {
    const p = vlessCodec.parseLink(realityLink)!;
    expect(p).toMatchObject({ protocol: "vless", server: "1.1.1.1", port: 443, uuid: "uuid-x", flow: "xtls-rprx-vision", name: "JP" });
    expect((p as any).tls).toMatchObject({ sni: "www.apple.com", fingerprint: "chrome", reality: { publicKey: "PUBKEY", shortId: "abcd" } });
  });
  it("emits clash with reality-opts", () => {
    const p = vlessCodec.parseLink(realityLink)!;
    expect(vlessCodec.emitClash(p)).toMatchObject({ type: "vless", uuid: "uuid-x", "client-fingerprint": "chrome", "reality-opts": { "public-key": "PUBKEY", "short-id": "abcd" }, servername: "www.apple.com" });
  });
  it("emits singbox with reality", () => {
    const p = vlessCodec.parseLink(realityLink)!;
    expect(vlessCodec.emitSingbox(p)).toMatchObject({ type: "vless", uuid: "uuid-x", tls: { enabled: true, server_name: "www.apple.com", reality: { enabled: true, public_key: "PUBKEY", short_id: "abcd" } } });
  });
  it("round-trips reality fields", () => {
    const p = vlessCodec.parseLink(realityLink)!;
    const back = vlessCodec.parseLink(vlessCodec.emitLink(p)!)!;
    expect((back as any).tls.reality).toMatchObject({ publicKey: "PUBKEY", shortId: "abcd" });
    expect((back as any).flow).toBe("xtls-rprx-vision");
  });
});
