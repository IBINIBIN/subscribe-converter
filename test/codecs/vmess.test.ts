import { describe, it, expect } from "vitest";
import { vmessCodec } from "../../src/codecs/vmess";

const vmessJson = { v: "2", ps: "US", add: "9.9.9.9", port: "443", id: "uuid-1", aid: "0", scy: "auto", net: "ws", type: "none", host: "h.com", path: "/ws", tls: "tls", sni: "h.com" };
const vmessLink = "vmess://" + Buffer.from(JSON.stringify(vmessJson)).toString("base64");

describe("vmess codec", () => {
  it("parses share link", () => {
    const p = vmessCodec.parseLink(vmessLink);
    expect(p).toMatchObject({ protocol: "vmess", server: "9.9.9.9", port: 443, uuid: "uuid-1", name: "US" });
    expect((p as any).transport).toMatchObject({ type: "ws", host: "h.com", path: "/ws" });
    expect((p as any).tls).toMatchObject({ sni: "h.com" });
  });
  it("emits clash with ws-opts", () => {
    const p = vmessCodec.parseLink(vmessLink)!;
    expect(vmessCodec.emitClash(p)).toMatchObject({ type: "vmess", uuid: "uuid-1", network: "ws", "ws-opts": { path: "/ws", headers: { Host: "h.com" } } });
  });
  it("emits singbox", () => {
    const p = vmessCodec.parseLink(vmessLink)!;
    expect(vmessCodec.emitSingbox(p)).toMatchObject({ type: "vmess", uuid: "uuid-1", transport: { type: "ws", path: "/ws" } });
  });
  it("round-trips to link", () => {
    const p = vmessCodec.parseLink(vmessLink)!;
    const back = vmessCodec.parseLink(vmessCodec.emitLink(p)!)!;
    expect(back).toMatchObject({ server: "9.9.9.9", port: 443, uuid: "uuid-1" });
  });
});
