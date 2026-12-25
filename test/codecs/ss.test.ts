import { describe, it, expect } from "vitest";
import { ssCodec } from "../../src/codecs/ss";

const sip002 = "ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK%2001";

describe("ss codec", () => {
  it("parses SIP002 link", () => {
    const p = ssCodec.parseLink(sip002);
    expect(p).toMatchObject({ protocol: "ss", server: "1.2.3.4", port: 8388, method: "aes-256-gcm", password: "pass", name: "HK 01" });
  });
  it("emits clash", () => {
    const p = ssCodec.parseLink(sip002)!;
    expect(ssCodec.emitClash(p)).toMatchObject({ type: "ss", server: "1.2.3.4", port: 8388, cipher: "aes-256-gcm", password: "pass", name: "HK 01" });
  });
  it("emits singbox", () => {
    const p = ssCodec.parseLink(sip002)!;
    expect(ssCodec.emitSingbox(p)).toMatchObject({ type: "shadowsocks", server: "1.2.3.4", server_port: 8388, method: "aes-256-gcm", password: "pass", tag: "HK 01" });
  });
  it("parses clash", () => {
    const p = ssCodec.parseClash({ name: "HK", type: "ss", server: "1.2.3.4", port: 8388, cipher: "aes-256-gcm", password: "pw" });
    expect(p).toMatchObject({ protocol: "ss", method: "aes-256-gcm", password: "pw" });
  });
  it("parses singbox", () => {
    const p = ssCodec.parseSingbox({ type: "shadowsocks", tag: "HK", server: "1.2.3.4", server_port: 8388, method: "aes-256-gcm", password: "pw" });
    expect(p).toMatchObject({ protocol: "ss", server: "1.2.3.4", port: 8388 });
  });
});
