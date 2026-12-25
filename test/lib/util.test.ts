import { describe, it, expect } from "vitest";
import { decodeBase64Flexible, encodeBase64 } from "../../src/lib/util";

describe("decodeBase64Flexible", () => {
  it("decodes a standard padded base64 string", () => {
    expect(decodeBase64Flexible("aGVsbG8=")).toBe("hello");
  });

  it("decodes unpadded base64", () => {
    expect(decodeBase64Flexible("aGVsbG8")).toBe("hello");
  });

  it("strips whitespace and newlines before decoding", () => {
    expect(decodeBase64Flexible("aGVs\nbG8=\r\n")).toBe("hello");
    expect(decodeBase64Flexible("  aGVs  bG8=  ")).toBe("hello");
  });

  it("accepts the URL-safe alphabet", () => {
    // bytes 0xfb 0xef 0xbe -> "-_-+" in standard would be "+/u+"... use a known pair
    const raw = ">>>???";
    const b64 = encodeBase64(raw);
    const urlSafe = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    expect(decodeBase64Flexible(urlSafe)).toBe(raw);
  });

  it("decodes a multi-line base64 subscription body", () => {
    const body = "trojan://pw@1.2.3.4:443#T\ntrojan://pw@5.6.7.8:443#U\n";
    const wrapped = encodeBase64(body).replace(/(.{8})/g, "$1\n");
    expect(decodeBase64Flexible(wrapped)).toBe(body);
  });

  it("round-trips UTF-8 text through encodeBase64", () => {
    const s = "节点-香港-01 ✓";
    expect(decodeBase64Flexible(encodeBase64(s))).toBe(s);
  });

  it("returns null on garbage input", () => {
    expect(decodeBase64Flexible("not base64!!!")).toBeNull();
  });

  it("returns null on empty or whitespace-only input", () => {
    expect(decodeBase64Flexible("")).toBeNull();
    expect(decodeBase64Flexible("   \n\t ")).toBeNull();
  });
});

describe("encodeBase64", () => {
  it("encodes ASCII text", () => {
    expect(encodeBase64("hello")).toBe("aGVsbG8=");
  });

  it("encodes UTF-8 text to valid base64", () => {
    const out = encodeBase64("节点");
    expect(out).toMatch(/^[A-Za-z0-9+/]+=*$/);
    expect(decodeBase64Flexible(out)).toBe("节点");
  });
});
