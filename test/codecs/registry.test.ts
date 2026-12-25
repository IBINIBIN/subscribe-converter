import { describe, it, expect } from "vitest";
import { registerCodec, getCodec, allCodecs } from "../../src/codecs";

describe("codec registry", () => {
  it("registers and retrieves a codec", () => {
    const fake = {
      protocol: "ss" as const,
      parseLink: () => null, emitLink: () => null,
      parseClash: () => null, emitClash: () => null,
      parseSingbox: () => null, emitSingbox: () => null,
      credentialKey: (p: any) => `${p.method}:${p.password}`,
    };
    registerCodec(fake);
    expect(getCodec("ss")).toBeDefined();
    expect(allCodecs().some(c => c.protocol === "ss")).toBe(true);
  });
});
