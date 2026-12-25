import { describe, it, expect } from "vitest";
import type { Proxy, SsProxy } from "../../src/model/proxy";
import type { Profile } from "../../src/model/profile";

describe("Proxy model", () => {
  it("narrows on protocol discriminator", () => {
    const p: Proxy = {
      protocol: "ss", name: "HK", server: "1.2.3.4", port: 8388,
      method: "aes-256-gcm", password: "pw",
    };
    expect(p.protocol).toBe("ss");
    if (p.protocol === "ss") {
      const s: SsProxy = p;
      expect(s.method).toBe("aes-256-gcm");
    }
  });

  it("Profile holds proxies and warnings", () => {
    const prof: Profile = { proxies: [], warnings: [] };
    expect(prof.proxies).toHaveLength(0);
  });
});
