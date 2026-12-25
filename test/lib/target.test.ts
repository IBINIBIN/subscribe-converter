import { describe, it, expect } from "vitest";
import { resolveTarget } from "../../src/lib/target";
import { HttpError } from "../../src/lib/errors";

describe("resolveTarget", () => {
  it("explicit target wins", () => {
    expect(resolveTarget("singbox", "clash/1")).toBe("singbox");
  });

  it("explicit clash ignores a sing-box UA", () => {
    expect(resolveTarget("clash", "sing-box 1.9")).toBe("clash");
  });

  it("auto maps clash UA", () => {
    expect(resolveTarget("auto", "clash-verge/1")).toBe("clash");
  });

  it("auto maps mihomo UA", () => {
    expect(resolveTarget("auto", "mihomo/1.18")).toBe("clash");
  });

  it("auto maps singbox UA", () => {
    expect(resolveTarget("auto", "sing-box 1.9")).toBe("singbox");
  });

  it.each(["SFA/1.0", "SFI/1.0", "SFM/1.0", "SFT/1.0", "singbox/1.0"])(
    "auto maps %s UA to singbox",
    (ua) => {
      expect(resolveTarget("auto", ua)).toBe("singbox");
    },
  );

  it("null target with a matching UA maps by UA", () => {
    expect(resolveTarget(null, "clash-verge/1")).toBe("clash");
    expect(resolveTarget(null, "sing-box 1.9")).toBe("singbox");
  });

  it("auto unknown UA throws HttpError(400)", () => {
    expect(() => resolveTarget("auto", "curl/8")).toThrow();
    try {
      resolveTarget("auto", "curl/8");
      expect.unreachable("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(HttpError);
      expect((e as HttpError).status).toBe(400);
    }
  });

  it("auto with null/empty UA throws HttpError(400) — never defaults to clash", () => {
    for (const ua of [null, "", "  "]) {
      expect(() => resolveTarget("auto", ua)).toThrow(HttpError);
    }
  });

  it("null target with no UA throws HttpError(400)", () => {
    expect(() => resolveTarget(null, null)).toThrow(HttpError);
  });

  it("null target with an unknown UA throws HttpError(400)", () => {
    expect(() => resolveTarget(null, "curl/8")).toThrow(HttpError);
  });

  it("unknown explicit target throws HttpError(400) even with a matching UA", () => {
    expect(() => resolveTarget("surge", "clash-verge/1")).toThrow(HttpError);
  });
});
