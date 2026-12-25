import { describe, it, expect } from "vitest";
import { exports } from "cloudflare:workers";
import app from "../../src/index";

// The Worker main module's default export is the Hono app, so at runtime
// `exports.default` is a Fetcher. `@cloudflare/workers-types` only types
// `exports` for class-based entrypoints, so narrow it here.
const worker = exports as unknown as {
  default: { fetch(request: Request): Promise<Response> };
};

const TROJAN_LINK = "trojan://pw@1.2.3.4:443#T";
const SUB_URL = `https://x/sub?target=singbox&link=${encodeURIComponent(TROJAN_LINK)}`;

describe("e2e smoke via Worker entrypoint", () => {
  it("GET /sub → 200 singbox json with outbounds and X-Convert-Warnings", async () => {
    const res = await worker.default.fetch(new Request(SUB_URL));
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(res.headers.get("X-Convert-Warnings")).not.toBeNull();

    const doc = JSON.parse(await res.text()) as { outbounds?: unknown[] };
    expect(Array.isArray(doc.outbounds)).toBe(true);
    expect((doc.outbounds as unknown[]).length).toBeGreaterThanOrEqual(1);
  });

  it("Hono app.request handles the same request", async () => {
    const res = await app.request(new Request(SUB_URL));
    expect(res.status).toBe(200);
    const doc = JSON.parse(await res.text()) as { outbounds?: unknown[] };
    expect((doc.outbounds as unknown[]).length).toBeGreaterThanOrEqual(1);
  });
});
