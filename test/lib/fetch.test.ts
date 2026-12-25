import { describe, it, expect, vi, afterEach } from "vitest";
import { safeFetch } from "../../src/lib/fetch";
import { SourceError } from "../../src/lib/errors";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("safeFetch", () => {
  it("throws SourceError for a blocked URL without calling fetch", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(safeFetch("https://10.0.0.1/sub")).rejects.toBeInstanceOf(SourceError);
    await expect(safeFetch("http://example.com/sub")).rejects.toBeInstanceOf(SourceError);
    await expect(safeFetch("https://localhost/sub")).rejects.toBeInstanceOf(SourceError);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("throws SourceError on a non-2xx response", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("missing", { status: 404 })),
    );

    await expect(safeFetch("https://example.com/sub")).rejects.toBeInstanceOf(SourceError);
  });

  it("returns the response body for a 2xx response", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("trojan://pw@1.2.3.4:443#T", { status: 200 })),
    );

    const text = await (await safeFetch("https://example.com/sub")).text();
    expect(text).toBe("trojan://pw@1.2.3.4:443#T");
  });

  it("throws SourceError when the body exceeds the 5 MB cap", async () => {
    const chunk = new Uint8Array(1024 * 1024); // 1 MB
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < 6; i++) controller.enqueue(chunk); // 6 MB
        controller.close();
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(body, { status: 200 })),
    );

    const err = await safeFetch("https://example.com/sub").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SourceError);
  });

  it("accepts a body just under the 5 MB cap", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(new Uint8Array(5 * 1024 * 1024), { status: 200 })),
    );

    const res = await safeFetch("https://example.com/sub");
    expect((await res.arrayBuffer()).byteLength).toBe(5 * 1024 * 1024);
  });

  it("propagates a caller abort as a SourceError", async () => {
    const ac = new AbortController();
    ac.abort();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        if (ac.signal.aborted) throw new DOMException("aborted", "AbortError");
        return new Response("ok");
      }),
    );

    await expect(safeFetch("https://example.com/sub", ac.signal)).rejects.toBeInstanceOf(SourceError);
  });

  it("throws SourceError when a network error occurs", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("network down");
      }),
    );

    await expect(safeFetch("https://example.com/sub")).rejects.toBeInstanceOf(SourceError);
  });

  it("passes a combined abort signal to fetch", async () => {
    const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) => new Response("ok", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const ac = new AbortController();

    await safeFetch("https://example.com/sub", ac.signal);
    const init = fetchMock.mock.calls[0]?.[1];
    expect(init?.signal).toBeInstanceOf(AbortSignal);
  });
});
