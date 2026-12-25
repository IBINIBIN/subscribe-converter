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

  it("re-validates each redirect hop and throws SourceError when redirected to a loopback host", async () => {
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response(null, { status: 302, headers: { Location: "https://127.0.0.1/x" } }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(safeFetch("https://example.com/sub")).rejects.toBeInstanceOf(SourceError);
    // Only the public URL was fetched; the internal target was never requested.
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls.map((c) => c[0])).toEqual(["https://example.com/sub"]);
  });

  it("blocks a redirect to the cloud metadata IP (169.254.169.254)", async () => {
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response(null, { status: 302, headers: { Location: "https://169.254.169.254/latest/meta-data/" } }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(safeFetch("https://example.com/sub")).rejects.toBeInstanceOf(SourceError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("does not follow a redirect to a non-https scheme", async () => {
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response(null, { status: 301, headers: { Location: "http://example.com/sub" } }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(safeFetch("https://example.com/sub")).rejects.toBeInstanceOf(SourceError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("blocks a redirect to the cloud metadata IP (169.254.169.254)", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(null, { status: 302, headers: { Location: "https://169.254.169.254/latest/meta-data/" } }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(safeFetch("https://example.com/sub")).rejects.toBeInstanceOf(SourceError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("does not follow a redirect to a non-https scheme", async () => {
    const fetchMock = vi.fn(
      async () => new Response(null, { status: 301, headers: { Location: "http://example.com/sub" } }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(safeFetch("https://example.com/sub")).rejects.toBeInstanceOf(SourceError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("follows a redirect to a public https URL and returns the final body", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === "https://example.com/sub") {
        return new Response(null, { status: 302, headers: { Location: "https://cdn.example.com/final" } });
      }
      if (url === "https://cdn.example.com/final") {
        return new Response("trojan://pw@1.2.3.4:443#T", { status: 200 });
      }
      return new Response("unexpected", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const res = await safeFetch("https://example.com/sub");
    expect(await res.text()).toBe("trojan://pw@1.2.3.4:443#T");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0]?.[0]).toBe("https://example.com/sub");
    expect(fetchMock.mock.calls[1]?.[0]).toBe("https://cdn.example.com/final");
  });

  it("resolves a relative Location against the current URL before re-validating", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === "https://example.com/sub") {
        return new Response(null, { status: 302, headers: { Location: "/new-path" } });
      }
      if (url === "https://example.com/new-path") {
        return new Response("ok", { status: 200 });
      }
      return new Response("unexpected", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const res = await safeFetch("https://example.com/sub");
    expect(await res.text()).toBe("ok");
    expect(fetchMock.mock.calls[1]?.[0]).toBe("https://example.com/new-path");
  });

  it("throws SourceError after too many redirects", async () => {
    const fetchMock = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response(null, { status: 302, headers: { Location: "https://example.com/loop" } }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(safeFetch("https://example.com/start")).rejects.toBeInstanceOf(SourceError);
    // Initial fetch + at most MAX_REDIRECTS follows.
    expect(fetchMock.mock.calls.length).toBeLessThanOrEqual(7);
  });

  it("uses manual redirect mode so fetch never follows redirects on its own", async () => {
    const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) => new Response("ok", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    await safeFetch("https://example.com/sub");
    const init = fetchMock.mock.calls[0]?.[1];
    expect(init?.redirect).toBe("manual");
  });

  it("throws SourceError on a 3xx response that has no Location header", async () => {
    const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) => new Response(null, { status: 302 }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(safeFetch("https://example.com/sub")).rejects.toBeInstanceOf(SourceError);
  });

  it("throws SourceError on a non-2xx response after a valid redirect", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === "https://example.com/sub") {
        return new Response(null, { status: 302, headers: { Location: "https://example.com/missing" } });
      }
      return new Response("nope", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    await expect(safeFetch("https://example.com/sub")).rejects.toBeInstanceOf(SourceError);
  });
});
