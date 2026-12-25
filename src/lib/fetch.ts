import { SourceError } from "./errors";
import { isBlockedUrl } from "./ssrf";

export const MAX_BODY_BYTES = 5 * 1024 * 1024;
export const FETCH_TIMEOUT_MS = 15_000;
export const MAX_REDIRECTS = 5;

/** Fetch an external subscription URL with the mandatory SSRF guard, 15s timeout, and 5 MB body cap. */
export async function safeFetch(url: string, signal?: AbortSignal): Promise<Response> {
  if (isBlockedUrl(url)) {
    throw new SourceError("blocked-url", `blocked URL: ${url}`);
  }

  const timeout = AbortSignal.timeout(FETCH_TIMEOUT_MS);
  const combined = signal ? AbortSignal.any([timeout, signal]) : timeout;

  // Follow redirects manually so every hop is re-validated by the SSRF guard before
  // the internal target is ever contacted. Native `redirect: "follow"` would skip
  // isBlockedUrl for redirected targets (loopback/metadata bypass).
  let currentUrl = url;
  let res: Response;
  for (let hops = 0; ; hops++) {
    try {
      res = await fetch(currentUrl, { signal: combined, redirect: "manual" });
    } catch (e) {
      throw new SourceError("fetch-failed", `fetch failed: ${errMessage(e)}`);
    }

    const isRedirect = res.status >= 300 && res.status < 400;
    if (!isRedirect) break;

    const location = res.headers.get("location");
    if (!location) {
      throw new SourceError("http-error", `redirect without Location from ${currentUrl}`);
    }
    if (hops >= MAX_REDIRECTS) {
      throw new SourceError("too-many-redirects", `exceeded ${MAX_REDIRECTS} redirects`);
    }
    let nextUrl: string;
    try {
      nextUrl = new URL(location, currentUrl).toString();
    } catch {
      throw new SourceError("blocked-url", `invalid redirect location: ${location}`);
    }
    if (isBlockedUrl(nextUrl)) {
      throw new SourceError("blocked-url", `blocked redirect URL: ${nextUrl}`);
    }
    currentUrl = nextUrl;
  }

  if (!res.ok) {
    throw new SourceError("http-error", `upstream returned ${res.status}`);
  }

  if (!res.body) return res;

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const step = await reader.read();
      if (step.done) break;
      total += step.value.byteLength;
      if (total > MAX_BODY_BYTES) {
        await reader.cancel().catch(() => {});
        throw new SourceError("body-too-large", `response body exceeds ${MAX_BODY_BYTES} bytes`);
      }
      chunks.push(step.value);
    }
  } catch (e) {
    if (e instanceof SourceError) throw e;
    throw new SourceError("body-read-failed", `body read failed: ${errMessage(e)}`);
  }

  const body = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    body.set(c, offset);
    offset += c.byteLength;
  }

  const headers = new Headers(res.headers);
  headers.delete("content-encoding");
  headers.delete("content-length");
  return new Response(body, { status: res.status, statusText: res.statusText, headers });
}

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
