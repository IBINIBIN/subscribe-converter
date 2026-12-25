import { SourceError } from "./errors";
import { isBlockedUrl } from "./ssrf";

export const MAX_BODY_BYTES = 5 * 1024 * 1024;
export const FETCH_TIMEOUT_MS = 15_000;

/** Fetch an external subscription URL with the mandatory SSRF guard, 15s timeout, and 5 MB body cap. */
export async function safeFetch(url: string, signal?: AbortSignal): Promise<Response> {
  if (isBlockedUrl(url)) {
    throw new SourceError("blocked-url", `blocked URL: ${url}`);
  }

  const timeout = AbortSignal.timeout(FETCH_TIMEOUT_MS);
  const combined = signal ? AbortSignal.any([timeout, signal]) : timeout;

  let res: Response;
  try {
    res = await fetch(url, { signal: combined, redirect: "follow" });
  } catch (e) {
    throw new SourceError("fetch-failed", `fetch failed: ${errMessage(e)}`);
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
