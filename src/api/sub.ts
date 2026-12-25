import { convert } from "../pipeline/convert";
import type { SourceInput } from "../pipeline/convert";
import { resolveTarget } from "../lib/target";
import { HttpError } from "../lib/errors";
import { Warnings } from "../lib/warn";

const CACHE_TTL_SECONDS = 300;

/** Collect `url` (subscription URL) and `link` (direct share link) query params into sources. */
export function parseSources(query: URLSearchParams): SourceInput[] {
  const sources: SourceInput[] = [];
  for (const value of query.getAll("url")) sources.push({ kind: "url", value });
  for (const value of query.getAll("link")) sources.push({ kind: "link", value });
  if (sources.length === 0) {
    throw new HttpError(400, "no sources: provide at least one url or link parameter");
  }
  return sources;
}

/** Return the Workers Cache API instance, or null when unavailable (e.g. test env). */
function defaultCache(): Cache | null {
  try {
    const c = (globalThis as { caches?: { default?: Cache } }).caches;
    return c?.default ?? null;
  } catch {
    return null;
  }
}

/** True when the emitted config contains no proxies (only the skeleton). */
function hasNoProxies(body: string, target: "clash" | "singbox"): boolean {
  if (target === "clash") return /^proxies: \[\]\s*$/m.test(body);
  try {
    const doc = JSON.parse(body) as { outbounds?: unknown[] };
    // Skeleton always emits exactly [selector 'proxy', direct].
    return Array.isArray(doc.outbounds) && doc.outbounds.length <= 2;
  } catch {
    return false;
  }
}

/**
 * Handle `GET /sub`: resolve target (query + UA), collect sources, convert, and
 * build the response with `Content-Type` and `X-Convert-Warnings`.
 *
 * Requests with an explicit `target` (clash/singbox) are UA-independent and are
 * looked up in / written to the Workers Cache API by request URL. `auto`/missing
 * target varies by User-Agent, so it bypasses the cache.
 */
export async function handleSub(url: URL, userAgent: string | null): Promise<Response> {
  const rawTarget = url.searchParams.get("target");
  const target = resolveTarget(rawTarget, userAgent);
  const template = url.searchParams.get("template") ?? undefined;
  const sources = parseSources(url.searchParams);

  const cacheable = rawTarget === "clash" || rawTarget === "singbox";
  const cache = cacheable ? defaultCache() : null;

  if (cache) {
    try {
      const hit = await cache.match(new Request(url.toString()));
      if (hit) return hit;
    } catch {
      // cache failure must never break the response
    }
  }

  const warnings = new Warnings();
  const { body, contentType } = await convert({ sources, target, template }, warnings);
  // A healthy source that yields zero proxies is not counted as a failure by the
  // pipeline; surface it here rather than returning an empty config silently.
  if (warnings.count() === 0 && hasNoProxies(body, target)) {
    warnings.add("empty-profile", "no proxies were produced from the sources");
  }

  const headers = new Headers();
  headers.set("Content-Type", contentType);
  headers.set("X-Convert-Warnings", warnings.headerValue());
  if (cache) headers.set("Cache-Control", `public, max-age=${CACHE_TTL_SECONDS}`);
  const response = new Response(body, { status: 200, headers });

  if (cache) {
    try {
      await cache.put(new Request(url.toString()), response.clone());
    } catch {
      // cache failure must never break the response
    }
  }
  return response;
}
